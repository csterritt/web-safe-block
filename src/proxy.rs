/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Forwarding authenticated requests to the protected upstream server.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::Response;
use http_body::{Body as _, Frame};
use tokio::sync::OwnedSemaphorePermit;

use crate::app::{EventSlot, with_outcome};
use crate::edge_auth::EdgeTrust;
use crate::monitor::EventKind;
use crate::sessions::valid_session;
use crate::state::AppState;
use crate::util::{
    LogThrottle, PUBLIC_CACHE_ONE_HOUR, client_key, html_response, is_reserved_path, login_page,
    plain_response, rewrite_cache_control, sanitize_next, sets_session_cookie,
    strip_forwarding_headers, strip_hop_by_hop, strip_session_cookie,
};

/// Burst-flood control for the upstream-failure log (transient upstream
/// errors can otherwise spam stderr once per request).
static UPSTREAM_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(10));

pub(crate) async fn proxy_or_login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    slot: Option<Extension<EventSlot>>,
    req: Request,
) -> Response {
    // Reserved namespace: never forward a __wsb path segment upstream.
    // record_event already ran the check for routed requests; its
    // extension is authoritative, with a recompute as fallback.
    let wsb_path = req
        .extensions()
        .get::<crate::app::WsbPath>()
        .map(|w| w.0)
        .unwrap_or_else(|| is_reserved_path(req.uri().path()));
    if wsb_path {
        return with_outcome(
            plain_response(StatusCode::NOT_FOUND, "Not Found"),
            EventKind::Reserved,
            None,
        );
    }

    let Some(user) = valid_session(&state, req.headers()) else {
        let pq = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
        // `/` is the common case: serve the page rendered at startup.
        if pq == "/" {
            let mut resp = html_response(StatusCode::UNAUTHORIZED, state.root_page.clone());
            let h = resp.headers_mut();
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static(PUBLIC_CACHE_ONE_HOUR),
            );
            h.insert(header::VARY, HeaderValue::from_static("Cookie"));
            return with_outcome(resp, EventKind::LoginPage, None);
        }
        let next = sanitize_next(pq);
        return with_outcome(
            html_response(
                StatusCode::UNAUTHORIZED,
                login_page(&state.config.front_page_message, None, &next),
            ),
            EventKind::LoginPage,
            None,
        );
    };

    // Protocol upgrades (e.g. WebSockets) are not supported.
    if req.method() == Method::CONNECT || req.headers().contains_key(header::UPGRADE) {
        return with_outcome(
            plain_response(StatusCode::NOT_IMPLEMENTED, "Not Implemented"),
            EventKind::Upgrade,
            Some(user.clone()),
        );
    }

    // A client that aborts before the upstream answers still counts as a
    // proxied request (status 499, client closed).
    slot.map(|Extension(s)| s).unwrap_or_default().provisional(
        EventKind::Proxied,
        499,
        Some(user.clone()),
    );
    with_outcome(
        forward(&state, peer, req).await,
        EventKind::Proxied,
        Some(user),
    )
}

async fn forward(state: &AppState, peer: SocketAddr, mut req: Request) -> Response {
    let Some((scheme, authority)) = state.config.upstream.request_base() else {
        return plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway");
    };
    let mut parts = req.uri().clone().into_parts();
    // Asterisk-form (`OPTIONS *`) cannot take scheme+authority — it is a
    // malformed request for this gate, not something to forward.
    if parts.path_and_query.as_ref().is_some_and(|pq| pq == "*") {
        return plain_response(StatusCode::BAD_REQUEST, "Bad Request");
    }
    parts.scheme = Some(scheme);
    parts.authority = Some(authority);
    let new_uri = match Uri::from_parts(parts) {
        Ok(u) => u,
        // A URI that cannot take scheme+authority is a malformed request
        // for this gate, not an upstream failure.
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Bad Request"),
    };
    *req.uri_mut() = new_uri;

    // Read client IP and Host before stripping: a client-controlled
    // `Connection` header must not be able to remove them first, and
    // `client_key` still needs the incoming CF-Connecting-IP.
    let edge_trusted = req
        .extensions()
        .get::<EdgeTrust>()
        .is_some_and(|e| e.trusted);
    let headers = req.headers_mut();
    let key = client_key(headers, Some(peer), edge_trusted);
    let host = headers.get(header::HOST).cloned();
    strip_session_cookie(headers);
    strip_hop_by_hop(headers);
    // The client is untrusted: rebuild forwarding headers from scratch.
    strip_forwarding_headers(headers);
    // `Expect: 100-continue` is between the client and this gate — hyper's
    // server already answered it; forwarding it only confuses upstreams.
    headers.remove(header::EXPECT);
    if let Ok(v) = HeaderValue::from_str(&key) {
        headers.insert("x-forwarded-for", v);
    }
    headers.insert(
        "x-forwarded-proto",
        HeaderValue::from_static(if state.config.cookie_secure {
            "https"
        } else {
            "http"
        }),
    );
    if let Some(host) = host {
        headers.insert("x-forwarded-host", host);
    }

    // Bound concurrent upstream requests; the permit lives in the response
    // body until it finishes or is dropped.
    let permit = match state.upstream_permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return plain_response(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable");
        }
    };

    // End the upload when the response is over: after an early upstream
    // reply hyper would otherwise keep streaming the rest of the request
    // body upstream indefinitely, on a connection no permit counts.
    // Dropping `stop_tx` (when the response body ends or errors) makes
    // RequestBody return an error and hyper aborts the upload.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    // `body_done_tx` is dropped by RequestBody the moment the upload ends
    // (end-of-stream, error, idle timeout or the stop signal); that is
    // when the response-header timeout below starts — not at request
    // start, so an upload streaming longer than
    // `upstream_response_timeout` to a body-buffering upstream still
    // completes. Stalls stay bounded by the upload idle timeout. (An
    // authenticated client dripping one byte per idle period can hold an
    // upstream permit indefinitely; `upstream_exchange_max` is the
    // opt-in total bound.)
    let (body_done_tx, body_done_rx) = tokio::sync::oneshot::channel();
    // A GET/empty body may never be polled by hyper, so it cannot be
    // relied on to report done: the header timer starts immediately.
    let empty_body = req.body().is_end_stream() || req.body().size_hint().exact() == Some(0);
    // Set when RequestBody ends the upload on its own idle timeout: such
    // a failure is the client's stall, not an upstream error (408, no
    // UPSTREAM_FAILED log).
    let upload_timed_out = Arc::new(AtomicBool::new(false));
    let req = req.map(|b| {
        Body::new(RequestBody::new(
            b,
            stop_rx,
            state.config.limits.upstream_body_idle_timeout,
            body_done_tx,
            upload_timed_out.clone(),
        ))
    });
    // Optional whole-exchange deadline covering the upload wait, the
    // header wait and the response body: one shared sleep, never
    // restarted.
    let mut deadline = state
        .config
        .limits
        .upstream_exchange_max
        .map(|d| Box::pin(tokio::time::sleep(d)));

    let mut fut = std::pin::pin!(state.client.request(req));
    // Phase 1 — while the upload is still in flight there is no header
    // timeout.
    let mut got = if empty_body {
        None
    } else {
        tokio::select! {
            r = &mut fut => Some(r),
            _ = body_done_rx => None,
            // The shared exchange deadline expired mid-upload: answer
            // now instead of entering the header wait below.
            _ = wait_exchange(&mut deadline) => {
                return plain_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout");
            }
        }
    };
    // Phase 2 — the upload is over: headers are due within
    // `upstream_response_timeout` of now, still bounded by the shared
    // exchange deadline (the header wait is at most min(response_timeout,
    // remaining exchange)).
    if got.is_none() {
        got = tokio::select! {
            r = &mut fut => Some(r),
            _ = tokio::time::sleep(state.config.limits.upstream_response_timeout) => None,
            _ = wait_exchange(&mut deadline) => None,
        };
    }
    let upstream_resp = match got {
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            // A client that stalls mid-upload is not an upstream failure.
            if upload_timed_out.load(Ordering::Relaxed) {
                return plain_response(StatusCode::REQUEST_TIMEOUT, "Request Timeout");
            }
            UPSTREAM_FAILED.log(&format!("web-safe-block: upstream request failed: {e}"));
            return plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway");
        }
        None => {
            return plain_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout");
        }
    };

    let (mut parts, body) = upstream_resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    rewrite_cache_control(&mut parts.headers);
    let set_cookies: Vec<HeaderValue> = parts
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|v| !sets_session_cookie(v.as_bytes()))
        .cloned()
        .collect();
    parts.headers.remove(header::SET_COOKIE);
    for v in set_cookies {
        parts.headers.append(header::SET_COOKIE, v);
    }
    Response::from_parts(
        parts,
        Body::new(IdleTimeoutBody::new(
            body,
            permit,
            state.config.limits.upstream_body_idle_timeout,
            stop_tx,
            deadline,
        )),
    )
}

/// Resolves when the shared exchange deadline fires; pending forever
/// when none is configured.
async fn wait_exchange(deadline: &mut Option<Pin<Box<tokio::time::Sleep>>>) {
    match deadline {
        Some(d) => d.await,
        None => std::future::pending::<()>().await,
    }
}

/// A request body that ends (with an error, so hyper aborts the rest of
/// the upload and closes that upstream connection) as soon as the
/// upstream's response is over — signalled by dropping the paired Sender
/// held by the response body. It also ends with a timeout error if no
/// frame arrives for `idle`, so a client that stops mid-upload cannot
/// hold the upstream exchange open; `timed_out` flags that case for
/// `forward`, which answers 408 rather than blaming the upstream.
struct RequestBody<B> {
    inner: B,
    stop: tokio::sync::oneshot::Receiver<()>,
    idle: Duration,
    timed_out: Arc<AtomicBool>,
    /// Idle timer, armed only while the inner body is pending; any Ready
    /// disarms it, so backpressure never counts as idle time.
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Dropped the moment the body reports end (any cause, or the body
    /// itself being dropped): `forward` starts its response-header
    /// timeout then.
    body_done: Option<tokio::sync::oneshot::Sender<()>>,
    /// Bytes still expected per the body's exact size hint, if it gave
    /// one. Reaching zero reports done too — hyper may stop polling a
    /// fixed-size body once its declared length is sent, never asking
    /// for end-of-stream.
    remaining: Option<u64>,
    /// Set once the stream ended or the stop signal arrived; the body then
    /// reports end-of-stream forever.
    done: bool,
}

impl<B> RequestBody<B> {
    fn new(
        inner: B,
        stop: tokio::sync::oneshot::Receiver<()>,
        idle: Duration,
        body_done: tokio::sync::oneshot::Sender<()>,
        timed_out: Arc<AtomicBool>,
    ) -> Self
    where
        B: http_body::Body<Data = hyper::body::Bytes>,
    {
        let remaining = inner.size_hint().exact();
        RequestBody {
            inner,
            stop,
            idle,
            timed_out,
            sleep: None,
            body_done: Some(body_done),
            remaining,
            done: false,
        }
    }

    /// Record end-of-stream and tell `forward` the upload is over.
    fn mark_done(&mut self) {
        self.done = true;
        self.body_done.take();
    }
}

/// The boxed error type the generic body wrappers erase inner errors into.
type BoxErr = Box<dyn std::error::Error + Send + Sync>;

impl<B> http_body::Body for RequestBody<B>
where
    B: http_body::Body<Data = hyper::body::Bytes> + Unpin,
    B::Error: Into<BoxErr>,
{
    type Data = hyper::body::Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        // An already-finished inner stream reports end-of-stream before the
        // stop signal is consulted: ending cleanly is never an error.
        if self.inner.is_end_stream() {
            self.mark_done();
            return Poll::Ready(None);
        }
        if Pin::new(&mut self.stop).poll(cx).is_ready() {
            // The response finished (or errored — either way the sender is
            // gone): the upload is over, so error to abort it.
            self.mark_done();
            return Poll::Ready(Some(Err(io::Error::other("upstream response finished"))));
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(None) => {
                self.mark_done();
                self.sleep = None;
                Poll::Ready(None)
            }
            // Trailers are not supported and are dropped in both
            // directions; a trailers frame is always last.
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => {
                self.mark_done();
                self.sleep = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) => {
                self.sleep = None;
                if let Some(rem) = self.remaining.as_mut()
                    && let Some(d) = frame.data_ref()
                {
                    *rem = rem.saturating_sub(d.len() as u64);
                    if *rem == 0 {
                        self.mark_done();
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.mark_done();
                self.sleep = None;
                Poll::Ready(Some(Err(io::Error::other(e))))
            }
            Poll::Pending => {
                if self.sleep.is_none() {
                    self.sleep = Some(Box::pin(tokio::time::sleep(self.idle)));
                }
                match self.sleep.as_mut().unwrap().as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        self.timed_out.store(true, Ordering::Relaxed);
                        self.mark_done();
                        Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "client upload idle timeout",
                        ))))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// An upstream response body that ends with a timeout error if no frame
/// arrives within `idle` (or when `deadline` fires, whichever comes
/// first). Holds the concurrency permit until dropped, and dropping it
/// releases `stop` — which aborts any still-running upload.
/// Trailers are not supported and are dropped in both directions; a
/// trailers frame is always last.
struct IdleTimeoutBody<B> {
    inner: B,
    _permit: OwnedSemaphorePermit,
    _stop: tokio::sync::oneshot::Sender<()>,
    idle: Duration,
    /// Idle timer, armed only while the inner body is pending; any Ready
    /// disarms it, so a slow client never counts as upstream idle time.
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Optional whole-exchange deadline, started when `forward` began.
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Set once the stream ended (frame None), timed out, or hit the
    /// deadline: after that the body reports end-of-stream forever.
    done: bool,
}

impl<B> IdleTimeoutBody<B> {
    fn new(
        inner: B,
        permit: OwnedSemaphorePermit,
        idle: Duration,
        stop: tokio::sync::oneshot::Sender<()>,
        deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    ) -> Self {
        IdleTimeoutBody {
            inner,
            _permit: permit,
            _stop: stop,
            idle,
            sleep: None,
            deadline,
            done: false,
        }
    }
}

impl<B> http_body::Body for IdleTimeoutBody<B>
where
    B: http_body::Body<Data = hyper::body::Bytes> + Unpin,
    B::Error: Into<BoxErr>,
{
    type Data = hyper::body::Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if let Some(d) = self.deadline.as_mut()
            && d.as_mut().poll(cx).is_ready()
        {
            self.done = true;
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream exchange exceeded upstream_exchange_max",
            ))));
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            // A completed stream ends for good; the timer is disarmed.
            Poll::Ready(None) => {
                self.done = true;
                self.sleep = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => {
                self.done = true;
                self.sleep = None;
                Poll::Ready(None)
            }
            // A frame error ends the stream for good; the timer is
            // disarmed, like a clean end.
            Poll::Ready(Some(Err(e))) => {
                self.done = true;
                self.sleep = None;
                Poll::Ready(Some(Err(io::Error::other(e))))
            }
            Poll::Ready(frame) => {
                self.sleep = None;
                Poll::Ready(frame.map(|r| r.map_err(io::Error::other)))
            }
            Poll::Pending => {
                if self.sleep.is_none() {
                    self.sleep = Some(Box::pin(tokio::time::sleep(self.idle)));
                }
                match self.sleep.as_mut().unwrap().as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        self.done = true;
                        Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "upstream body idle timeout",
                        ))))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use hyper::body::Bytes;
    use std::collections::VecDeque;

    /// A scripted body: yields `frames` in order, with `pause` Pending
    /// polls before each frame after the first, then either ends or pends
    /// forever.
    struct FakeBody {
        frames: VecDeque<Result<Frame<Bytes>, io::Error>>,
        pause: usize,
        pendings: usize,
        pending_after: bool,
    }

    impl FakeBody {
        fn of(frames: Vec<Result<Frame<Bytes>, io::Error>>, pending_after: bool) -> Self {
            FakeBody {
                frames: frames.into(),
                pause: 0,
                pendings: 0,
                pending_after,
            }
        }

        /// Like `of`, but `n` Pending polls before each frame after the first.
        fn pausing(
            frames: Vec<Result<Frame<Bytes>, io::Error>>,
            n: usize,
            pending_after: bool,
        ) -> Self {
            FakeBody {
                frames: frames.into(),
                pause: n,
                pendings: 0,
                pending_after,
            }
        }
    }

    impl http_body::Body for FakeBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
            if self.pendings > 0 && !self.frames.is_empty() {
                self.pendings -= 1;
                return Poll::Pending;
            }
            match self.frames.pop_front() {
                Some(f) => {
                    self.pendings = self.pause;
                    Poll::Ready(Some(f))
                }
                None if self.pending_after => Poll::Pending,
                None => Poll::Ready(None),
            }
        }

        fn is_end_stream(&self) -> bool {
            self.frames.is_empty() && !self.pending_after
        }
    }

    fn data_frame(s: &'static str) -> Result<Frame<Bytes>, io::Error> {
        Ok(Frame::data(Bytes::from_static(s.as_bytes())))
    }

    fn trailers_frame() -> Result<Frame<Bytes>, io::Error> {
        let mut t = axum::http::HeaderMap::new();
        t.insert("x-evil", HeaderValue::from_static("1"));
        Ok(Frame::trailers(t))
    }

    fn done_tx() -> tokio::sync::oneshot::Sender<()> {
        tokio::sync::oneshot::channel().0
    }

    fn flag() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    fn permit() -> OwnedSemaphorePermit {
        std::sync::Arc::new(tokio::sync::Semaphore::new(8))
            .try_acquire_owned()
            .unwrap()
    }

    #[tokio::test]
    async fn idle_body_ends_at_trailers() {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let fake = FakeBody::of(
            vec![data_frame("abc"), trailers_frame(), data_frame("zzz")],
            false,
        );
        let mut b = IdleTimeoutBody::new(fake, permit(), Duration::from_secs(60), tx, None);
        let f = b.frame().await.unwrap().unwrap();
        assert_eq!(f.into_data().unwrap().as_ref(), b"abc");
        // The trailers frame ends the stream and is never surfaced —
        // the following data frame is unreachable.
        assert!(b.frame().await.is_none());
        assert!(b.frame().await.is_none());
    }

    #[tokio::test]
    async fn request_body_ends_at_trailers() {
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let fake = FakeBody::of(vec![data_frame("abc"), trailers_frame()], false);
        let mut b = RequestBody::new(fake, rx, Duration::from_secs(60), done_tx(), flag());
        let f = b.frame().await.unwrap().unwrap();
        assert_eq!(f.into_data().unwrap().as_ref(), b"abc");
        assert!(b.frame().await.is_none());
    }

    #[tokio::test]
    async fn request_body_aborts_when_response_ends() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        // Inner body that never produces a frame.
        let mut b = RequestBody::new(
            FakeBody::of(vec![], true),
            rx,
            Duration::from_secs(60),
            done_tx(),
            flag(),
        );
        // One poll registers the stop receiver's waker.
        std::future::poll_fn(|cx| match Pin::new(&mut b).poll_frame(cx) {
            Poll::Pending => Poll::Ready(()),
            other => panic!("expected Pending, got {other:?}"),
        })
        .await;
        drop(tx);
        let f = tokio::time::timeout(Duration::from_secs(1), b.frame())
            .await
            .expect("frame() never woke");
        match f {
            Some(Err(e)) => assert_eq!(e.to_string(), "upstream response finished"),
            other => panic!("expected error frame, got {other:?}"),
        }
        // And it stays ended.
        assert!(b.frame().await.is_none());
    }

    #[tokio::test]
    async fn request_body_finished_stays_finished() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut b = RequestBody::new(
            FakeBody::of(vec![data_frame("x")], false),
            rx,
            Duration::from_secs(60),
            done_tx(),
            flag(),
        );
        assert!(b.frame().await.is_some());
        assert!(b.frame().await.is_none());
        drop(tx);
        // Already-ended body reports end-of-stream, not an error.
        assert!(b.frame().await.is_none());
    }

    /// An inner stream that is already over reports end-of-stream without
    /// consulting the stop signal.
    #[tokio::test]
    async fn request_body_end_stream_short_circuits() {
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let mut b = RequestBody::new(
            FakeBody::of(vec![], false),
            rx,
            Duration::from_secs(60),
            done_tx(),
            flag(),
        );
        assert!(b.frame().await.is_none());
    }

    /// An error frame ends the body for good.
    #[tokio::test]
    async fn idle_body_error_ends_stream() {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let fake = FakeBody::of(
            vec![Err(io::Error::other("boom")), data_frame("unreachable")],
            false,
        );
        let mut b = IdleTimeoutBody::new(fake, permit(), Duration::from_secs(60), tx, None);
        assert!(b.frame().await.unwrap().is_err());
        assert!(b.frame().await.is_none());
        assert!(b.frame().await.is_none());
    }

    /// A pending upload errors once it has been idle for `idle`.
    #[tokio::test]
    async fn request_body_idle_timeout() {
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let timed_out = flag();
        let mut b = RequestBody::new(
            FakeBody::of(vec![], true),
            rx,
            Duration::from_millis(50),
            done_tx(),
            timed_out.clone(),
        );
        let f = tokio::time::timeout(Duration::from_secs(2), b.frame())
            .await
            .expect("idle timeout never fired");
        match f {
            Some(Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::TimedOut);
                assert_eq!(e.to_string(), "client upload idle timeout");
            }
            other => panic!("expected idle timeout, got {other:?}"),
        }
        assert!(
            timed_out.load(Ordering::Relaxed),
            "idle timeout did not set the flag"
        );
        assert!(b.frame().await.is_none());
    }

    #[tokio::test]
    async fn idle_body_deadline_errors() {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let fake = FakeBody::of(vec![], true);
        let deadline = Box::pin(tokio::time::sleep(Duration::from_millis(50)));
        let mut b =
            IdleTimeoutBody::new(fake, permit(), Duration::from_secs(60), tx, Some(deadline));
        let f = tokio::time::timeout(Duration::from_secs(2), b.frame())
            .await
            .expect("deadline never fired");
        match f {
            Some(Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::TimedOut);
                assert_eq!(
                    e.to_string(),
                    "upstream exchange exceeded upstream_exchange_max"
                );
            }
            other => panic!("expected deadline error, got {other:?}"),
        }
        assert!(b.frame().await.is_none());
    }

    /// The idle timer runs only while the body is being polled and the
    /// inner is pending: a pause longer than `idle` between polls is
    /// backpressure, not idle — a slow reader must not burn the stall
    /// budget while the upstream is simply not being asked for data.
    #[tokio::test]
    async fn request_body_backpressure_is_not_idle() {
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let mut b = RequestBody::new(
            FakeBody::pausing(vec![data_frame("a"), data_frame("b")], 1, false),
            rx,
            Duration::from_millis(50),
            done_tx(),
            flag(),
        );
        assert_eq!(
            b.frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap()
                .as_ref(),
            b"a"
        );
        // Longer than `idle` with no polls at all.
        tokio::time::sleep(Duration::from_millis(150)).await;
        // A brief Pending must not fire an already-expired timer.
        std::future::poll_fn(|cx| match Pin::new(&mut b).poll_frame(cx) {
            Poll::Pending => Poll::Ready(()),
            other => panic!("expected Pending, got {other:?}"),
        })
        .await;
        let f = tokio::time::timeout(Duration::from_secs(2), b.frame())
            .await
            .expect("second frame never arrived")
            .expect("idle timeout fired")
            .unwrap();
        assert_eq!(f.into_data().unwrap().as_ref(), b"b");
        assert!(b.frame().await.is_none());
    }

    /// Same backpressure-is-not-idle check for the upstream body wrapper.
    #[tokio::test]
    async fn idle_body_backpressure_is_not_idle() {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let mut b = IdleTimeoutBody::new(
            FakeBody::pausing(vec![data_frame("a"), data_frame("b")], 1, false),
            permit(),
            Duration::from_millis(50),
            tx,
            None,
        );
        assert_eq!(
            b.frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap()
                .as_ref(),
            b"a"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        std::future::poll_fn(|cx| match Pin::new(&mut b).poll_frame(cx) {
            Poll::Pending => Poll::Ready(()),
            other => panic!("expected Pending, got {other:?}"),
        })
        .await;
        let f = tokio::time::timeout(Duration::from_secs(2), b.frame())
            .await
            .expect("second frame never arrived")
            .expect("idle timeout fired")
            .unwrap();
        assert_eq!(f.into_data().unwrap().as_ref(), b"b");
        assert!(b.frame().await.is_none());
    }

    /// An error frame ends the request body for good: later frames are
    /// not read and the stream reports ended.
    #[tokio::test]
    async fn request_body_error_ends_stream() {
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let fake = FakeBody::of(
            vec![Err(io::Error::other("boom")), data_frame("unreachable")],
            false,
        );
        let mut b = RequestBody::new(fake, rx, Duration::from_secs(60), done_tx(), flag());
        assert!(b.frame().await.unwrap().is_err());
        assert!(b.frame().await.is_none());
        assert!(b.frame().await.is_none());
    }
}
