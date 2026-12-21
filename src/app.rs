/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Router assembly, per-request event reporting, and state cleanup.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::handler::Handler;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use zeroize::Zeroize;

use crate::auth::{login, login_redirect, logout, logout_page};
use crate::edge_auth::EdgeTrust;
use crate::monitor::{Event, EventKind, EventQueue, Outcome, truncate_at};
use crate::proxy::proxy_or_login;
use crate::rate_limit::RATE_LIMIT_WINDOW;
use crate::sessions::reload_sessions;
use crate::state::{AppState, Config};
use crate::util::{
    LOGIN_PATH, LOGOUT_PATH, LockExt, LogThrottle, client_key, cross_site, is_reserved_path,
    plain_response, valid_host,
};

/// Login form size cap; enforced by `login_body_deadline` while it
/// buffers the body.
const LOGIN_BODY_LIMIT: usize = 4096;

/// Build the public-facing router. Every request is reported to `events`.
/// Loads the persisted sessions before serving; errors if users.db cannot
/// be read. Must be called inside a Tokio runtime: it spawns a background
/// purge task that exits once the router and its state are dropped.
pub fn build_router(config: Config, events: Arc<EventQueue>) -> Result<Router, String> {
    config.limits.validate()?;
    let state = AppState::new(config, events);
    {
        let mut last = state.session_writes.try_lock().expect("uncontended");
        *last = reload_sessions(&state).map_err(|e| format!("cannot load sessions: {e}"))?;
    }
    spawn_purger(state.clone());
    Ok(Router::new()
        .route(
            LOGIN_PATH,
            get(login_redirect).post(
                login
                    .layer(middleware::from_fn_with_state(
                        state.config.limits.request_body_timeout,
                        login_body_deadline,
                    ))
                    // The last layer is outermost: cross-site rejection
                    // runs before the body is buffered.
                    .layer(middleware::from_fn_with_state(
                        state.clone(),
                        reject_cross_site,
                    )),
            ),
        )
        .route(
            LOGOUT_PATH,
            get(logout_page).post(logout.layer(middleware::from_fn_with_state(
                state.clone(),
                reject_cross_site,
            ))),
        )
        // Answered by the gate for everyone; never forwarded upstream.
        .route(
            "/robots.txt",
            // Any other method is not a crawler; give the 405 a
            // Cache-Control like every other gate answer.
            get(robots).fallback(|| async {
                (
                    StatusCode::METHOD_NOT_ALLOWED,
                    [
                        (header::CACHE_CONTROL, "no-store"),
                        (header::ALLOW, "GET, HEAD"),
                    ],
                )
            }),
        )
        .fallback(proxy_or_login)
        // Inside record_event so a rejected request is still reported.
        // The edge secret is checked before the Host is validated: a
        // request without it gets a flat 403 no matter how malformed.
        .layer(middleware::from_fn(validate_host))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_edge_secret,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), record_event))
        .with_state(state))
}

/// Reject ambiguous request authority before anything else: exactly one
/// Host header that parses as an authority and matches an absolute-form
/// request URI if there is one.
async fn validate_host(req: Request, next: Next) -> Response {
    if !valid_host(req.headers(), req.uri()) {
        return with_outcome(
            plain_response(StatusCode::BAD_REQUEST, "Bad Request"),
            EventKind::Other,
            None,
        );
    }
    next.run(req).await
}

/// With an edge secret configured, every request — any path, including
/// /robots.txt and /__wsb/* — must carry exactly one matching
/// `x-wsb-edge-auth`; anything else is refused flat rather than falling
/// back to the peer address (which would often be a privileged loopback
/// in `X-Forwarded-For`). Reported as `edge_auth_failed` by record_event —
/// distinct from a cross-site `forbidden`, so a misconfigured edge (or a
/// header-guessing scan) is visible in the monitor stream.
async fn require_edge_secret(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let edge = edge_trust(&state, &mut req);
    if edge.enabled && !edge.trusted {
        return with_outcome(
            plain_response(StatusCode::FORBIDDEN, "Forbidden"),
            EventKind::EdgeAuthFailed,
            None,
        );
    }
    next.run(req).await
}

/// The request's cached edge-authentication outcome, computing it if the
/// middleware order ever puts this consumer outside `record_event`.
fn edge_trust(state: &AppState, req: &mut Request) -> EdgeTrust {
    if let Some(edge) = req.extensions().get::<EdgeTrust>().copied() {
        return edge;
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let edge = state.config.edge_auth.check(req.headers(), peer);
    req.extensions_mut().insert(edge);
    edge
}

/// Reject a cross-site login/logout POST on its headers alone — before
/// `login_body_deadline` buffers anything, so a cross-site POST cannot
/// stall a connection slot or misclassify as a body error.
async fn reject_cross_site(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if cross_site(req.headers(), state.config.cookie_secure) {
        return crate::auth::forbidden();
    }
    next.run(req).await
}

/// Scrub guard for the buffered login form: declared before `next.run`,
/// so its Drop — running after the handler's body copy is gone — zeroes
/// the raw passphrase on normal return, cancellation, and unwind alike.
/// try_into_mut succeeds only once this is the sole `Bytes` reference.
struct ScrubOnDrop(axum::body::Bytes);

impl Drop for ScrubOnDrop {
    fn drop(&mut self) {
        if let Ok(mut raw) = std::mem::take(&mut self.0).try_into_mut() {
            raw.zeroize();
        }
    }
}

/// Buffer the login form within `request_body_timeout`, so a client that
/// sends headers then stalls can't hold the connection.
async fn login_body_deadline(State(limit): State<Duration>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    match tokio::time::timeout(limit, axum::body::to_bytes(body, LOGIN_BODY_LIMIT)).await {
        Ok(Ok(bytes)) => {
            let guard = ScrubOnDrop(bytes);
            next.run(Request::from_parts(parts, Body::from(guard.0.clone())))
                .await
        }
        Ok(Err(e)) => {
            let e = e.into_inner();
            let too_long =
                std::iter::successors(Some(e.as_ref() as &dyn std::error::Error), |s| s.source())
                    .any(|s| s.is::<http_body_util::LengthLimitError>());
            if too_long {
                StatusCode::PAYLOAD_TOO_LARGE.into_response()
            } else {
                StatusCode::BAD_REQUEST.into_response()
            }
        }
        Err(_) => (StatusCode::REQUEST_TIMEOUT, [(header::CONNECTION, "close")]).into_response(),
    }
}

/// An event under construction: pushed to the queue when the last Arc
/// drops, so a cancelled request still reports whatever provisional
/// outcome was recorded (defaults: kind `other`, status 499).
pub(crate) struct PendingEvent {
    pub(crate) events: Arc<EventQueue>,
    pub(crate) ev: Mutex<Option<Event>>,
}

impl PendingEvent {
    /// Set the outcome recorded when the event is pushed.
    pub(crate) fn set(&self, kind: EventKind, status: u16, user: Option<String>) {
        let mut ev = self.ev.lock_or_recover();
        if let Some(ev) = ev.as_mut() {
            ev.kind = kind;
            ev.status = status;
            ev.user = user;
        }
    }
}

impl Drop for PendingEvent {
    fn drop(&mut self) {
        // A poisoned mutex during unwinding must not abort the process.
        if let Some(ev) = self.ev.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
            self.events.push(ev);
        }
    }
}

/// A handler's handle on the request's in-flight event. The Weak keeps
/// nothing alive — proxied requests forward their extensions into the
/// hyper client, and the event is pushed when `record_event`'s Arc drops.
#[derive(Clone)]
pub(crate) struct EventSlot(pub(crate) Weak<PendingEvent>);

impl Default for EventSlot {
    fn default() -> Self {
        Self::detached()
    }
}

impl EventSlot {
    /// A slot that never resolves; for unit tests calling handlers directly.
    pub(crate) fn detached() -> Self {
        EventSlot(Weak::new())
    }

    /// Record a provisional outcome for a still-running request, reported
    /// even if the request future is cancelled afterwards.
    pub(crate) fn provisional(&self, kind: EventKind, status: u16, user: Option<String>) {
        if let Some(p) = self.0.upgrade() {
            p.set(kind, status, user);
        }
    }

    /// Keep the event unpushed while the returned Arc lives (move it into
    /// a blocking closure so a cancelled future cannot lose the outcome).
    pub(crate) fn hold(&self) -> Option<Arc<PendingEvent>> {
        self.0.upgrade()
    }
}

static SESSION_RELOAD_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(10));

/// Push one event per request, using the `Outcome` the handler attached.
async fn record_event(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    // The edge check decides whose address claims are trusted; the ip is
    // computed once, with that trust.
    let edge = edge_trust(&state, &mut req);
    let ip = client_key(req.headers(), peer, edge.trusted);
    let (method, m1) = truncate_at(req.method().as_str(), 32);
    // The query string is never recorded (it can carry tokens and reset
    // codes); a bare '?' marks only that a query was present.
    let raw_path = req.uri().path();
    let (path, m2) = if req.uri().query().is_some() {
        // Leave room for the '?' marker itself.
        let (mut p, cut) = truncate_at(raw_path, 1023);
        p.push('?');
        (p, cut)
    } else {
        truncate_at(raw_path, 1024)
    };
    let (user_agent, m3) = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map_or((None, false), |ua| {
            let (t, cut) = truncate_at(ua, 512);
            (Some(t), cut)
        });
    let truncated = m1 || m2 || m3;
    let wsb_path = is_reserved_path(raw_path);
    // The provisional outcome for a request that never finishes: reported
    // as a client-closed request when the Arc below drops on cancellation.
    let pending = Arc::new(PendingEvent {
        events: state.events.clone(),
        ev: Mutex::new(Some(Event {
            seq: 0,
            time: String::new(),
            kind: EventKind::Other,
            status: 499,
            ip,
            method,
            path,
            user: None,
            user_agent,
            truncated,
        })),
    });
    req.extensions_mut()
        .insert(EventSlot(Arc::downgrade(&pending)));
    // Share the is_reserved_path result with proxy_or_login: the
    // (allocating) check runs once per request.
    req.extensions_mut().insert(WsbPath(wsb_path));
    let mut resp = next.run(req).await;
    // Axum's own rejections (400/405/413/415/422) carry no Cache-Control;
    // gate answers must never be stored.
    if wsb_path && !resp.headers().contains_key(header::CACHE_CONTROL) {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    let outcome = resp
        .extensions_mut()
        .remove::<Outcome>()
        .unwrap_or(Outcome {
            kind: EventKind::Other,
            user: None,
        });
    pending.set(outcome.kind, resp.status().as_u16(), outcome.user);
    drop(pending); // pushes the event
    resp
}

/// Static `Disallow: /` for crawlers, served before the session check.
async fn robots() -> Response {
    let mut resp = (axum::http::StatusCode::OK, "User-agent: *\nDisallow: /\n").into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    with_outcome(resp, EventKind::Robots, None)
}

/// A once-per-request copy of `is_reserved_path`, recorded by
/// record_event and read by proxy_or_login instead of recomputing it.
#[derive(Clone, Copy)]
pub(crate) struct WsbPath(pub(crate) bool);

/// Attach what a request did so `record_event` can report it.
pub(crate) fn with_outcome(mut resp: Response, kind: EventKind, user: Option<String>) -> Response {
    resp.extensions_mut().insert(Outcome { kind, user });
    resp
}

fn spawn_purger(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(state.config.limits.purge_interval).await;
            // Exit when only the purger still holds the config: the router
            // — and with it every AppState clone — has been dropped, so a
            // leaked Arc would otherwise keep the task alive forever.
            // Config Arcs are held only inside AppState.
            if Arc::strong_count(&state.config) == 1 {
                break;
            }
            // Reloading drops expired rows and picks up changes made by other
            // processes (a remove-user deletes the user's sessions). Held
            // under session_writes so reloads and session writes stay ordered;
            // the owned guard lives in the closure so it cannot be released
            // while the reload still runs.
            {
                let last = state.session_writes.clone().lock_owned().await;
                let st = state.clone();
                match tokio::task::spawn_blocking(move || {
                    let mut last = last;
                    reload_sessions(&st).map(|max| *last = (*last).max(max))
                })
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => SESSION_RELOAD_FAILED
                        .log(&format!("web-safe-block: session reload failed: {e}")),
                    Err(e) => SESSION_RELOAD_FAILED
                        .log(&format!("web-safe-block: session reload failed: {e}")),
                }
            }
            let now = Instant::now();
            state.failures.lock_or_recover().retain(|_, v| {
                v.retain(|t| now.duration_since(*t) < RATE_LIMIT_WINDOW);
                !v.is_empty()
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zero count cap cannot be enforced, so build_router refuses it.
    #[test]
    fn build_router_rejects_zero_limits() {
        let (_dir, state) = crate::test_support::state_with_alice(Duration::ZERO);
        let mut config = Config::clone(&state.config);
        config.limits.max_sessions = 0;
        let err = build_router(config, Arc::new(EventQueue::new(1))).unwrap_err();
        assert!(err.contains("max_sessions"), "{err}");
    }

    /// The purger must not outlive the router's state: once it is the
    /// last holder of the config Arc, it exits and frees everything.
    #[tokio::test]
    async fn purger_exits_with_the_last_reference() {
        let (_dir, mut state) = crate::test_support::state_with_alice(Duration::ZERO);
        // A fast interval so the check runs promptly.
        state.config = Arc::new(Config {
            limits: crate::state::Limits {
                purge_interval: Duration::from_millis(20),
                ..crate::state::Limits::default()
            },
            ..Config::clone(&state.config)
        });
        let weak = Arc::downgrade(&state.config);
        spawn_purger(state.clone());
        drop(state);
        for _ in 0..200 {
            if weak.upgrade().is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("purger is still alive after the last AppState was dropped");
    }
}
