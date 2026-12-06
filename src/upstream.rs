/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! The `upstream` setting: an `http://host[:port]` URI or, on Unix, a
//! `unix:/absolute/path.sock` domain socket.

use std::fmt;
use std::str::FromStr;

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::http::Uri;
use axum::http::uri::{Authority, Scheme};

use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::stall_io::StallTimeoutIo;

/// Where authenticated requests are forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    Http(Uri),
    Unix(PathBuf),
}

impl Upstream {
    /// Scheme and authority stamped on the outgoing request URI, or None if
    /// an Http upstream has no authority (FromStr rejects those; an enum
    /// built directly can still hold one). For a unix socket `localhost` is
    /// only the connection-pool key — the connector ignores it and the
    /// visitor's Host header is forwarded untouched.
    pub(crate) fn request_base(&self) -> Option<(Scheme, Authority)> {
        match self {
            Upstream::Http(uri) => uri
                .authority()
                .cloned()
                .map(|a| (uri.scheme().cloned().unwrap_or(Scheme::HTTP), a)),
            Upstream::Unix(_) => Some((Scheme::HTTP, Authority::from_static("localhost"))),
        }
    }
}

impl FromStr for Upstream {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(rest) = s.strip_prefix("unix:") {
            return unix_upstream(rest).map(Upstream::Unix);
        }
        http_upstream(s).map(Upstream::Http)
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Upstream::Http(uri) => uri.fmt(f),
            Upstream::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

fn unix_upstream(rest: &str) -> Result<PathBuf, String> {
    unix_socket_path("upstream", rest)
}

/// Validate the part after `unix:`: an absolute path with no NUL bytes.
/// `setting` names the config key in error messages.
pub(crate) fn unix_socket_path(setting: &str, rest: &str) -> Result<PathBuf, String> {
    if rest.is_empty() {
        return Err(format!(
            "{setting} unix: requires a path: unix:/absolute/path"
        ));
    }
    if rest.starts_with('/') && !rest[1..].starts_with('/') {
        if rest.contains('\0') {
            return Err(format!("{setting} unix path must not contain NUL bytes"));
        }
        return Ok(PathBuf::from(rest));
    }
    if rest.starts_with("//") {
        return Err(format!(
            "{setting} unix socket uses unix:/absolute/path, not unix:{rest}"
        ));
    }
    Err(format!(
        "{setting} unix path must be absolute (unix:/absolute/path), got unix:{rest:?}"
    ))
}

fn http_upstream(s: &str) -> Result<Uri, String> {
    let uri: Uri = s
        .parse()
        .map_err(|_| format!("upstream is not a valid URI: {s:?}"))?;
    if uri.scheme() != Some(&Scheme::HTTP) || uri.authority().is_none() {
        return Err(format!(
            "upstream must be an http:// URI with a host or unix:/path: {s:?}"
        ));
    }
    let authority = uri.authority().expect("checked above");
    if authority.as_str().contains('@') {
        return Err(format!(
            "upstream must not contain userinfo (user:pass@): {s:?}"
        ));
    }
    if !crate::util::valid_authority(authority.as_str()) {
        return Err(format!("upstream has an invalid authority: {s:?}"));
    }
    if authority.port_u16() == Some(0) {
        return Err(format!("upstream port must be non-zero: {s:?}"));
    }
    if uri.path_and_query().is_some_and(|pq| pq != "/") {
        return Err(format!("upstream must not have a path or query: {s:?}"));
    }
    Ok(uri)
}

/// Wraps a connector's established streams in `StallTimeoutIo`: a write
/// to the upstream that stays pending for `stall` fails the connection
/// (e.g. a request body the upstream has stopped draining).
#[derive(Clone)]
pub(crate) struct StallConnector<C> {
    inner: C,
    stall: Duration,
}

impl<C> StallConnector<C> {
    pub(crate) fn new(inner: C, stall: Duration) -> Self {
        StallConnector { inner, stall }
    }
}

impl<C, T> tower::Service<Uri> for StallConnector<C>
where
    C: tower::Service<Uri, Response = TokioIo<T>>,
    C::Future: Send + 'static,
    C::Error: Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Response = TokioIo<StallTimeoutIo<T>>;
    type Error = C::Error;
    type Future =
        Pin<Box<dyn Future<Output = Result<TokioIo<StallTimeoutIo<T>>, C::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), C::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let stall = self.stall;
        let fut = self.inner.call(uri);
        Box::pin(async move {
            let io = fut.await?;
            Ok(TokioIo::new(StallTimeoutIo::new(
                io.into_inner(),
                stall,
                "upstream write stalled",
            )))
        })
    }
}

/// A connector that dials the configured unix socket, ignoring the request
/// URI (its authority is only the pool key).
#[derive(Clone)]
pub(crate) struct UnixConnector {
    path: Arc<PathBuf>,
    connect_timeout: Duration,
}

impl UnixConnector {
    pub(crate) fn new(path: PathBuf, connect_timeout: Duration) -> Self {
        UnixConnector {
            path: Arc::new(path),
            connect_timeout,
        }
    }
}

impl tower::Service<Uri> for UnixConnector {
    type Response = TokioIo<tokio::net::UnixStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<TokioIo<tokio::net::UnixStream>>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let path = self.path.clone();
        let timeout = self.connect_timeout;
        Box::pin(async move {
            match tokio::time::timeout(timeout, tokio::net::UnixStream::connect(&*path)).await {
                Ok(stream) => stream.map(TokioIo::new),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream unix socket connect timed out",
                )),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_socket_path_double_slash_message() {
        let e = unix_socket_path("upstream", "//run/app.sock").unwrap_err();
        // The shown value reproduces the user's input: unix://run/app.sock.
        assert!(e.contains("unix://run/app.sock"), "{e}");
        assert!(!e.contains("unix:////"), "{e}");
    }
}
