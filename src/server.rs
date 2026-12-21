/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! The HTTP accept loop. Each connection is served by hyper http1 with a
//! per-connection header read timeout (slowloris), a write-stall
//! timeout (a client that stops reading), and header/read-buffer size
//! caps so a client cannot pin memory with oversized headers (over-limit
//! requests get 431 and a closed connection). At most
//! `limits.max_connections` connections are served at once — extras wait
//! in the listen backlog — and on shutdown in-flight connections are
//! drained for up to `limits.shutdown_timeout`, then closed.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tower::{Service, ServiceExt};

use crate::stall_io::StallTimeoutIo;
use crate::state::Limits;
use crate::util::LogThrottle;

/// Persistent accept failures (e.g. fd exhaustion) warn at most once a
/// minute; the loop itself still backs off 100ms per failure.
static ACCEPT_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(60));

/// Serve `router` on `listener` until `shutdown` resolves, then drain
/// in-flight connections for up to `limits.shutdown_timeout`. Enforces
/// `limits.header_read_timeout`, `limits.client_write_stall_timeout`,
/// `limits.max_header_size`, `limits.max_buf_size`, and
/// `limits.max_connections`.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    limits
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    tokio::pin!(shutdown);
    let mut make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    let graceful = GracefulShutdown::new();
    let conns = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
    // Nothing is ever sent: dropping the sender resolves `changed()` in
    // every connection task still alive after the drain deadline.
    let (abort_tx, abort_rx) = tokio::sync::watch::channel(());
    let mut conn_builder = hyper::server::conn::http1::Builder::new();
    conn_builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout)
        .max_header_size(limits.max_header_size)
        // Hyper will not serve with a buffer under its minimum.
        .max_buf_size(limits.max_buf_size.max(8192));
    loop {
        let permit = tokio::select! {
            permit = conns.clone().acquire_owned() => {
                match permit {
                    Ok(permit) => permit,
                    Err(_) => break,
                }
            }
            _ = &mut shutdown => break,
        };
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = &mut shutdown => break,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                // accept() can fail fast (e.g. fd exhaustion); don't spin,
                // and warn rather than retry silently.
                ACCEPT_FAILED.log(&format!("web-safe-block: accept failed: {e}"));
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let svc = make_service
            .call(peer)
            .await
            .unwrap_or_else(|e| match e {})
            .map_request(|req: Request<Incoming>| req.map(Body::new));
        let conn = conn_builder.serve_connection(
            TokioIo::new(StallTimeoutIo::new(
                stream,
                limits.client_write_stall_timeout,
                "client write stalled",
            )),
            TowerToHyperService::new(svc),
        );
        let conn = graceful.watch(conn);
        let mut abort = abort_rx.clone();
        // Errors (client disconnects, timeouts) are expected and quiet.
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = conn => {}
                _ = abort.changed() => {}
            }
        });
    }
    drop(listener);
    if tokio::time::timeout(limits.shutdown_timeout, graceful.shutdown())
        .await
        .is_err()
    {
        crate::util::log_err(&format!(
            "web-safe-block: shutdown: connections still open after {}s; closing them",
            limits.shutdown_timeout.as_secs()
        ));
    }
    drop(abort_tx);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An out-of-bounds Limits fails fast with InvalidInput instead of
    /// deadlocking the accept loop on a zero-permit semaphore.
    #[tokio::test]
    async fn serve_rejects_invalid_limits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let limits = Limits {
            max_connections: 0,
            ..Default::default()
        };
        let err = serve(listener, Router::new(), limits, std::future::pending())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("max_connections"), "{err}");
    }
}
