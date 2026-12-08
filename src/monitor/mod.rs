/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Local-only access reporting.
//!
//! Request handlers push [`Event`]s into a bounded [`EventQueue`] without
//! blocking. A listener thread accepts monitor clients — a loopback TCP
//! port or a unix socket — and serves each on its own thread. When
//! [`MonitorAuth`](crate::monitor_auth::MonitorAuth) is configured
//! (required for TCP, optional for unix) the
//! client must first send its pass phrase on one line inside the auth
//! timeout; a failure budget caps failed attempts across all connections
//! and slow or junk lines count against it too. At most one monitor may be
//! connected at a time; extras get an error line and are closed.
//!
//! The threads are owned by the [`Monitor`] returned from
//! [`spawn_monitor`]: finished client threads are reaped as the accept
//! loop runs, a fatal accept error is recorded for [`Monitor::fatal_error`],
//! and [`Monitor::shutdown`] stops and joins every thread. Dropping the
//! `Monitor` without shutting it down only signals the threads to stop —
//! they wind down within a second or two but are not joined.
//!
//! A connected monitor first receives one `daily_counts` line per
//! retained day, then queued events as JSON lines, at most `MAX_BATCH`
//! per write; every write is followed by a short probe wait for a
//! possible reset — a successful write is not proof of consumption — so
//! events are re-reported if the connection drops unacknowledged (drain
//! is capped near `MAX_BATCH` per probe wait, ~1000 events/s). When the
//! queue is full the oldest events are overwritten — counted as `dropped` for a
//! connected monitor, `dropped_unseen` otherwise. The day's per-kind
//! counters live in memory only (`daily::DailyCounts`).

mod conn;
mod daily;
mod queue;
mod unix;

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::str::FromStr;
use std::time::Duration;

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

use serde::Serialize;

pub use conn::{Monitor, spawn_monitor};
pub use queue::EventQueue;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Unauthenticated request; the login page was shown.
    LoginPage,
    LoginFailed,
    LoginSucceeded,
    /// User lookup failed; the attempt did not count against the rate limit.
    LoginError,
    /// Too many logins were already queued for the Argon2 slot; 503.
    LoginBusy,
    RateLimited,
    /// The global login failure budget was spent; refused with 429.
    LoginThrottled,
    /// The log-out form was shown.
    LogoutPage,
    Logout,
    /// The session could not be durably revoked; it remains valid.
    LogoutError,
    /// Cross-site POST to a `/__wsb/` endpoint; rejected unchanged.
    Forbidden,
    /// Missing, wrong, or duplicated edge-secret header while an
    /// edge_secret file is in force; the request was refused with 403.
    /// Counted separately from `forbidden` so a misconfigured edge or a
    /// header-guessing scan is visible in the stream.
    EdgeAuthFailed,
    /// Authenticated request forwarded upstream.
    Proxied,
    /// Authenticated request asking for a protocol upgrade (an `Upgrade`
    /// header or a CONNECT request); refused with 501.
    Upgrade,
    /// Request for /robots.txt; answered by the gate.
    Robots,
    /// Request for a path with a `__wsb` segment — any position, case, or
    /// percent-encoding (up to 4 decode rounds), including an unknown
    /// `/__wsb/` endpoint.
    Reserved,
    /// Anything else, e.g. wrong method or malformed login form.
    Other,
}

/// Where the monitor listens: a loopback TCP address or a unix socket.
#[derive(Debug, Clone, PartialEq)]
pub enum MonitorAddr {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl FromStr for MonitorAddr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(rest) = s.strip_prefix("unix:") {
            if rest.is_empty() {
                return Err(
                    "monitor_addr unix: requires a path: unix:/absolute/path or unix:name.sock"
                        .into(),
                );
            }
            if rest.starts_with("//") {
                return Err(format!(
                    "monitor_addr unix socket uses unix:/path, not unix:{rest}"
                ));
            }
            if rest.contains('\0') {
                return Err("monitor_addr unix path must not contain NUL bytes".into());
            }
            // Relative paths resolve against the config file's directory
            // (settings::load), exactly like users_db.
            return Ok(MonitorAddr::Unix(PathBuf::from(rest)));
        }
        let addr: SocketAddr = s
            .parse()
            .map_err(|_| format!("monitor_addr is not a valid address or unix:/path: {s:?}"))?;
        if !addr.ip().to_canonical().is_loopback() {
            return Err(format!(
                "monitor_addr must be a loopback address, got {addr}"
            ));
        }
        Ok(MonitorAddr::Tcp(addr))
    }
}

impl fmt::Display for MonitorAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MonitorAddr::Tcp(a) => a.fmt(f),
            MonitorAddr::Unix(p) => write!(f, "unix:{}", p.display()),
        }
    }
}

/// A bound monitor listener, TCP or unix socket.
#[derive(Debug)]
pub enum MonitorListener {
    Tcp(TcpListener),
    Unix(UnixMonitorListener),
}

/// A unix listener plus the path it was published at (for logging and
/// the guard's cleanup check).
#[derive(Debug)]
pub struct UnixMonitorListener {
    listener: UnixListener,
    path: PathBuf,
}

impl MonitorListener {
    fn accept(&self) -> io::Result<Box<dyn MonitorStream>> {
        match self {
            MonitorListener::Tcp(l) => l.accept().map(|(s, _)| Box::new(s) as _),
            MonitorListener::Unix(l) => l.listener.accept().map(|(s, _)| Box::new(s) as _),
        }
    }

    /// Put the listener into nonblocking mode so the accept loop can poll
    /// its fd alongside the shutdown wake pipe. Accepted streams do not
    /// inherit the flag.
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            MonitorListener::Tcp(l) => l.set_nonblocking(nonblocking),
            MonitorListener::Unix(l) => l.listener.set_nonblocking(nonblocking),
        }
    }

    /// The pollable listener fd.
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        match self {
            MonitorListener::Tcp(l) => l.as_raw_fd(),
            MonitorListener::Unix(l) => l.listener.as_raw_fd(),
        }
    }

    /// The address clients connect to; for unix the published socket path.
    pub fn local_addr(&self) -> MonitorAddr {
        match self {
            // unwrap: a bound TcpListener always has a local address.
            MonitorListener::Tcp(l) => MonitorAddr::Tcp(l.local_addr().unwrap()),
            MonitorListener::Unix(l) => MonitorAddr::Unix(l.path.clone()),
        }
    }
}

/// The stream operations the monitor loop needs; both TcpStream and
/// UnixStream provide them natively.
trait MonitorStream: Read + Write + Send + 'static {
    fn take_error(&self) -> io::Result<Option<io::Error>>;
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()>;
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
    /// A second handle to the same connection, registered for the
    /// shutdown-time `shutdown(Both)` that cuts blocked I/O short.
    fn try_clone(&self) -> io::Result<Box<dyn MonitorStream>>;
    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()>;
}

impl MonitorStream for TcpStream {
    fn take_error(&self) -> io::Result<Option<io::Error>> {
        TcpStream::take_error(self)
    }
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        TcpStream::set_nonblocking(self, nonblocking)
    }
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }
    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, dur)
    }
    fn try_clone(&self) -> io::Result<Box<dyn MonitorStream>> {
        TcpStream::try_clone(self).map(|s| Box::new(s) as _)
    }
    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        TcpStream::shutdown(self, how)
    }
}

impl MonitorStream for UnixStream {
    fn take_error(&self) -> io::Result<Option<io::Error>> {
        UnixStream::take_error(self)
    }
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        UnixStream::set_nonblocking(self, nonblocking)
    }
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, dur)
    }
    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_write_timeout(self, dur)
    }
    fn try_clone(&self) -> io::Result<Box<dyn MonitorStream>> {
        UnixStream::try_clone(self).map(|s| Box::new(s) as _)
    }
    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        UnixStream::shutdown(self, how)
    }
}

/// Keeps a bound unix monitor socket exclusively owned: it holds the flock
/// on the socket's lock directory and, on drop (orderly shutdown), unlinks
/// the published socket if it is still ours and removes the lock directory.
/// A no-op for TCP.
#[derive(Debug)]
pub struct MonitorGuard {
    _unix: Option<unix::UnixMonitorGuard>,
}

/// Bind the monitor address. A unix socket is created mode 0600 (bound in
/// a private lock directory next to it, then hard-linked into place with
/// no clobber) inside an existing directory; a stale socket file at the
/// path is replaced, a live one or a non-socket is an error. The returned
/// [`MonitorGuard`] must be held as long as the socket should stay bound;
/// dropping it unlinks a unix socket.
pub fn bind_monitor(addr: &MonitorAddr) -> io::Result<(MonitorListener, MonitorGuard)> {
    match addr {
        MonitorAddr::Tcp(a) => {
            // from_str enforces this already; repeat it so a library caller
            // building the enum directly cannot publish a remote monitor.
            if !a.ip().to_canonical().is_loopback() {
                return Err(io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("monitor_addr must be a loopback address, got {a}"),
                ));
            }
            TcpListener::bind(a).map(|l| (MonitorListener::Tcp(l), MonitorGuard::none()))
        }
        MonitorAddr::Unix(path) => {
            unix::bind_unix_monitor(path).map(|(l, g)| (MonitorListener::Unix(l), g))
        }
    }
}

impl MonitorGuard {
    pub(crate) fn none() -> Self {
        MonitorGuard { _unix: None }
    }
}

/// What a handler reports about a request; attached as a response extension.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub kind: EventKind,
    pub user: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    /// Assigned by [`EventQueue::push`].
    pub seq: u64,
    /// UTC RFC 3339 timestamp, assigned by [`EventQueue::push`].
    pub time: String,
    pub kind: EventKind,
    pub status: u16,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub user: Option<String>,
    pub user_agent: Option<String>,
    /// True if any field was truncated to its size cap.
    pub truncated: bool,
}

/// Cut `s` at `max` bytes, on a char boundary; reports whether it cut.
pub fn truncate_at(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_string(), false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_at_cases() {
        assert_eq!(truncate_at("abc", 10), ("abc".to_string(), false));
        assert_eq!(truncate_at("abcdef", 3), ("abc".to_string(), true));
        // Cut backs off to a char boundary.
        let s = "ab\u{1f600}cd"; // emoji is 4 bytes: a(1) b(1) 😀(4) c(1) d(1)
        let (t, cut) = truncate_at(s, 4);
        assert!(cut);
        assert_eq!(t, "ab");
        assert_eq!(truncate_at(s, 6).0, "ab\u{1f600}");
        assert_eq!(truncate_at("", 0), ("".to_string(), false));
    }

    #[test]
    fn monitor_addr_requires_canonical_loopback() {
        assert!("127.0.0.1:8081".parse::<MonitorAddr>().is_ok());
        assert!("[::1]:8081".parse::<MonitorAddr>().is_ok());
        // An IPv4-mapped IPv6 loopback folds to plain loopback.
        assert!("[::ffff:127.0.0.1]:8081".parse::<MonitorAddr>().is_ok());
        assert!("1.2.3.4:8081".parse::<MonitorAddr>().is_err());
        assert!("[::ffff:8.8.8.8]:8081".parse::<MonitorAddr>().is_err());
    }
}
