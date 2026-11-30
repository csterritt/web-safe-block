/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Runtime configuration and the shared state the handlers use.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::Request;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::{Client, ResponseFuture};
use hyper_util::rt::{TokioExecutor, TokioTimer};

use crate::monitor::EventQueue;
use crate::sessions::Session;
use crate::settings::Settings;
#[cfg(unix)]
use crate::upstream::UnixConnector;
use crate::upstream::Upstream;
use crate::users::UserStore;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_sessions: usize,
    pub max_sessions_per_user: usize,
    pub max_failure_keys: usize,
    /// Total failed logins allowed across all clients inside
    /// `global_failure_window`; once spent, new attempts get 429 until the
    /// window drains. Forged client IPs cannot multiply it.
    pub max_global_failures: usize,
    /// The window `max_global_failures` is counted over.
    pub global_failure_window: Duration,
    pub upstream_connect_timeout: Duration,
    pub upstream_response_timeout: Duration,
    /// Upstream response body is dropped if no data arrives for this long.
    pub upstream_body_idle_timeout: Duration,
    /// Optional whole-exchange deadline: the request is answered 504 if
    /// response headers haven't arrived by min(upstream_response_timeout,
    /// this), and a still-running response body errors when it fires.
    pub upstream_exchange_max: Option<Duration>,
    /// At most this many requests are sent upstream concurrently.
    pub max_upstream_requests: usize,
    /// How often sessions are reloaded from users.db and stale state purged.
    pub purge_interval: Duration,
    /// At most this many logins wait for the Argon2 hash slot; the rest get 503.
    pub max_login_waiters: usize,
    /// A client connection's header read must complete within this long.
    pub header_read_timeout: Duration,
    /// A write to the client may stall for at most this long.
    pub client_write_stall_timeout: Duration,
    /// The login form body must arrive within this long.
    pub request_body_timeout: Duration,
    /// At most this many client connections are served at once; further
    /// ones wait in the listen backlog.
    pub max_connections: usize,
    /// Largest request-header block (start line + headers) a client may
    /// send; larger ones get 431 and the connection is closed.
    pub max_header_size: usize,
    /// Largest read buffer a client connection may grow; bounds the memory
    /// a keep-alive connection can pin with large headers.
    pub max_buf_size: usize,
    /// Largest read buffer an upstream connection may grow; a response
    /// whose header block does not fit gets the client a 502.
    pub upstream_max_buf_size: usize,
    /// On shutdown, in-flight connections get this long to finish before
    /// they are closed.
    pub shutdown_timeout: Duration,
    /// Idle upstream connections kept in the pool are dropped after this.
    pub upstream_pool_idle_timeout: Duration,
    /// Idle upstream connections kept per host, on top of the
    /// `max_upstream_requests` in-flight cap.
    pub upstream_pool_max_idle: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_sessions: 10_000,
            max_sessions_per_user: 3,
            max_failure_keys: 10_000,
            max_global_failures: 100,
            global_failure_window: Duration::from_secs(15 * 60),
            upstream_connect_timeout: Duration::from_secs(10),
            upstream_response_timeout: Duration::from_secs(60),
            upstream_body_idle_timeout: Duration::from_secs(60),
            upstream_exchange_max: None,
            max_upstream_requests: 256,
            purge_interval: Duration::from_secs(60),
            max_login_waiters: 32,
            header_read_timeout: Duration::from_secs(30),
            client_write_stall_timeout: Duration::from_secs(60),
            request_body_timeout: Duration::from_secs(15),
            max_connections: 100,
            max_header_size: 16 * 1024,
            max_buf_size: 16 * 1024,
            upstream_max_buf_size: 64 * 1024,
            shutdown_timeout: Duration::from_secs(15),
            upstream_pool_idle_timeout: Duration::from_secs(30),
            upstream_pool_max_idle: 32,
        }
    }
}

#[derive(Clone)]
pub struct Config {
    /// Users that may log in, looked up by user name and pass phrase.
    pub users: Arc<UserStore>,
    /// Upstream base: an `http://host[:port]` URI or a unix socket path.
    pub upstream: Upstream,
    /// Plain text shown above the sign-in form (HTML is escaped).
    pub front_page_message: String,
    pub session_ttl: Duration,
    /// Emit `Secure` on session cookies.
    pub cookie_secure: bool,
    /// Delay before answering a failed login.
    pub fail_delay: Duration,
    /// Resource bounds for in-memory state and upstream requests.
    pub limits: Limits,
    /// Serializes Argon2 hashing so at most one ~12 MiB run happens at a
    /// time; shared by logins and the monitor pass phrase check.
    pub hash_slot: Arc<tokio::sync::Mutex<()>>,
    /// Shared edge secret: when set, requests must carry a matching
    /// `x-wsb-edge-auth` header (else 403) and `CF-Connecting-IP` is
    /// believed regardless of peer address; when `None` the loopback-trust
    /// rule applies.
    pub edge_secret: Option<String>,
}

impl Config {
    pub fn new(settings: &Settings, users: UserStore) -> Self {
        Config {
            users: Arc::new(users),
            upstream: settings.upstream.clone(),
            front_page_message: settings.front_page_message.clone(),
            session_ttl: Duration::from_secs(settings.session_ttl_secs),
            cookie_secure: settings.cookie_secure,
            fail_delay: Duration::from_secs(1),
            limits: Limits {
                max_header_size: settings.max_header_size,
                max_buf_size: settings.max_buf_size,
                upstream_max_buf_size: settings.upstream_max_buf_size,
                max_connections: settings.max_connections,
                ..Limits::default()
            },
            hash_slot: Arc::new(tokio::sync::Mutex::new(())),
            edge_secret: (!settings.edge_secret.is_empty()).then(|| settings.edge_secret.clone()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub config: Arc<Config>,
    pub sessions: Arc<Mutex<HashMap<String, Session>>>,
    pub failures: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
    /// One failure budget shared by every client (see
    /// `limits.max_global_failures`).
    pub global_failures: Arc<Mutex<crate::rate_limit::GlobalBudget>>,
    pub events: Arc<EventQueue>,
    pub client: UpstreamClient,
    /// Serializes every session DB mutation and reload; the value is the last
    /// issued `created` stamp so stamps are unique and strictly increasing.
    pub session_writes: Arc<tokio::sync::Mutex<i64>>,
    /// Bounds concurrent upstream requests; held until the body finishes.
    pub upstream_permits: Arc<tokio::sync::Semaphore>,
    /// Bounds how many logins may queue for the hash slot at once.
    pub login_waiters: Arc<tokio::sync::Semaphore>,
    /// The `/` login page, rendered once at startup.
    pub root_page: axum::body::Bytes,
}

/// The hyper client used to reach upstream — TCP for `http://`, a unix
/// domain socket for `unix:/path`. Both share the connect timeout.
#[derive(Clone)]
pub(crate) enum UpstreamClient {
    Tcp(Client<HttpConnector, Body>),
    #[cfg(unix)]
    Unix(Client<UnixConnector, Body>),
}

impl UpstreamClient {
    pub(crate) fn request(&self, req: Request<Body>) -> ResponseFuture {
        match self {
            UpstreamClient::Tcp(c) => c.request(req),
            #[cfg(unix)]
            UpstreamClient::Unix(c) => c.request(req),
        }
    }
}

impl AppState {
    pub fn new(config: Config, events: Arc<EventQueue>) -> Self {
        // Both clients share the pool policy: a timer reaps idle pooled
        // connections and the per-host idle count is bounded.
        let builder = || {
            let mut b = Client::builder(TokioExecutor::new());
            b.pool_timer(TokioTimer::new())
                .pool_idle_timeout(config.limits.upstream_pool_idle_timeout)
                .pool_max_idle_per_host(config.limits.upstream_pool_max_idle)
                // hyper-util panics below 8192 and Limits is public, so
                // library callers can bypass settings validation.
                .http1_max_buf_size(config.limits.upstream_max_buf_size.max(8192));
            b
        };
        let client = match &config.upstream {
            Upstream::Http(_) => {
                let mut connector = HttpConnector::new();
                connector.set_connect_timeout(Some(config.limits.upstream_connect_timeout));
                UpstreamClient::Tcp(builder().build(connector))
            }
            #[cfg(unix)]
            Upstream::Unix(path) => {
                let connector =
                    UnixConnector::new(path.clone(), config.limits.upstream_connect_timeout);
                UpstreamClient::Unix(builder().build(connector))
            }
        };
        let max_upstream_requests = config.limits.max_upstream_requests;
        let max_login_waiters = config.limits.max_login_waiters;
        let root_page = crate::util::login_page(&config.front_page_message, None, "/").into();
        AppState {
            config: Arc::new(config),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            failures: Arc::new(Mutex::new(HashMap::new())),
            global_failures: Arc::new(Mutex::new(crate::rate_limit::GlobalBudget::default())),
            events,
            client,
            session_writes: Arc::new(tokio::sync::Mutex::new(0)),
            upstream_permits: Arc::new(tokio::sync::Semaphore::new(max_upstream_requests)),
            login_waiters: Arc::new(tokio::sync::Semaphore::new(max_login_waiters)),
            root_page,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> UserStore {
        let dir = std::env::temp_dir().join(format!(
            "wsb-state-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::users::DB_FILE);
        let conn = crate::users::open_for_add(&path).unwrap();
        crate::users::add_users(
            &conn,
            "alice Correct-Horse-Battery-42\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        drop(conn);
        UserStore::open(&path).unwrap()
    }

    fn settings(edge_secret: &str) -> crate::settings::Settings {
        crate::settings::Settings {
            users_db: std::path::PathBuf::from("users.db"),
            listen_addr: "127.0.0.1:8080".parse().unwrap(),
            edge_secret: edge_secret.to_string(),
            upstream: "http://127.0.0.1:3000".parse().unwrap(),
            front_page_message: "m".into(),
            session_ttl_secs: 60,
            cookie_secure: true,
            monitor_addr: "127.0.0.1:8081".parse().unwrap(),
            monitor_passphrase_path: std::path::PathBuf::from("monitor-passphrase"),
            monitor_queue_len: 100,
            max_header_size: 16384,
            max_buf_size: 16384,
            max_connections: 100,
            upstream_max_buf_size: 65536,
        }
    }

    #[test]
    fn edge_secret_empty_is_none() {
        assert_eq!(Config::new(&settings(""), store()).edge_secret, None);
        assert_eq!(
            Config::new(&settings(&"s".repeat(40)), store()).edge_secret,
            Some("s".repeat(40))
        );
    }
}
