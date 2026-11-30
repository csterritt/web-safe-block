/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::response::{AppendHeaders, IntoResponse};
use axum::routing::any;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use web_safe_block::monitor::{self, EventQueue};
use web_safe_block::users::{self, UserStore};
use web_safe_block::{Config, Limits};

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Dummy upstream: echoes back the Cookie header and path; sets two
/// Set-Cookie headers, one of which targets `wsb_session`.
async fn spawn_upstream(hits: Arc<AtomicUsize>) -> String {
    async fn handler(
        hits: axum::extract::State<Arc<AtomicUsize>>,
        req: Request,
    ) -> impl IntoResponse {
        hits.fetch_add(1, Ordering::SeqCst);
        let cookie = req
            .headers()
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<none>")
            .to_string();
        let path = req
            .uri()
            .path_and_query()
            .map(|pq| pq.to_string())
            .unwrap_or_default();
        (
            AppendHeaders([
                (header::SET_COOKIE, "app=1; Path=/"),
                (header::SET_COOKIE, "wsb_session=evil; Path=/"),
            ]),
            format!("{cookie} {path}"),
        )
    }
    async fn cached() -> impl IntoResponse {
        (
            AppendHeaders([
                (header::CACHE_CONTROL, "public, max-age=300"),
                (
                    header::HeaderName::from_static("cdn-cache-control"),
                    "max-age=600",
                ),
            ]),
            "cached body",
        )
    }
    // Echo the forwarding headers the gate stamped.
    async fn echo_headers(req: Request) -> String {
        let h = req.headers();
        let get = |n: &str| {
            h.get(n)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        format!("{}|{}", get("x-forwarded-for"), get("x-forwarded-host"))
    }
    // Echo every received header so tests can see exactly what the gate
    // forwarded — and what it stripped.
    async fn dump_headers(req: Request) -> String {
        let mut lines: Vec<String> = req
            .headers()
            .iter()
            .map(|(n, v)| format!("{}: {}", n, v.to_str().unwrap_or("?")))
            .collect();
        lines.sort();
        lines.join("\n")
    }
    // Set-Cookie for wsb_session containing a non-UTF-8 (obs-text) byte.
    async fn raw_cookie() -> impl IntoResponse {
        (
            AppendHeaders([
                (
                    header::SET_COOKIE,
                    HeaderValue::from_bytes(b"wsb_session=evil; a=\xff").unwrap(),
                ),
                (
                    header::SET_COOKIE,
                    HeaderValue::from_static("app=1; Path=/"),
                ),
            ]),
            "raw",
        )
    }
    // Collect every request-body frame and report whether a trailers
    // frame arrived and how many data bytes did.
    async fn collect_frames(req: Request) -> String {
        use http_body_util::BodyExt;
        let mut body = req.into_body();
        let mut trailers = false;
        let mut data = 0usize;
        while let Some(f) = body.frame().await {
            match f {
                Ok(f) if f.is_trailers() => trailers = true,
                Ok(f) => data += f.into_data().map(|d| d.len()).unwrap_or(0),
                Err(_) => break,
            }
        }
        format!("trailers:{trailers} data:{data}")
    }
    let app = Router::new()
        .route("/cached", axum::routing::get(cached))
        .route("/headers", axum::routing::get(echo_headers))
        .route("/dump", axum::routing::get(dump_headers))
        .route("/rawcookie", axum::routing::get(raw_cookie))
        .route("/trailers", axum::routing::post(collect_frames))
        .fallback(any(handler))
        .with_state(hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// Fresh empty directory under the system temp dir.
fn temp_dir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "wsb-it-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Fresh users.db containing alice; returns its path.
fn user_db() -> PathBuf {
    let path = temp_dir().join(users::DB_FILE);
    let conn = users::open_for_add(&path).unwrap();
    users::add_users(
        &conn,
        "alice Correct-Horse-Battery-42\n".as_bytes(),
        &mut Vec::new(),
    )
    .unwrap();
    drop(conn);
    path
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_web-safe-block"))
}

async fn spawn_proxy(upstream: &str) -> SocketAddr {
    spawn_proxy_with_monitor(upstream, 100).await.0
}

/// Start the proxy plus a monitor thread; returns (proxy addr, monitor addr).
async fn spawn_proxy_with_monitor(upstream: &str, queue_len: usize) -> (SocketAddr, SocketAddr) {
    let (proxy, monitor, _db) = spawn_proxy_full(upstream, queue_len, Limits::default()).await;
    (proxy, monitor)
}

/// Start the proxy on an existing users.db; returns (proxy addr, monitor addr).
async fn spawn_proxy_on_db(
    upstream: &str,
    queue_len: usize,
    limits: Limits,
    db: &std::path::Path,
) -> (SocketAddr, SocketAddr) {
    let (addr, monitor_addr, _serve) = spawn_proxy_serve(
        upstream,
        queue_len,
        limits,
        db,
        None,
        std::future::pending(),
    )
    .await;
    (addr, monitor_addr)
}

/// Start the proxy on an existing users.db, serving until `shutdown`
/// resolves; returns (proxy addr, monitor addr, serve task).
async fn spawn_proxy_serve(
    upstream: &str,
    queue_len: usize,
    limits: Limits,
    db: &std::path::Path,
    edge_secret: Option<String>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> (SocketAddr, SocketAddr, tokio::task::JoinHandle<()>) {
    let events = Arc::new(EventQueue::new(queue_len));
    let monitor_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let monitor_addr = monitor_listener.local_addr().unwrap();
    monitor::spawn_monitor(
        monitor::MonitorListener::Tcp(monitor_listener),
        events.clone(),
        None,
    )
    .unwrap();
    let config = Config {
        users: Arc::new(UserStore::open(db).unwrap()),
        upstream: upstream.parse().unwrap(),
        front_page_message: "Site Description Here".into(),
        session_ttl: Duration::from_secs(600),
        cookie_secure: false,
        fail_delay: Duration::ZERO,
        limits,
        hash_slot: Arc::new(tokio::sync::Mutex::new(())),
        edge_secret,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = web_safe_block::build_router(config, events).unwrap();
    let serve = tokio::spawn(async move {
        web_safe_block::serve(listener, router, limits, shutdown)
            .await
            .unwrap()
    });
    (addr, monitor_addr, serve)
}

/// Start the proxy with custom limits on a fresh database;
/// returns (proxy addr, monitor addr, users.db path).
async fn spawn_proxy_full(
    upstream: &str,
    queue_len: usize,
    limits: Limits,
) -> (SocketAddr, SocketAddr, PathBuf) {
    let db = user_db();
    let (addr, monitor_addr) = spawn_proxy_on_db(upstream, queue_len, limits, &db).await;
    (addr, monitor_addr, db)
}

/// A raw-TCP keep-alive upstream that replies per path: `/big` and `/mid`
/// carry one oversized header block, anything else a plain 200.
async fn spawn_raw_upstream() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                loop {
                    let mut chunk = [0u8; 8192];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i;
                        }
                        match s.read(&mut chunk).await.unwrap() {
                            0 => return,
                            n => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    buf.drain(..head_end + 4);
                    let path = head.split_whitespace().nth(1).unwrap_or("/");
                    let resp = match path {
                        "/big" => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Big: {}\r\n\r\nok",
                            // Reads can overshoot the cap by spare Vec
                            // capacity (~2x buffered), so this is ~16x the
                            // limit, not merely over it.
                            "x".repeat(1024 * 1024)
                        ),
                        "/mid" => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Mid: {}\r\n\r\nok",
                            "y".repeat(32 * 1024)
                        ),
                        _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string(),
                    };
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    format!("http://{addr}")
}

struct MonitorClient {
    r: BufReader<std::net::TcpStream>,
    /// The `daily_counts` lines the monitor sends on connect, oldest first.
    daily: Vec<serde_json::Value>,
    /// First non-daily line read while draining the daily block.
    pending: Option<serde_json::Value>,
}

impl MonitorClient {
    fn connect(addr: SocketAddr) -> Self {
        let s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut m = MonitorClient {
            r: BufReader::new(s),
            daily: Vec::new(),
            pending: None,
        };
        let mut line = String::new();
        let n = m.r.read_line(&mut line).unwrap();
        assert!(n > 0, "monitor closed");
        let first: serde_json::Value = serde_json::from_str(&line).unwrap();
        if first["kind"] != "daily_counts" {
            // A busy-error line, or (shouldn't happen) a queued event.
            m.pending = Some(first);
            return m;
        }
        m.daily.push(first);
        // The rest of the daily block was already written in one write;
        // anything non-daily means the block ended.
        m.r.get_ref()
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        loop {
            let mut line = String::new();
            match m.r.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                    if v["kind"] == "daily_counts" {
                        m.daily.push(v);
                    } else {
                        m.pending = Some(v);
                        break;
                    }
                }
            }
        }
        m.r.get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        m
    }

    /// Next line, or None on EOF.
    fn line(&mut self) -> Option<String> {
        if let Some(v) = self.pending.take() {
            return Some(v.to_string());
        }
        let mut line = String::new();
        (self.r.read_line(&mut line).unwrap() > 0).then_some(line)
    }

    fn event(&mut self) -> serde_json::Value {
        if let Some(v) = self.pending.take() {
            return v;
        }
        serde_json::from_str(&self.line().expect("monitor closed")).unwrap()
    }
}

/// Connect once the previous monitor's slot has been released. Also returns
/// the first event if one arrives straight away.
fn connect_when_free(addr: SocketAddr) -> (MonitorClient, Option<serde_json::Value>) {
    for _ in 0..50 {
        let mut m = MonitorClient::connect(addr);
        match m.pending.take() {
            Some(v) if v.to_string().contains("already connected") => {
                std::thread::sleep(Duration::from_millis(100));
            }
            first => return (m, first),
        }
    }
    panic!("monitor slot never freed");
}

/// A client that half-closes (like `nc < /dev/null`) keeps receiving events.
#[tokio::test(flavor = "multi_thread")]
async fn monitor_half_closed_client() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 10).await;
    let mut m = MonitorClient::connect(monitor_addr);
    m.r.get_ref().shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(m.event()["kind"], "heartbeat");
    client()
        .get(format!("http://{proxy}/x"))
        .send()
        .await
        .unwrap();
    let e = m.event();
    assert_eq!(
        (&e["kind"], &e["path"]),
        (&"login_page".into(), &"/x".into())
    );
    let mut second = MonitorClient::connect(monitor_addr);
    assert!(second.line().unwrap().contains("already connected"));

    // After the half-closed client goes away, an event sent to it is not lost
    // and the slot is released without waiting for a heartbeat.
    drop(m);
    client()
        .get(format!("http://{proxy}/y"))
        .send()
        .await
        .unwrap();
    let start = std::time::Instant::now();
    let (_m, first) = connect_when_free(monitor_addr);
    assert!(start.elapsed() < Duration::from_secs(3));
    assert_eq!(first.expect("event redelivered")["path"], "/y");
}

#[tokio::test(flavor = "multi_thread")]
async fn monitor_reports() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 3).await;
    let base = format!("http://{proxy}");
    let client = client();
    let login = |phrase: &str| {
        client
            .post(format!("{base}/__wsb/login"))
            .header("CF-Connecting-IP", "198.51.100.7")
            .header(header::USER_AGENT, "wsb-test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(format!("user=alice&phrase={phrase}&next=%2F"))
            .send()
    };

    // No monitor: only the newest 3 of 5 events survive.
    for i in 0..5 {
        client.get(format!("{base}/p{i}")).send().await.unwrap();
    }
    let mut m = MonitorClient::connect(monitor_addr);
    for (seq, path) in [(3, "/p2"), (4, "/p3"), (5, "/p4")] {
        let e = m.event();
        assert_eq!(e["seq"], seq, "{e}");
        assert_eq!(e["path"], path);
        assert_eq!(e["kind"], "login_page");
        assert_eq!(e["status"], 401);
        assert_eq!(e["ip"], "127.0.0.1");
        assert_eq!(e["method"], "GET");
        assert!(e["user"].is_null());
        assert!(e["time"].as_str().unwrap().ends_with('Z'));
    }

    // A second monitor is turned away.
    let mut second = MonitorClient::connect(monitor_addr);
    assert!(second.line().unwrap().contains("already connected"));
    assert!(second.line().is_none());

    // Live events while connected.
    login("wrong").await.unwrap();
    let resp = login("Correct-Horse-Battery-42").await.unwrap();
    let cookie = set_cookie_values(&resp)[0]
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let authed = |path: &str| {
        client
            .get(format!("{base}{path}"))
            .header(header::COOKIE, cookie.clone())
            .send()
    };
    for (i, (kind, status, path, user)) in [
        ("login_failed", 401, "/__wsb/login", None),
        ("login_succeeded", 303, "/__wsb/login", Some("alice")),
    ]
    .into_iter()
    .enumerate()
    {
        let e = m.event();
        assert_eq!(e["seq"], 6 + i, "{e}");
        assert_eq!(e["kind"], kind, "{e}");
        assert_eq!(e["status"], status, "{e}");
        assert_eq!(e["path"], path, "{e}");
        assert_eq!(e["user"].as_str(), user, "{e}");
        assert_eq!(e["ip"], "198.51.100.7", "{e}");
        assert_eq!(e["user_agent"], "wsb-test", "{e}");
    }
    // One request at a time so the 3-slot queue never overflows.
    let mut check = |kind: &str, status: u16, path: &str, user: Option<&str>| {
        let e = m.event();
        assert_eq!(e["kind"], kind, "{e}");
        assert_eq!(e["status"], status, "{e}");
        assert_eq!(e["path"], path, "{e}");
        assert_eq!(e["user"].as_str(), user, "{e}");
    };
    authed("/foo?x=1").await.unwrap();
    // The query itself is never reported; a '?' marks that one was present.
    check("proxied", 200, "/foo?", Some("alice"));
    authed("/__wsb/logout").await.unwrap();
    check("logout_page", 200, "/__wsb/logout", Some("alice"));
    client
        .post(format!("{base}/__wsb/logout"))
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, cookie.clone())
        .send()
        .await
        .unwrap();
    check("logout", 303, "/__wsb/logout", Some("alice"));
    let get = |path: &str| client.get(format!("{base}{path}")).send();
    get("/__wsb/nope").await.unwrap();
    check("reserved", 404, "/__wsb/nope", None);
    get("/__wsb/login").await.unwrap();
    check("login_page", 303, "/__wsb/login", None);

    // Reconnect: consumed events are not redelivered.
    drop(m);
    let (mut m, first) = connect_when_free(monitor_addr);
    assert!(first.is_none(), "{first:?}");
    client.get(format!("{base}/after")).send().await.unwrap();
    let e = m.event();
    assert_eq!(e["path"], "/after", "{e}");
    assert_eq!(e["seq"], 13);
}

/// The monitor's opening block is today's counters; queued events follow it.
#[tokio::test(flavor = "multi_thread")]
async fn monitor_daily_counts() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 100).await;
    let base = format!("http://{proxy}");
    let client = client();

    // An unauthenticated probe on a non-root path, a failed login, a good one.
    client.get(format!("{base}/wp-admin")).send().await.unwrap();
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=wrong&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    login_token(&client, &base).await;

    let mut m = MonitorClient::connect(monitor_addr);
    assert_eq!(m.daily.len(), 1, "{:?}", m.daily);
    let today = &m.daily[0];
    assert_eq!(today["kind"], "daily_counts");
    assert_eq!(today["final"], false);
    let counts = &today["counts"];
    assert_eq!(counts["login_succeeded"], 1);
    assert_eq!(counts["login_failed"], 1);
    assert_eq!(counts["unauth_non_root"], 1);

    // The queued events arrive after the daily block, in order.
    let kinds: Vec<serde_json::Value> = (0..3).map(|_| m.event()["kind"].clone()).collect();
    assert_eq!(
        kinds,
        ["login_page", "login_failed", "login_succeeded"],
        "{kinds:?}"
    );
}

fn set_cookie_values(resp: &reqwest::Response) -> Vec<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn end_to_end() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits.clone()).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();

    // a. unauthenticated GET -> 401 login page, upstream untouched
    let resp = client.get(format!("{base}/foo?x=1")).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    let body = resp.text().await.unwrap();
    assert!(body.contains("name=\"user\""), "body: {body}");
    assert!(body.contains("name=\"phrase\""), "body: {body}");
    assert!(body.contains("Submit"));
    assert!(body.contains("/foo?x=1"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // b. wrong phrase -> 401 "Incorrect user name or phrase", no Set-Cookie
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=wrong&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert!(set_cookie_values(&resp).is_empty());
    let body = resp.text().await.unwrap();
    assert!(body.contains("Incorrect user name or phrase"));

    // b2. correct phrase with the wrong user name -> 401 too
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=carol&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert!(set_cookie_values(&resp).is_empty());

    // c. correct phrase (padded) -> 303 + session cookie
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=++CORRECT-HORSE-BATTERY-42++%0A&next=%2Ffoo%3Fx%3D1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/foo?x=1");
    let cookies = set_cookie_values(&resp);
    assert_eq!(cookies.len(), 1, "cookies: {cookies:?}");
    let sc = &cookies[0];
    assert!(sc.starts_with("wsb_session="));
    let token = sc
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("wsb_session=")
        .unwrap();
    assert_eq!(token.len(), 64);
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(sc.contains("HttpOnly"));
    assert!(sc.contains("SameSite=Lax"));
    assert!(sc.contains("Path=/"));
    assert!(!sc.contains("Secure"));

    // d. authed GET -> forwarded, wsb_session stripped, evil Set-Cookie dropped
    let resp = client
        .get(format!("{base}/foo"))
        .header(
            header::COOKIE,
            format!("other=1; wsb_session={token}; more=2"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cookies = set_cookie_values(&resp);
    let body = resp.text().await.unwrap();
    assert!(body.contains("other=1; more=2"), "body: {body}");
    assert!(!body.contains("wsb_session"), "body: {body}");
    assert!(
        cookies.iter().any(|c| c.starts_with("app=1")),
        "{cookies:?}"
    );
    assert!(
        !cookies.iter().any(|c| c.contains("wsb_session=evil")),
        "{cookies:?}"
    );

    // e. bogus token -> 401
    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, "wsb_session=deadbeef")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let body = resp.text().await.unwrap();
    assert!(body.contains("name=\"phrase\""));

    // e2. upstream caching headers are rewritten for shared caches.
    let resp = client
        .get(format!("{base}/cached"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "private, max-age=300"
    );
    assert!(resp.headers().get("cdn-cache-control").is_none());

    // f. GET logout -> log-out form, session unchanged; POST logs out
    let resp = client
        .get(format!("{base}/__wsb/logout"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("Log out"), "body: {body}");
    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = client
        .post(format!("{base}/__wsb/logout"))
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    let cookies = set_cookie_values(&resp);
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].contains("Max-Age=0"));
    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

// With `edge_secret = ""` (as everywhere in these tests), the loopback
// peer is trusted and CF-Connecting-IP keys the rate limit — that is the
// empty-secret contract; edge_secret_gates_and_trusts_cf_ip covers the
// shared-secret mode.
#[tokio::test]
async fn rate_limit() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let ip = "203.0.113.99";

    for _ in 0..10 {
        let resp = client
            .post(format!("{base}/__wsb/login"))
            .header("CF-Connecting-IP", ip)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body("user=alice&phrase=wrong&next=%2F")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }
    // 11th attempt, even with the correct phrase, is rate-limited
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header("CF-Connecting-IP", ip)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    let body = resp.text().await.unwrap();
    assert!(body.contains("Too many attempts"));

    // a different key is unaffected
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header("CF-Connecting-IP", "203.0.113.100")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
}

/// With `edge_secret` set, every request must carry exactly one matching
/// X-WSB-Edge-Auth or it is 403 (reported as `forbidden`); a matching
/// request trusts CF-Connecting-IP regardless of the peer address, and
/// the edge header is never forwarded upstream.
#[tokio::test]
async fn edge_secret_gates_and_trusts_cf_ip() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let db = user_db();
    let secret = "e".repeat(40);
    let (proxy, monitor_addr, _serve) = spawn_proxy_serve(
        &upstream,
        10,
        Limits::default(),
        &db,
        Some(secret.clone()),
        std::future::pending(),
    )
    .await;
    let base = format!("http://{proxy}");
    let client = client();
    let mut monitor = MonitorClient::connect(monitor_addr);

    // Missing header → 403 on every path, including /robots.txt and /__wsb/*.
    for path in ["/", "/robots.txt", "/__wsb/login"] {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 403, "{path}");
    }
    // A wrong value, and a duplicated (even correct) value → 403.
    let resp = client
        .get(format!("{base}/"))
        .header("x-wsb-edge-auth", "wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let resp = client
        .get(format!("{base}/"))
        .header("x-wsb-edge-auth", &secret)
        .header("x-wsb-edge-auth", &secret)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    for _ in 0..5 {
        assert_eq!(monitor.event()["kind"], "forbidden");
    }

    // Correct header: CF-Connecting-IP is trusted for the event ip and the
    // stamped X-Forwarded-For, and the edge header never reaches upstream.
    let cf = "198.51.100.9";
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header("x-wsb-edge-auth", &secret)
        .header("cf-connecting-ip", cf)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    let token = set_cookie_values(&resp)[0]
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("wsb_session=")
        .unwrap()
        .to_string();
    let event = monitor.event();
    assert_eq!(event["kind"], "login_succeeded");
    assert_eq!(event["ip"], cf);

    let resp = client
        .get(format!("{base}/dump"))
        .header("x-wsb-edge-auth", &secret)
        .header(header::COOKIE, format!("wsb_session={token}"))
        .header("cf-connecting-ip", cf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains(&format!("x-forwarded-for: {cf}")), "{body}");
    assert!(
        !body.contains("x-wsb-edge-auth"),
        "edge header leaked: {body}"
    );

    // The login rate limit is keyed on the trusted CF IP: 10 failures
    // from one CF IP get 429 while another CF IP is unaffected.
    let cf = "203.0.113.50";
    for _ in 0..10 {
        let resp = client
            .post(format!("{base}/__wsb/login"))
            .header("x-wsb-edge-auth", &secret)
            .header("cf-connecting-ip", cf)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body("user=alice&phrase=wrong&next=%2F")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header("x-wsb-edge-auth", &secret)
        .header("cf-connecting-ip", cf)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header("x-wsb-edge-auth", &secret)
        .header("cf-connecting-ip", "203.0.113.51")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=wrong&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

/// The global failure budget caps total failed logins across all client
/// IPs: forged CF-Connecting-IP values cannot buy more guesses. A
/// successful (or errored) attempt refunds its global reservation.
#[tokio::test]
async fn global_login_failure_budget() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let limits = Limits {
        max_global_failures: 3,
        global_failure_window: Duration::from_secs(60),
        ..Limits::default()
    };
    let (proxy, monitor_addr, _db) = spawn_proxy_full(&upstream, 100, limits).await;
    let base = format!("http://{proxy}");
    let client = client();
    let mut monitor = MonitorClient::connect(monitor_addr);

    let login = |cf: &str, phrase: &str| {
        let client = client.clone();
        let base = base.clone();
        let cf = cf.to_string();
        let phrase = phrase.to_string();
        async move {
            client
                .post(format!("{base}/__wsb/login"))
                .header("CF-Connecting-IP", cf)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("sec-fetch-site", "same-origin")
                .body(format!("user=alice&phrase={phrase}&next=%2F"))
                .send()
                .await
                .unwrap()
        }
    };

    // 3 failures from 3 different IPs fill the global budget; the 4th IP's
    // attempt is refused 429 with kind login_throttled.
    for i in 0..3 {
        let resp = login(&format!("203.0.113.{i}"), "wrong").await;
        assert_eq!(resp.status(), 401);
    }
    let resp = login("203.0.113.9", "wrong").await;
    assert_eq!(resp.status(), 429);
    let kinds: Vec<String> = (0..4)
        .map(|_| monitor.event()["kind"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        kinds,
        [
            "login_failed",
            "login_failed",
            "login_failed",
            "login_throttled"
        ],
        "{kinds:?}"
    );
}

/// `upstream_max_buf_size` (64 KiB default) bounds the buffer an upstream
/// connection grows: a header block far over it gets the client a 502
/// without breaking the pool, while ~32 KiB is accepted.
#[tokio::test]
async fn upstream_response_header_buf_limit() {
    let upstream = spawn_raw_upstream().await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;
    let get = |path: &str| {
        client
            .get(format!("{base}{path}"))
            .header(header::COOKIE, format!("wsb_session={token}"))
    };

    // ~100 KiB header does not fit the 64 KiB upstream buffer → 502.
    let resp = get("/big").send().await.unwrap();
    assert_eq!(resp.status(), 502);
    // The pool survives: a plain request still gets through.
    let resp = get("/ok").send().await.unwrap();
    assert_eq!(resp.status(), 200);
    // ~32 KiB fits and is delivered intact.
    let resp = get("/mid").send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().contains_key("x-mid"));

    // With the buffer clamped to the 8192 minimum, even /mid is a 502.
    let limits = Limits {
        upstream_max_buf_size: 8192,
        ..Limits::default()
    };
    let proxy2 = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base2 = format!("http://{proxy2}");
    let token = login_token(&client, &base2).await;
    let resp = client
        .get(format!("{base2}/mid"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
}

#[tokio::test]
async fn global_budget_success_refunds() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let limits = Limits {
        max_global_failures: 3,
        global_failure_window: Duration::from_secs(60),
        ..Limits::default()
    };
    let (proxy, _monitor_addr, _db) = spawn_proxy_full(&upstream, 100, limits).await;
    let base = format!("http://{proxy}");
    let client = client();
    let mut i = 0;
    let mut login = |phrase: &str| {
        i += 1;
        client
            .post(format!("{base}/__wsb/login"))
            .header("CF-Connecting-IP", format!("203.0.113.{i}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(format!("user=alice&phrase={phrase}&next=%2F"))
            .send()
    };

    // 2 failures, a success (refunds its global reservation), 1 more
    // failure: all allowed — only failures count toward the 3.
    for phrase in ["wrong", "wrong", "Correct-Horse-Battery-42", "wrong"] {
        let expected = if phrase == "wrong" { 401 } else { 303 };
        let resp = login(phrase).await.unwrap();
        assert_eq!(resp.status(), expected, "{phrase}");
    }
    // Budget holds 3 failures now; the next attempt is throttled.
    let resp = login("wrong").await.unwrap();
    assert_eq!(resp.status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_is_atomic() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let mut handles = Vec::new();
    for _ in 0..30 {
        let (client, base) = (client.clone(), base.clone());
        handles.push(tokio::spawn(async move {
            client
                .post(format!("{base}/__wsb/login"))
                .header("CF-Connecting-IP", "203.0.113.77")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("sec-fetch-site", "same-origin")
                .body("user=alice&phrase=wrong&next=%2F")
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    let mut counts = (0, 0);
    for h in handles {
        match h.await.unwrap().as_u16() {
            401 => counts.0 += 1,
            429 => counts.1 += 1,
            s => panic!("unexpected status {s}"),
        }
    }
    assert_eq!(counts, (10, 20));
}

#[tokio::test]
async fn per_user_session_cap() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let limits = Limits {
        max_sessions_per_user: 2,
        ..Limits::default()
    };
    let (proxy, ..) = spawn_proxy_full(&upstream, 100, limits).await;
    let base = format!("http://{proxy}");
    let client = client();
    let mut tokens = Vec::new();
    for _ in 0..3 {
        let resp = client
            .post(format!("{base}/__wsb/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 303);
        let sc = set_cookie_values(&resp)[0].clone();
        tokens.push(
            sc.split(';')
                .next()
                .unwrap()
                .strip_prefix("wsb_session=")
                .unwrap()
                .to_string(),
        );
    }
    for (i, token) in tokens.iter().enumerate() {
        let resp = client
            .get(format!("{base}/foo"))
            .header(header::COOKIE, format!("wsb_session={token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            if i == 0 { 401 } else { 200 },
            "{i}"
        );
    }
}

/// POST the login form; returns the raw wsb_session token.
async fn login_token(client: &reqwest::Client, base: &str) -> String {
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    set_cookie_values(&resp)[0]
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("wsb_session=")
        .unwrap()
        .to_string()
}

async fn token_status(client: &reqwest::Client, base: &str, token: &str) -> u16 {
    client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

// Kept independent of the crate's to_hex so it stays an oracle for the
// cookie_string format stored in the sessions table.
fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test]
async fn sessions_survive_restart() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let db = user_db();
    let (proxy, _) = spawn_proxy_on_db(&upstream, 100, Limits::default(), &db).await;
    let client = client();
    let token = login_token(&client, &format!("http://{proxy}")).await;
    assert_eq!(
        token_status(&client, &format!("http://{proxy}"), &token).await,
        200
    );

    // A second router on the same database — a "restart" — accepts the token.
    let (proxy2, _) = spawn_proxy_on_db(&upstream, 100, Limits::default(), &db).await;
    assert_eq!(
        token_status(&client, &format!("http://{proxy2}"), &token).await,
        200
    );
}

#[tokio::test]
async fn fourth_login_evicts_oldest() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, _, db) = spawn_proxy_full(&upstream, 100, Limits::default()).await;
    let base = format!("http://{proxy}");
    let client = client();
    let mut tokens = Vec::new();
    for _ in 0..4 {
        tokens.push(login_token(&client, &base).await);
    }
    for (i, token) in tokens.iter().enumerate() {
        let status = token_status(&client, &base, token).await;
        assert_eq!(status, if i == 0 { 401 } else { 200 }, "token {i}");
    }

    // The table holds the three newest sessions as SHA-256 hashes only.
    let conn = users::open_for_remove(&db).unwrap();
    let mut rows: Vec<(String, String)> = conn
        .prepare("SELECT user_name, cookie_string FROM sessions")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    rows.sort();
    assert_eq!(rows.len(), 3);
    let hashes: Vec<String> = tokens[1..].iter().map(|t| sha256_hex(t)).collect();
    for (user, cookie) in &rows {
        assert_eq!(user, "alice");
        assert!(hashes.contains(cookie), "{cookie} not a live token hash");
    }
    assert!(!rows.iter().any(|(_, c)| *c == sha256_hex(&tokens[0])));
    // No raw token is ever stored.
    for token in &tokens {
        assert!(!rows.iter().any(|(_, c)| c == token));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn remove_user_invalidates_sessions() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let limits = Limits {
        purge_interval: Duration::from_millis(200),
        ..Limits::default()
    };
    let (proxy, _, db) = spawn_proxy_full(&upstream, 100, limits).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;
    assert_eq!(token_status(&client, &base, &token).await, 200);

    let conn = users::open_for_remove(&db).unwrap();
    assert!(users::remove_user(&conn, "alice").unwrap());
    drop(conn);

    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(token_status(&client, &base, &token).await, 401);
    let conn = users::open_for_remove(&db).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_upstream_times_out() {
    // Accept connections but never respond.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let limits = Limits {
        upstream_response_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let (proxy, ..) = spawn_proxy_full(&upstream, 100, limits).await;
    let base = format!("http://{proxy}");
    let client = client();
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    let cookie = set_cookie_values(&resp)[0]
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let start = std::time::Instant::now();
    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 504);
    assert_eq!(resp.text().await.unwrap(), "Gateway Timeout");
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn cross_site_posts_rejected() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();

    // Log in to get a session.
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    let cookie = set_cookie_values(&resp)[0]
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Cross-site POST logout: 403, session untouched.
    let resp = client
        .post(format!("{base}/__wsb/logout"))
        .header(header::COOKIE, cookie.clone())
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, cookie.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Cross-site POST login via Origin mismatch: 403.
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("origin", "http://evil.example")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(resp.text().await.unwrap(), "Forbidden");

    // A POST with neither Sec-Fetch-Site nor Origin fails closed: 403.
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(resp.text().await.unwrap(), "Forbidden");

    // Same-site POST logout still works.
    let resp = client
        .post(format!("{base}/__wsb/logout"))
        .header(header::COOKIE, cookie.clone())
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
}

fn run_add_user(dir: &PathBuf, input: &str) -> std::process::Output {
    let mut child = bin()
        .arg("add-user")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// The phrase used for the monitor in CLI tests (meets the strength rules).
const MONITOR_PHRASE: &str = "monitor test phrase 99!";

fn run_set_monitor_passphrase(dir: &PathBuf, input: &str) -> std::process::Output {
    let mut child = bin()
        .arg("set-monitor-passphrase")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn serve_fails_with(dir: &PathBuf, needle: &str) {
    let out = bin().arg("serve").current_dir(dir).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(needle), "stderr: {stderr}");
    assert!(stderr.contains("add-user"), "stderr: {stderr}");
}

/// Fresh temp dir with a default ./config.toml written by `write-config`.
fn config_dir() -> PathBuf {
    let dir = temp_dir();
    let out = bin()
        .arg("write-config")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    dir
}

fn edit_config(path: &PathBuf, key: &str, line: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    let text: Vec<&str> = text
        .lines()
        .map(|l| {
            if l.starts_with(&format!("{key} =")) {
                line
            } else {
                l
            }
        })
        .collect();
    std::fs::write(path, text.join("\n")).unwrap();
}

#[test]
fn cli_usage() {
    for args in [
        &[][..],
        &["bogus"][..],
        &["serve", "extra"][..],
        &["-c"][..],
        &["serve", "-c"][..],
        &["-c", "x.toml"][..],
    ] {
        let out = bin().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("usage:"));
    }
    // A non-UTF-8 argument exits 2 with usage — no panic on args().
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let out = bin()
            .arg(std::ffi::OsString::from_vec(vec![0x66, 0x80]))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("usage:"));
    }
}

#[test]
fn cli_requires_config() {
    let dir = temp_dir();
    for cmd in ["serve", "add-user", "set-monitor-passphrase"] {
        let out = bin().arg(cmd).current_dir(&dir).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{cmd}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("config file config.toml not found"),
            "{stderr}"
        );
        assert!(stderr.contains("web-safe-block write-config"), "{stderr}");
    }
    assert!(!dir.join(users::DB_FILE).exists());

    // A config missing a setting is rejected, naming the setting.
    let out = bin()
        .arg("write-config")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    edit_config(&dir.join("config.toml"), "upstream", "");
    let out = bin().arg("serve").current_dir(&dir).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("upstream"), "{stderr}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_write_config_and_c_flag() {
    let dir = temp_dir();
    std::fs::create_dir(dir.join("sub")).unwrap();
    let write = || {
        bin()
            .args(["-c", "sub/my.toml", "write-config"])
            .current_dir(&dir)
            .output()
            .unwrap()
    };
    assert!(write().status.success());
    let written = std::fs::read_to_string(dir.join("sub/my.toml")).unwrap();
    assert_eq!(written, web_safe_block::settings::DEFAULT_CONFIG);
    assert!(!dir.join("config.toml").exists());

    // Refuses to overwrite.
    std::fs::write(dir.join("sub/my.toml"), format!("{written}# mine\n")).unwrap();
    let out = write();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert!(
        std::fs::read_to_string(dir.join("sub/my.toml"))
            .unwrap()
            .ends_with("# mine\n")
    );

    // users_db is relative to the config file's directory.
    let mut child = bin()
        .args(["add-user", "-c", "sub/my.toml"])
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"alice Correct-Horse-Battery-42\n")
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    assert!(dir.join("sub").join(users::DB_FILE).exists());
    assert!(!dir.join(users::DB_FILE).exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_serve_requires_users() {
    let dir = config_dir();
    serve_fails_with(&dir, "no users database");
    // add-user with only bad/blank lines creates the db but adds nobody
    let out = run_add_user(&dir, "\nnophrase\n");
    assert!(!out.status.success());
    assert!(dir.join(users::DB_FILE).exists());
    serve_fails_with(&dir, "has no users");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_monitor_must_be_loopback() {
    let dir = config_dir();
    assert!(
        run_add_user(&dir, "alice Correct-Horse-Battery-42\n")
            .status
            .success()
    );
    edit_config(
        &dir.join("config.toml"),
        "monitor_addr",
        "monitor_addr = \"0.0.0.0:0\"",
    );
    let out = bin().arg("serve").current_dir(&dir).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("monitor_addr must be a loopback"),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Spawn `serve` and return the child plus the address on its
/// "monitor on ADDR (...)" line.
fn spawn_serve_monitor(dir: &PathBuf) -> (std::process::Child, SocketAddr) {
    let mut child = bin()
        .arg("serve")
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut r = BufReader::new(child.stdout.take().unwrap());
    let mut found = None;
    for _ in 0..10 {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if let Some((_, rest)) = line.split_once("monitor on ") {
            found = Some(rest.split_whitespace().next().unwrap().parse().unwrap());
            break;
        }
    }
    match found {
        Some(addr) => {
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut r, &mut std::io::sink());
            });
            (child, addr)
        }
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("serve printed no 'monitor on' line");
        }
    }
}

/// A TCP monitor refuses to start without a pass phrase; with the file in
/// place it serves `daily_counts` only after the phrase is sent.
#[test]
fn cli_tcp_monitor_passphrase() {
    let dir = config_dir();
    assert!(
        run_add_user(&dir, "alice Correct-Horse-Battery-42\n")
            .status
            .success()
    );
    // The default config's monitor is TCP: serve refuses without the file.
    let out = bin().arg("serve").current_dir(&dir).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("is a TCP port, which needs a monitor pass phrase"),
        "{stderr}"
    );
    assert!(stderr.contains("set-monitor-passphrase"), "{stderr}");

    // A weak phrase is refused and writes nothing.
    let out = run_set_monitor_passphrase(&dir, "short\n");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("too weak"), "{stderr}");
    assert!(!dir.join("monitor-passphrase").exists());

    let out = run_set_monitor_passphrase(&dir, &format!("{MONITOR_PHRASE}\n"));
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("monitor-passphrase").exists());

    edit_config(
        &dir.join("config.toml"),
        "monitor_addr",
        "monitor_addr = \"127.0.0.1:0\"",
    );
    edit_config(
        &dir.join("config.toml"),
        "listen_addr",
        "listen_addr = \"127.0.0.1:0\"",
    );
    let (mut child, mon) = spawn_serve_monitor(&dir);

    let read_line = |r: &mut BufReader<std::net::TcpStream>| {
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        line
    };
    // A wrong phrase gets the failure line and a close.
    let s = std::net::TcpStream::connect(mon).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut r = BufReader::new(s.try_clone().unwrap());
    assert!(read_line(&mut r).contains("auth_required"));
    (&s).write_all(b"a wrong phrase 000?\n").unwrap();
    assert!(read_line(&mut r).contains("authentication failed"));
    assert_eq!(read_line(&mut r), "");
    // The right phrase gets daily_counts.
    let s = std::net::TcpStream::connect(mon).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut r = BufReader::new(s.try_clone().unwrap());
    assert!(read_line(&mut r).contains("auth_required"));
    (&s).write_all(format!("{MONITOR_PHRASE}\n").as_bytes())
        .unwrap();
    assert!(read_line(&mut r).contains("\"daily_counts\""));

    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_add_user() {
    let dir = config_dir();
    let out = run_add_user(
        &dir,
        "alice Open Sesame Number Forty 4!\nadmin-bob  Big Secret Phrase Number 99!\n",
    );
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("added 2 user(s), skipped 0"));

    // second run: duplicate names (any case) are skipped; a shared phrase is fine
    let out = run_add_user(
        &dir,
        "alice Another Good Phrase 77!\nALICE Another Fine Phrase 88!\ncarol OPENSESAME NUMBER FORTY 4!\ndave Fine But Good Enough 88!\n",
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("user 'alice' already exists"), "{stderr}");
    assert!(stderr.contains("user 'ALICE' already exists"), "{stderr}");
    assert!(stderr.contains("added 2 user(s), skipped 2"), "{stderr}");

    let store = UserStore::open(&dir.join(users::DB_FILE)).unwrap();
    assert!(
        store
            .lookup("admin-bob", "big secret phrase number 99!")
            .unwrap()
            .unwrap()
            .is_admin
    );
    assert!(
        !store
            .lookup("alice", "open sesame number forty 4!")
            .unwrap()
            .unwrap()
            .is_admin
    );
    // carol shares alice's phrase and logs in with it too.
    assert_eq!(
        store
            .lookup("carol", "open sesame number forty 4!")
            .unwrap()
            .unwrap()
            .name,
        "carol"
    );
    assert_eq!(
        store
            .lookup("dave", "fine but good enough 88!")
            .unwrap()
            .unwrap()
            .name,
        "dave"
    );
    assert!(
        store
            .lookup("alice", "another good phrase 77!")
            .unwrap()
            .is_none()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_remove_user() {
    let dir = config_dir();
    let out = run_add_user(
        &dir,
        "alice Correct-Horse-Battery-42\nadmin-bob Big Secret Phrase Number 99!\n",
    );
    assert!(out.status.success(), "{out:?}");

    // Missing name -> usage error; unknown name -> failure.
    let out = bin().arg("remove-user").current_dir(&dir).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = bin()
        .args(["remove-user", "carol"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no user named 'carol'"), "{stderr}");

    // Removing alice leaves bob; alice's phrase no longer resolves.
    let out = bin()
        .args(["remove-user", "alice"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("removed user 'alice'"));
    let store = UserStore::open(&dir.join(users::DB_FILE)).unwrap();
    assert!(
        store
            .lookup("alice", "correct-horse-battery-42")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .lookup("admin-bob", "big secret phrase number 99!")
            .unwrap()
            .is_some()
    );

    // Removing the last user leaves a database `serve` refuses.
    let out = bin()
        .args(["remove-user", "admin-bob"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    serve_fails_with(&dir, "has no users");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_list_users() {
    let dir = config_dir();

    // No database yet -> error.
    let out = bin().arg("list-users").current_dir(&dir).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no users database"), "{stderr}");

    // A database that exists but has no users -> the same failure as serve.
    let out = run_add_user(&dir, "weak x\n");
    assert!(!out.status.success());
    let out = bin().arg("list-users").current_dir(&dir).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("has no users"), "{stderr}");

    run_add_user(
        &dir,
        "alice Correct-Horse-Battery-42\nadmin-bob Big Secret Phrase Number 99!\n",
    );
    let out = bin().arg("list-users").current_dir(&dir).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, ["admin-bob\ttrue", "alice\tfalse"], "{stdout}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A users_db path that is a dangling symlink is never followed: SQLite
/// would otherwise create the uncontrolled target.
#[cfg(unix)]
#[test]
fn cli_dangling_symlink_users_db() {
    let dir = config_dir();
    let target = dir.join("real-users.db");
    std::os::unix::fs::symlink(&target, dir.join(users::DB_FILE)).unwrap();
    let out = run_add_user(&dir, "alice Correct-Horse-Battery-42\n");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("dangling symlink"), "{stderr}");
    assert!(!target.exists(), "symlink target must not be created");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn upgrade_requests_get_501() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits.clone()).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();

    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    let cookie = set_cookie_values(&resp)[0]
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Authenticated upgrade attempt -> 501, nothing forwarded upstream.
    let resp = client
        .get(format!("{base}/ws"))
        .header(header::COOKIE, cookie)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "upgrade")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 501);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn monitor_truncates_oversized_fields() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 10).await;
    let mut m = MonitorClient::connect(monitor_addr);
    client()
        .get(format!("http://{proxy}/x"))
        .header(header::USER_AGENT, "a".repeat(10_000))
        .send()
        .await
        .unwrap();
    let e = m.event();
    assert_eq!(e["kind"], "login_page", "{e}");
    assert_eq!(e["user_agent"].as_str().unwrap().len(), 512, "{e}");
    assert_eq!(e["truncated"], true, "{e}");
}

/// Log-out reports failure (and keeps the session) while users.db cannot be
/// written; it succeeds once the write goes through.
#[tokio::test(flavor = "multi_thread")]
async fn logout_waits_for_durable_revoke() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, _, db) = spawn_proxy_full(&upstream, 100, Limits::default()).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    // Hold a write transaction on another connection past the 5s busy timeout.
    let db_path = db.clone();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let conn = users::open_for_remove(&db_path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        locked_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_secs(6));
        conn.execute_batch("ROLLBACK").unwrap();
    });
    locked_rx.recv().unwrap();

    let resp = client
        .post(format!("{base}/__wsb/logout"))
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 500);
    assert!(
        !set_cookie_values(&resp)
            .iter()
            .any(|c| c.contains("Max-Age=0")),
        "cookie must not be cleared on failure"
    );
    assert!(resp.text().await.unwrap().contains("Log out failed"));
    // The session is still valid.
    assert_eq!(token_status(&client, &base, &token).await, 200);

    holder.join().unwrap();
    let resp = client
        .post(format!("{base}/__wsb/logout"))
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    assert_eq!(token_status(&client, &base, &token).await, 401);

    // A fresh router ("restart") on the same db: the token stays revoked.
    let (proxy2, _) = spawn_proxy_on_db(&upstream, 100, Limits::default(), &db).await;
    assert_eq!(
        token_status(&client, &format!("http://{proxy2}"), &token).await,
        401
    );
}

/// A session write waiting on a locked database does not delay unrelated
/// authenticated traffic.
#[tokio::test(flavor = "multi_thread")]
async fn session_db_contention_does_not_block_requests() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits).await;
    let (proxy, _, db) = spawn_proxy_full(&upstream, 100, Limits::default()).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let db_path = db.clone();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let conn = users::open_for_remove(&db_path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        locked_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        conn.execute_batch("COMMIT").unwrap();
    });
    locked_rx.recv().unwrap();

    // A second login waits on the database; an authenticated GET does not.
    let c2 = client.clone();
    let b2 = base.clone();
    let login = tokio::spawn(async move {
        c2.post(format!("{b2}/__wsb/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
            .send()
            .await
            .unwrap()
            .status()
    });
    let start = std::time::Instant::now();
    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "GET stalled {:?} behind the login's db wait",
        start.elapsed()
    );
    assert_eq!(login.await.unwrap(), 303);
    holder.join().unwrap();
}

/// Spawn `serve` with piped stdout and return the child plus the address it
/// reports on its "listening on ADDR, ..." line — no port guessing, so a
/// restarted child may land on a different port.
fn spawn_serve_bound(dir: &PathBuf) -> (std::process::Child, SocketAddr) {
    let mut child = bin()
        .arg("serve")
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut r = BufReader::new(child.stdout.take().unwrap());
    let mut found = None;
    for _ in 0..10 {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if let Some((_, rest)) = line.split_once("listening on ") {
            found = Some(rest.split(',').next().unwrap().trim().parse().unwrap());
            break;
        }
    }
    match found {
        Some(addr) => {
            // Keep draining stdout: the child logs logins there, and a
            // closed read end would make println! fail mid-request.
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut r, &mut std::io::sink());
            });
            (child, addr)
        }
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("serve printed no 'listening on' line");
        }
    }
}

/// A real process restart preserves the persisted creation order: after a
/// fourth login the oldest session is the one evicted.
#[tokio::test(flavor = "multi_thread")]
async fn restart_keeps_eviction_order() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let dir = config_dir();
    let out = run_add_user(&dir, "alice Correct-Horse-Battery-42\n");
    assert!(out.status.success(), "{out:?}");
    // Port 0: the child picks a free port and prints it, so there is no
    // bind race between probe and listen.
    let config = dir.join("config.toml");
    edit_config(&config, "listen_addr", "listen_addr = \"127.0.0.1:0\"");
    edit_config(&config, "monitor_addr", "monitor_addr = \"127.0.0.1:0\"");
    edit_config(&config, "upstream", &format!("upstream = \"{upstream}\""));
    edit_config(&config, "cookie_secure", "cookie_secure = false");
    // The TCP monitor needs a pass phrase file next to the config.
    let out = run_set_monitor_passphrase(&dir, &format!("{MONITOR_PHRASE}\n"));
    assert!(out.status.success(), "{out:?}");
    let client = client();

    let (mut child, addr) = spawn_serve_bound(&dir);
    let base = format!("http://{addr}");
    let mut tokens = Vec::new();
    for _ in 0..3 {
        tokens.push(login_token(&client, &base).await);
    }
    child.kill().unwrap();
    child.wait().unwrap();

    let conn = users::open_for_remove(&dir.join(users::DB_FILE)).unwrap();
    let created: Vec<i64> = conn
        .prepare("SELECT created FROM sessions ORDER BY created")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    drop(conn);
    assert_eq!(created.len(), 3);
    assert!(
        created[0] < created[1] && created[1] < created[2],
        "created stamps distinct and increasing: {created:?}"
    );

    let (mut child, addr) = spawn_serve_bound(&dir);
    let base = format!("http://{addr}");
    tokens.push(login_token(&client, &base).await);
    for (i, token) in tokens.iter().enumerate() {
        assert_eq!(
            token_status(&client, &base, token).await,
            if i == 0 { 401 } else { 200 },
            "token {i}"
        );
    }
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn cli_db_file_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir();
    // add-user under a permissive umask still creates a 0600 db.
    let mut child = Command::new("sh")
        .arg("-c")
        .arg("umask 022; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_web-safe-block"))
        .arg("add-user")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"alice Correct-Horse-Battery-42\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let db = dir.join(users::DB_FILE);
    assert_eq!(db.metadata().unwrap().permissions().mode() & 0o777, 0o600);

    // A looser existing file warns but is never chmodded.
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = run_add_user(&dir, "bob Another Fine Phrase 77!\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("accessible to other users"), "{stderr}");
    assert!(stderr.contains("mode 0644"), "{stderr}");
    let out = bin().arg("list-users").current_dir(&dir).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("accessible to other users"), "{stderr}");
    assert_eq!(db.metadata().unwrap().permissions().mode() & 0o777, 0o644);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A fake upstream: reads the request, sends headers plus one body byte,
/// then holds the connection without sending more.
fn spawn_stalled_upstream() -> tokio::task::JoinHandle<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut got = Vec::new();
                    // Read until the request headers are complete.
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx")
                        .await;
                    // Hold the connection open without sending more.
                    std::future::pending::<()>().await;
                });
            }
        });
        addr
    })
}

/// An upstream that stalls mid-body is cut off by the idle body timeout.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_upstream_body_times_out() {
    let upstream = spawn_stalled_upstream().await.unwrap();
    let limits = Limits {
        upstream_body_idle_timeout: Duration::from_secs(1),
        ..Limits::default()
    };
    let (proxy, ..) = spawn_proxy_full(&upstream, 100, limits).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let start = std::time::Instant::now();
    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "headers arrive immediately");
    assert!(
        resp.bytes().await.is_err(),
        "stalled body fails after the idle timeout"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
}

/// Only `max_upstream_requests` requests are in flight upstream at once.
#[tokio::test(flavor = "multi_thread")]
async fn upstream_permit_caps_concurrency() {
    let upstream = spawn_stalled_upstream().await.unwrap();
    let limits = Limits {
        max_upstream_requests: 1,
        upstream_body_idle_timeout: Duration::from_secs(1),
        ..Limits::default()
    };
    let (proxy, ..) = spawn_proxy_full(&upstream, 100, limits).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    // First request holds the sole permit until its body times out.
    let (c1, b1, t1) = (client.clone(), base.clone(), token.clone());
    let stalled = tokio::spawn(async move {
        let resp = c1
            .get(format!("{b1}/foo"))
            .header(header::COOKIE, format!("wsb_session={t1}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.bytes().await.is_err());
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let resp = client
        .get(format!("{base}/bar"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);

    stalled.await.unwrap();
    // The permit was released when the body ended.
    let resp = client
        .get(format!("{base}/bar"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "headers arrive once a permit is free");
}

#[tokio::test]
async fn connection_header_cannot_strip_forwarding() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    // Connection tokens must not remove CF-Connecting-IP or Host before
    // the gate reads them.
    let resp = client
        .get(format!("{base}/headers"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .header(header::CONNECTION, "cf-connecting-ip, host")
        .header("CF-Connecting-IP", "203.0.113.5")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    let (xff, xfh) = body.split_once('|').unwrap();
    assert_eq!(xff, "203.0.113.5", "{body}");
    assert!(!xfh.is_empty(), "x-forwarded-host forwarded: {body}");
}

#[tokio::test]
async fn successful_login_does_not_reset_failures() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let db = temp_dir().join(users::DB_FILE);
    let conn = users::open_for_add(&db).unwrap();
    users::add_users(
        &conn,
        "alice Correct-Horse-Battery-42\nbob Another-Good-Phrase-77!\n".as_bytes(),
        &mut Vec::new(),
    )
    .unwrap();
    drop(conn);
    let (proxy, _) = spawn_proxy_on_db(&upstream, 100, Limits::default(), &db).await;
    let base = format!("http://{proxy}");
    let client = client();
    let ip = "203.0.113.42";
    let login = |body: &str| {
        client
            .post(format!("{base}/__wsb/login"))
            .header("CF-Connecting-IP", ip)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(body.to_string())
            .send()
    };

    // 9 failures against alice from one IP.
    for _ in 0..9 {
        let resp = login("user=alice&phrase=wrong&next=%2F").await.unwrap();
        assert_eq!(resp.status(), 401);
    }
    // A successful bob login keeps alice's failure count.
    let resp = login("user=bob&phrase=Another-Good-Phrase-77!&next=%2F")
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    // The next failure is the 10th in the window; the one after is 429.
    let resp = login("user=alice&phrase=wrong&next=%2F").await.unwrap();
    assert_eq!(resp.status(), 401);
    let resp = login("user=alice&phrase=wrong&next=%2F").await.unwrap();
    assert_eq!(resp.status(), 429);
}

#[tokio::test]
async fn multiple_session_cookies() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let t1 = login_token(&client, &base).await;
    let t2 = login_token(&client, &base).await;

    // A stale/unknown cookie shadowing a valid one still authenticates.
    let resp = client
        .get(format!("{base}/foo"))
        .header(
            header::COOKIE,
            format!("wsb_session=deadbeef; wsb_session={t1}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Logout revokes every wsb_session cookie offered.
    let resp = client
        .post(format!("{base}/__wsb/logout"))
        .header("sec-fetch-site", "same-origin")
        .header(
            header::COOKIE,
            format!("wsb_session={t1}; wsb_session={t2}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    for t in [&t1, &t2] {
        assert_eq!(token_status(&client, &base, t).await, 401, "{t}");
    }
}

#[tokio::test]
async fn obs_text_session_set_cookie_stripped() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let resp = client
        .get(format!("{base}/rawcookie"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    for v in resp.headers().get_all(header::SET_COOKIE) {
        assert!(
            !v.as_bytes().starts_with(b"wsb_session"),
            "obs-text wsb_session Set-Cookie forwarded: {v:?}"
        );
    }
}

#[tokio::test]
async fn login_get_redirects_and_body_limit() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();

    // GET on the login path redirects to / with no-store.
    let resp = client
        .get(format!("{base}/__wsb/login"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/");
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );

    // A login body over 4 KiB is refused before the handler runs, and
    // does not consume a rate-limit attempt.
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body(format!("user=alice&phrase=wrong&next={}", "a".repeat(5000)))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store",
        "axum's own rejection still marked no-store"
    );

    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
}

/// An obs-text byte in a sibling cookie must not hide `wsb_session`, and
/// logout with such a header really deletes the session row.
#[tokio::test]
async fn obs_text_sibling_cookie_does_not_hide_session() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, _, db) = spawn_proxy_full(&upstream, 100, Limits::default()).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let cookie =
        HeaderValue::from_bytes(&[b"app=\xff; wsb_session=".as_slice(), token.as_bytes()].concat())
            .unwrap();
    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, cookie.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = client
        .post(format!("{base}/__wsb/logout"))
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    assert_eq!(token_status(&client, &base, &token).await, 401);
    let conn = users::open_for_remove(&db).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0, "session row deleted");
}

/// A client that stops reading must not pin an upstream permit forever:
/// the write-stall timeout closes its connection.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_client_does_not_hold_upstream_permit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Upstream serves a 32 MiB body.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let n = 32 * 1024 * 1024usize;
                let _ = s
                    .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").as_bytes())
                    .await;
                let chunk = vec![b'x'; 64 * 1024];
                for _ in 0..n / chunk.len() {
                    if s.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let limits = Limits {
        max_upstream_requests: 1,
        client_write_stall_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let (proxy, ..) = spawn_proxy_full(&upstream, 100, limits).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    // Open a raw connection that requests the big body and reads nothing.
    let mut stalled = tokio::net::TcpStream::connect(proxy).await.unwrap();
    stalled
        .write_all(
            format!(
                "GET /big HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    // Poll until the stall timeout frees the connection and the permit.

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let resp = client
            .get(format!("{base}/foo"))
            .header(header::COOKIE, format!("wsb_session={token}"))
            .send()
            .await
            .unwrap();
        if resp.status() == 200 {
            break;
        }
        assert_eq!(resp.status(), 503);
        assert!(std::time::Instant::now() < deadline, "permit never freed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(stalled);
}

/// Unix-socket upstream: echoes Host, X-Forwarded-For, Cookie and path so the
/// test can see exactly what the gate forwarded.
#[cfg(unix)]
async fn spawn_unix_upstream() -> PathBuf {
    async fn echo(req: Request) -> String {
        let h = req.headers();
        let get = |n: &str| {
            h.get(n)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let path = req
            .uri()
            .path_and_query()
            .map(|pq| pq.to_string())
            .unwrap_or_default();
        format!(
            "{}|{}|{}|{}",
            get("host"),
            get("x-forwarded-for"),
            get("cookie"),
            path
        )
    }
    // Keep the path short: sun_path is limited (~104 bytes on macOS).
    let sock = temp_dir().join("s.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let app = Router::new().fallback(any(echo));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    sock
}

/// An authenticated request to a unix-socket upstream keeps the visitor's
/// Host header, gets X-Forwarded-For, and has wsb_session stripped.
#[cfg(unix)]
#[tokio::test]
async fn unix_upstream_forwards() {
    let sock = spawn_unix_upstream().await;
    let proxy = spawn_proxy(&format!("unix:{}", sock.display())).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let resp = client
        .get(format!("{base}/some/path?x=1"))
        .header(
            header::COOKIE,
            format!("other=1; wsb_session={token}; more=2"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    let parts: Vec<&str> = body.split('|').collect();
    assert_eq!(parts.len(), 4, "body: {body}");
    assert_eq!(parts[0], proxy.to_string(), "visitor Host not forwarded");
    assert!(!parts[1].is_empty(), "no X-Forwarded-For");
    assert_eq!(parts[2], "other=1; more=2", "wsb_session not stripped");
    assert_eq!(parts[3], "/some/path?x=1");
}

/// A unix upstream whose socket does not exist answers 502, like a refused
/// TCP connection.
#[cfg(unix)]
#[tokio::test]
async fn unix_upstream_missing_socket_is_502() {
    let sock = temp_dir().join("missing.sock");
    let proxy = spawn_proxy(&format!("unix:{}", sock.display())).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let resp = client
        .get(format!("{base}/foo"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
}

/// The configured front_page_message appears above the form on every login
/// page variant.
#[tokio::test]
async fn front_page_message_shown() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();

    let resp = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    let h = resp.headers();
    assert_eq!(
        h.get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(h.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(h.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
    assert_eq!(h.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    let body = resp.text().await.unwrap();
    let front = body.find("<p>Site Description Here</p>").unwrap();
    assert!(front < body.find("<form").unwrap(), "{body}");

    // Non-root paths render per request with their own `next`.
    let resp = client.get(format!("{base}/wp-admin")).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    let body = resp.text().await.unwrap();
    assert!(body.contains("<p>Site Description Here</p>"), "{body}");
    assert!(body.contains("name=\"next\" value=\"/wp-admin\""), "{body}");

    // A failed login re-render shows it too.
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=wrong&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let body = resp.text().await.unwrap();
    assert!(body.contains("<p>Site Description Here</p>"), "{body}");
}

/// /robots.txt is answered by the gate for everyone and never forwarded.
#[tokio::test(flavor = "multi_thread")]
async fn robots_txt() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits.clone()).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 10).await;
    let base = format!("http://{proxy}");
    let client = client();

    let check = |resp: reqwest::Response| {
        assert_eq!(resp.status(), 200);
        let h = resp.headers();
        assert_eq!(
            h.get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            h.get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=86400"
        );
        resp
    };

    // Unauthenticated.
    let resp = check(
        client
            .get(format!("{base}/robots.txt"))
            .send()
            .await
            .unwrap(),
    );
    assert_eq!(resp.text().await.unwrap(), "User-agent: *\nDisallow: /\n");

    // Authenticated.
    let token = login_token(&client, &base).await;
    let resp = check(
        client
            .get(format!("{base}/robots.txt"))
            .header(header::COOKIE, format!("wsb_session={token}"))
            .send()
            .await
            .unwrap(),
    );
    assert_eq!(resp.text().await.unwrap(), "User-agent: *\nDisallow: /\n");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "robots.txt never forwarded");

    // Reported as kind "robots", which inflates no daily counter.
    let mut m = MonitorClient::connect(monitor_addr);
    let counts = &m.daily[0]["counts"];
    assert_eq!(counts["other"], 0);
    assert_eq!(counts["unauth_non_root"], 0);
    let kinds: Vec<serde_json::Value> = (0..3).map(|_| m.event()["kind"].clone()).collect();
    assert_eq!(kinds, ["robots", "login_succeeded", "robots"], "{kinds:?}");
}

/// serve under `umask 000` still creates the monitor unix socket with mode
/// 0600, and a client can connect and read it.
#[cfg(unix)]
#[test]
fn cli_unix_monitor_socket() {
    use std::io::BufReader;
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir();
    let config = dir.join("config.toml");
    let sock = dir.join("m.sock");
    edit_config(
        &config,
        "monitor_addr",
        &format!("monitor_addr = \"unix:{}\"", sock.display()),
    );
    edit_config(&config, "listen_addr", "listen_addr = \"127.0.0.1:0\"");
    assert!(
        run_add_user(&dir, "alice Correct-Horse-Battery-42\n")
            .status
            .success()
    );

    let mut child = Command::new("sh")
        .arg("-c")
        .arg("umask 000; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_web-safe-block"))
        .arg("serve")
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "monitor socket never appeared"
        );
        assert!(child.try_wait().unwrap().is_none(), "serve exited early");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(sock.metadata().unwrap().permissions().mode() & 0o777, 0o600);

    let s = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert!(line.contains("\"daily_counts\""), "{line}");

    // Orderly shutdown (SIGTERM) unlinks the socket and its lock dir.
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    child.wait().unwrap();
    for _ in 0..100 {
        if !sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!sock.exists(), "socket left behind after SIGTERM");
    assert!(!dir.join(".m.sock").exists(), "lock directory left behind");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn slow_login_body_times_out() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits).await;
    let limits = Limits {
        request_body_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let (proxy, _, _db) = spawn_proxy_full(&upstream, 100, limits).await;
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    s.write_all(
        b"POST /__wsb/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\nSec-Fetch-Site: same-origin\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
        .await
        .expect("connection not closed within 5s")
        .unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 408"), "{resp}");
}

#[tokio::test]
async fn oversized_login_body_413() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits).await;
    let (proxy, _, _db) = spawn_proxy_full(&upstream, 100, Limits::default()).await;
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let mut req = b"POST /__wsb/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5000\r\nSec-Fetch-Site: same-origin\r\n\r\n".to_vec();
    req.extend(std::iter::repeat_n(b'x', 5000));
    s.write_all(&req).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]);
    assert!(resp.starts_with("HTTP/1.1 413"), "{resp}");
}

#[tokio::test]
async fn connection_cap_queues_extra_connections() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits).await;
    let limits = Limits {
        max_connections: 1,
        ..Limits::default()
    };
    let (proxy, _, _db) = spawn_proxy_full(&upstream, 100, limits).await;
    // Connection A holds the only permit without sending anything.
    let a = std::net::TcpStream::connect(proxy).unwrap();
    let got = client()
        .get(format!("http://{proxy}/robots.txt"))
        .timeout(Duration::from_millis(500))
        .send()
        .await;
    assert!(got.unwrap_err().is_timeout());
    drop(a);
    let resp = client()
        .get(format!("http://{proxy}/robots.txt"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn shutdown_drains_with_deadline() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits).await;
    let db = user_db();
    // With no connections, shutdown returns promptly.
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (_, _, serve) =
        spawn_proxy_serve(&upstream, 100, Limits::default(), &db, None, async move {
            let _ = rx.await;
        })
        .await;
    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), serve)
        .await
        .expect("idle shutdown did not finish")
        .unwrap();
    // A stalled request body must not outlive the drain deadline.
    let limits = Limits {
        shutdown_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (proxy, _, serve) = spawn_proxy_serve(&upstream, 100, limits, &db, None, async move {
        let _ = rx.await;
    })
    .await;
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    s.write_all(
        b"POST /__wsb/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\nSec-Fetch-Site: same-origin\r\n\r\n",
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), serve)
        .await
        .expect("serve did not stop within the drain deadline")
        .unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut buf))
        .await
        .expect("stalled connection was not closed")
        .unwrap();
}

/// Read a raw connection until the response head is complete.
async fn read_head(s: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .expect("no response within 5s")
            .unwrap();
        assert!(
            n > 0,
            "connection closed: {}",
            String::from_utf8_lossy(&got)
        );
        got.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&got).to_string()
}

/// Headers up to the configured limit get a normal response and keep-alive
/// still works; over it the answer is 431 and the connection is closed.
#[tokio::test(flavor = "multi_thread")]
async fn header_size_limits() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, ..) = spawn_proxy_full(&upstream, 100, Limits::default()).await;

    // One long header value: header *count* has its own (100) cap.
    let request_with_headers = |bytes: usize, path: &str| {
        let head = format!("GET {path} HTTP/1.1\r\nHost: {proxy}\r\nX-Pad: ");
        let pad = "0".repeat(bytes.saturating_sub(head.len()));
        let mut req = head;
        req.push_str(&pad);
        req.push_str("\r\n\r\n");
        req
    };

    // ~12 KiB: under the 16 KiB default, so the request is answered and the
    // connection stays usable for a second request.
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    s.write_all(request_with_headers(12 * 1024, "/").as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    s.write_all(format!("GET /robots.txt HTTP/1.1\r\nHost: {proxy}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    // ~20 KiB: over the read buffer — hyper answers 431 and closes with
    // the rest of the request still unread, so the kernel may send a reset
    // that discards the 431 before it is read (it does on macOS). Either
    // way the connection must end rather than keep buffering.
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    s.write_all(request_with_headers(20 * 1024, "/").as_bytes())
        .await
        .unwrap();
    let mut buf = Vec::new();
    match tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
        .await
        .expect("connection not closed after oversized headers")
    {
        Ok(_) => {
            let resp = String::from_utf8_lossy(&buf);
            assert!(resp.starts_with("HTTP/1.1 431"), "{resp}");
        }
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}"),
    }

    // A request that arrives whole in hyper's first 8 KiB read, with
    // headers over max_header_size, is rejected only after it has been
    // read in full: nothing is left unread, so the 431 always arrives,
    // followed by a clean close.
    let limits = Limits {
        max_header_size: 4 * 1024,
        ..Limits::default()
    };
    let (proxy, ..) = spawn_proxy_full(&upstream, 100, limits).await;
    let head = format!("GET / HTTP/1.1\r\nHost: {proxy}\r\nX-Pad: ");
    let req = format!("{head}{}\r\n\r\n", "0".repeat(6 * 1024 - head.len()));
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf))
        .await
        .expect("connection not closed after 431")
        .unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 431"), "{resp}");
}

/// Every request needs exactly one well-formed Host header, and an
/// absolute-form URI must agree with it.
#[tokio::test(flavor = "multi_thread")]
async fn host_header_validated() {
    use tokio::io::AsyncWriteExt;
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;

    let raw = |head: &str| {
        let head = head.replace("{proxy}", &proxy.to_string());
        async move {
            let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
            s.write_all(head.as_bytes()).await.unwrap();
            read_head(&mut s).await
        }
    };

    for (head, want) in [
        // Missing Host.
        ("GET / HTTP/1.1\r\n\r\n", "400"),
        // Two identical Host headers.
        (
            "GET / HTTP/1.1\r\nHost: {proxy}\r\nHost: {proxy}\r\n\r\n",
            "400",
        ),
        // Two different Host headers.
        (
            "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
            "400",
        ),
        // Empty, a port that is not a number, and a signed port.
        ("GET / HTTP/1.1\r\nHost: \r\n\r\n", "400"),
        ("GET / HTTP/1.1\r\nHost: x:abc\r\n\r\n", "400"),
        ("GET / HTTP/1.1\r\nHost: example.com:+80\r\n\r\n", "400"),
        // An absolute-form URI whose authority disagrees with Host.
        (
            "GET http://other.example/ HTTP/1.1\r\nHost: {proxy}\r\n\r\n",
            "400",
        ),
        // IPv6 literal and an absolute-form URI matching Host are fine.
        ("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n", "401"),
        (
            "GET http://{proxy}/ HTTP/1.1\r\nHost: {proxy}\r\n\r\n",
            "401",
        ),
    ] {
        let head = raw(head).await;
        assert!(
            head.starts_with(&format!("HTTP/1.1 {want}")),
            "{head:?} (want {want})"
        );
    }
}

/// Client-supplied forwarding headers are stripped; only the gate's own
/// X-Forwarded-* stamps reach upstream, and a duplicated CF-Connecting-IP
/// fails closed to the peer address. Runs under `edge_secret = ""`, so
/// believing a loopback client's CF-Connecting-IP here is the documented
/// empty-secret loopback-trust contract (see edge_secret_gates_and_trusts_cf_ip).
#[tokio::test]
async fn forwarding_headers_scrubbed() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let resp = client
        .get(format!("{base}/dump"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .header("cf-connecting-ip", "198.51.100.9")
        .header("cf-connecting-ipv6", "2001:db8::1")
        .header("true-client-ip", "203.0.113.1")
        .header("x-client-ip", "203.0.113.2")
        .header("x-real-ip", "203.0.113.3")
        .header("forwarded", "for=1.2.3.4;proto=https")
        .header("x-forwarded-scheme", "https")
        .header("x-forwarded-ssl", "on")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "evil.example")
        .header("x-forwarded-for", "10.0.0.1")
        .header("x-url-scheme", "https")
        .header("front-end-https", "on")
        .header("x-host", "evil.example")
        .header("x-original-host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    let names: Vec<&str> = body
        .lines()
        .filter_map(|l| l.split(':').next().map(str::trim))
        .collect();
    // The gate's own stamps survive — XFF from the trusted CF header.
    assert!(body.contains("x-forwarded-for: 198.51.100.9"), "{body}");
    assert!(body.contains("x-forwarded-proto: http"), "{body}");
    assert!(names.contains(&"x-forwarded-host"), "{body}");
    for name in [
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "true-client-ip",
        "x-client-ip",
        "x-real-ip",
        "forwarded",
        "x-forwarded-scheme",
        "x-forwarded-ssl",
        "x-url-scheme",
        "front-end-https",
        "x-host",
        "x-original-host",
    ] {
        assert!(!names.contains(&name), "{name} forwarded: {body}");
    }
    assert!(!body.contains("evil.example"), "{body}");
    assert!(!body.contains("10.0.0.1"), "client XFF kept: {body}");

    // Two CF-Connecting-IP values are ambiguous: fail closed to the peer.
    let resp = client
        .get(format!("{base}/dump"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .header("cf-connecting-ip", "198.51.100.9")
        .header("cf-connecting-ip", "198.51.100.10")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("x-forwarded-for: 127.0.0.1"), "{body}");
}

/// Any path segment that decodes to `__wsb` (any case, percent-encoded
/// — including encoded separators and repeated decoding — in any
/// position) is the gate's namespace and is never forwarded.
#[tokio::test(flavor = "multi_thread")]
async fn reserved_paths_never_forwarded() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits.clone()).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 10).await;
    let mut m = MonitorClient::connect(monitor_addr);
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;
    assert_eq!(m.event()["kind"], "login_succeeded");

    for path in [
        "/__WSB/login",
        "/__wsb",
        "/a/__wsb/x",
        "/%5f%5Fwsb/x",
        "/x%2f__wsb/login",
        "/x%5c__wsb",
        "/%255f%255fwsb/x",
        "/x%252f__wsb",
        "/%25255f%25255fwsb",
    ] {
        let resp = client
            .get(format!("{base}{path}"))
            .header(header::COOKIE, format!("wsb_session={token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{path}");
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff",
            "{path}"
        );
        assert_eq!(m.event()["kind"], "reserved", "{path}");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "reserved paths hit upstream"
    );

    // Lookalikes and ordinary encoded separators are ordinary paths and
    // do forward.
    for path in ["/__wsbx", "/a%2fb"] {
        let resp = client
            .get(format!("{base}{path}"))
            .header(header::COOKIE, format!("wsb_session={token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{path}");
        let e = m.event();
        assert_eq!(e["kind"], "proxied", "{path}: {e}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2, "forwarded paths");
}

/// The monitor sees the path with a '?' marking a query — never its contents.
#[tokio::test(flavor = "multi_thread")]
async fn monitor_path_never_contains_query() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 10).await;
    let mut m = MonitorClient::connect(monitor_addr);
    client()
        .get(format!("http://{proxy}/callback?code=s3cret-value"))
        .send()
        .await
        .unwrap();
    let e = m.event();
    assert_eq!(e["kind"], "login_page", "{e}");
    assert_eq!(e["path"], "/callback?", "{e}");
    assert!(!e.to_string().contains("s3cret-value"), "{e}");

    // A path over the cap is cut to 1023 bytes so the '?' marker still
    // fits (and `truncated` is set); a short path is unchanged.
    let long = format!("/{}", "p".repeat(1100));
    client()
        .get(format!("http://{proxy}{long}?code=s3cret-value"))
        .send()
        .await
        .unwrap();
    let e = m.event();
    let path = e["path"].as_str().unwrap();
    assert!(path.ends_with('?'), "{e}");
    assert_eq!(path.len(), 1024, "{e}");
    assert_eq!(e["truncated"], true, "{e}");
}

// ---------------------------------------------------------------------
// Item 3/5: raw upstream + raw client probes
// ---------------------------------------------------------------------

#[derive(Clone, Copy)]
enum ProbeUp {
    /// Read the declared Content-Length fully, then reply 200 "ok".
    DrainThenReply,
    /// Reply 200 "ok" immediately, then read the declared body before
    /// serving the next request on this connection.
    ReplyFirst,
    /// Chunked 200 immediately, then one chunk every 300ms until the
    /// connection dies.
    DripChunks,
    /// Chunked 200 carrying a Set-Cookie trailer for wsb_session.
    Trailers,
}

/// Raw-TCP keep-alive upstream for the item-3/5 tests; logs every body
/// read, EOF and error into `log` ("conn N: ..." lines).
async fn spawn_probe_upstream(behavior: ProbeUp) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let outer = log.clone();
    tokio::spawn(async move {
        let mut n = 0usize;
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            n += 1;
            let log = outer.clone();
            tokio::spawn(async move {
                let push = |m: String| log.lock().unwrap().push(format!("conn {n}: {m}"));
                let mut buf: Vec<u8> = Vec::new();
                'conn: loop {
                    let head_end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                        let mut tmp = [0u8; 8192];
                        match s.read(&mut tmp).await {
                            Ok(0) => {
                                push("EOF during headers".into());
                                return;
                            }
                            Ok(k) => buf.extend_from_slice(&tmp[..k]),
                            Err(e) => {
                                push(format!("read error {e}"));
                                return;
                            }
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut body_start = buf.split_off(head_end + 4);
                    let first = head.lines().next().unwrap_or("").to_string();
                    push(format!("headers for {first}"));
                    let cl: usize = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);

                    let mut total = body_start.len();
                    if total > 0 {
                        push(format!("read {total} body bytes (total {total})"));
                    }
                    match behavior {
                        ProbeUp::DrainThenReply | ProbeUp::ReplyFirst => {
                            if matches!(behavior, ProbeUp::ReplyFirst)
                                && s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                    .await
                                    .is_err()
                            {
                                return;
                            }
                            // Read until the declared body is done (or the
                            // connection dies), then answer/serve on.
                            while total < cl {
                                let mut tmp = [0u8; 8192];
                                match s.read(&mut tmp).await {
                                    Ok(0) => {
                                        push("EOF".into());
                                        return;
                                    }
                                    Ok(k) => {
                                        total += k;
                                        push(format!("read {k} body bytes (total {total})"));
                                    }
                                    Err(e) => {
                                        push(format!("read error {e}"));
                                        return;
                                    }
                                }
                            }
                            if matches!(behavior, ProbeUp::DrainThenReply)
                                && s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                    .await
                                    .is_err()
                            {
                                return;
                            }
                            body_start.clear();
                            continue 'conn;
                        }
                        ProbeUp::DripChunks => {
                            if s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                                .await
                                .is_err()
                            {
                                return;
                            }
                            for _ in 0..20 {
                                tokio::time::sleep(Duration::from_millis(300)).await;
                                if s.write_all(b"1\r\nx\r\n").await.is_err() {
                                    return;
                                }
                            }
                            return;
                        }
                        ProbeUp::Trailers => {
                            if s.write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Set-Cookie\r\n\r\n2\r\nok\r\n0\r\nSet-Cookie: wsb_session=x\r\n\r\n",
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                            return;
                        }
                    }
                }
            });
        }
    });
    (format!("http://{addr}"), log)
}

/// Read the downstream side until EOF or error; returns (bytes, ended by
/// EOF, ms to finish).
async fn read_to_end(
    rd: &mut tokio::net::tcp::OwnedReadHalf,
    timeout: Duration,
) -> (Vec<u8>, bool, u128) {
    use tokio::io::AsyncReadExt;
    let start = std::time::Instant::now();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let result = tokio::time::timeout(timeout, async {
        loop {
            match rd.read(&mut tmp).await {
                Ok(0) => return true,
                Ok(k) => buf.extend_from_slice(&tmp[..k]),
                Err(_) => return false,
            }
        }
    })
    .await;
    (buf, result.unwrap_or(false), start.elapsed().as_millis())
}

fn post_head(proxy: SocketAddr, token: &str, path: &str, len: usize) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\n\r\n"
    )
}

/// (a) S1: a buffering upstream + stalled upload → 504, upstream sees
/// EOF, the client connection is closed, the permit is freed, and bytes
/// written after the 504 never reach upstream.
#[tokio::test]
async fn stalled_upload_504_closes_both_sides() {
    use tokio::io::AsyncWriteExt;
    let (upstream, ulog) = spawn_probe_upstream(ProbeUp::DrainThenReply).await;
    let limits = Limits {
        max_upstream_requests: 1,
        upstream_response_timeout: Duration::from_millis(500),
        ..Limits::default()
    };
    let proxy = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(post_head(proxy, &token, "/up", 1000).as_bytes())
        .await
        .unwrap();
    wr.write_all(&[b'x'; 10]).await.unwrap();

    let (resp, eof, ms) = read_to_end(&mut rd, Duration::from_secs(2)).await;
    let text = String::from_utf8_lossy(&resp).to_string();
    assert!(text.contains("504"), "no 504 in: {text}");
    assert!(eof, "client connection was not closed");
    assert!(ms < 2000, "response took {ms}ms");

    // Bytes written after the 504 may be accepted by TCP but must never
    // reach the upstream.
    let _ = wr.write_all(&[b'y'; 100]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = ulog.lock().unwrap().clone();
    assert!(
        log.iter().any(|l| l.contains("EOF") || l.contains("error")),
        "upstream saw no connection end: {log:?}"
    );
    assert!(
        !log.iter().any(|l| l.contains("total 110")),
        "post-504 bytes reached upstream: {log:?}"
    );
    drop(log);

    // The permit is free again.
    let resp = client
        .get(format!("{base}/probe"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

/// (b) S2: a steadily dripped upload still hits the *total* response
/// timeout — the 500ms deadline is from request start, not idle time.
#[tokio::test]
async fn dripped_upload_still_504s() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (upstream, _ulog) = spawn_probe_upstream(ProbeUp::DrainThenReply).await;
    let limits = Limits {
        max_upstream_requests: 1,
        upstream_response_timeout: Duration::from_millis(500),
        ..Limits::default()
    };
    let proxy = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(post_head(proxy, &token, "/up", 1000).as_bytes())
        .await
        .unwrap();
    let writer = tokio::spawn(async move {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if wr.write_all(b"x").await.is_err() {
                break;
            }
        }
    });
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() > Duration::from_secs(2) {
            panic!("no response within 2s");
        }
        match tokio::time::timeout(Duration::from_secs(2), rd.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(k)) => buf.extend_from_slice(&tmp[..k]),
            Err(_) => panic!("read timed out"),
        }
        if find_bytes(&buf, b"\r\n\r\n").is_some() {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    assert!(text.contains("504"), "no 504 in: {text}");
    assert!(start.elapsed() < Duration::from_secs(1));
    writer.abort();
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// (c) S3b: an early complete upstream reply ends the upload: the client
/// connection is closed shortly after the 200, the upstream connection
/// sees EOF, and later body bytes never reach it.
#[tokio::test]
async fn early_reply_ends_upload_and_closes() {
    use tokio::io::AsyncWriteExt;
    let (upstream, ulog) = spawn_probe_upstream(ProbeUp::ReplyFirst).await;
    let limits = Limits {
        max_upstream_requests: 1,
        upstream_response_timeout: Duration::from_millis(500),
        ..Limits::default()
    };
    let proxy = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(post_head(proxy, &token, "/up", 1000).as_bytes())
        .await
        .unwrap();
    wr.write_all(&[b'x'; 10]).await.unwrap();

    // The write half stays open (S3's earlier close was a harness bug);
    // the gate must be the one that ends the connection.
    let (resp, eof, ms) = read_to_end(&mut rd, Duration::from_secs(2)).await;
    let text = String::from_utf8_lossy(&resp).to_string();
    assert!(text.contains("200 OK"), "no 200 in: {text}");
    assert!(eof, "client connection stayed open after the early 200");
    assert!(ms < 1000, "close took {ms}ms after the response");

    // Bytes written now cannot reach upstream; the connection is gone.
    let _ = wr.write_all(&[b'y'; 100]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = ulog.lock().unwrap().clone();
    assert!(
        log.iter().any(|l| l.contains("EOF") || l.contains("error")),
        "upstream conn did not end: {log:?}"
    );
    assert!(
        !log.iter().any(|l| l.contains("total 110")),
        "post-response bytes reached upstream: {log:?}"
    );
}

/// (d) An early reply after a *complete* upload doesn't hurt keep-alive:
/// a second request on the same client connection is served.
#[tokio::test]
async fn early_reply_complete_upload_keepalive() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (upstream, _ulog) = spawn_probe_upstream(ProbeUp::ReplyFirst).await;
    let limits = Limits {
        max_upstream_requests: 1,
        upstream_response_timeout: Duration::from_millis(500),
        ..Limits::default()
    };
    let proxy = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(post_head(proxy, &token, "/up", 10).as_bytes())
        .await
        .unwrap();
    wr.write_all(&[b'x'; 10]).await.unwrap();
    wr.write_all(
        format!("GET /ok HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();

    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let ok = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match rd.read(&mut tmp).await {
                Ok(0) => return false,
                Ok(k) => {
                    buf.extend_from_slice(&tmp[..k]);
                    if buf.windows(12).filter(|w| *w == b"HTTP/1.1 200").count() >= 2 {
                        return true;
                    }
                }
                Err(_) => return false,
            }
        }
    })
    .await
    .unwrap_or(false);
    let text = String::from_utf8_lossy(&buf).to_string();
    assert!(ok, "second request on the same connection failed: {text}");
}

/// (e) upstream_exchange_max caps a running response body, not just the
/// header wait: a dripping response is cut off at the deadline and the
/// upstream permit is freed.
#[tokio::test]
async fn exchange_max_cuts_dripping_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (upstream, _ulog) = spawn_probe_upstream(ProbeUp::DripChunks).await;
    let limits = Limits {
        max_upstream_requests: 1,
        upstream_exchange_max: Some(Duration::from_secs(1)),
        ..Limits::default()
    };
    let proxy = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(
        format!("GET /drip HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let start = std::time::Instant::now();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let ended = loop {
        if start.elapsed() > Duration::from_secs(3) {
            break false;
        }
        match tokio::time::timeout(Duration::from_secs(3), rd.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break true,
            Ok(Ok(k)) => buf.extend_from_slice(&tmp[..k]),
            Err(_) => break false,
        }
    };
    assert!(
        ended,
        "response was not cut off by upstream_exchange_max ({} bytes read)",
        buf.len()
    );
    assert!(start.elapsed() < Duration::from_millis(2500));
    assert!(String::from_utf8_lossy(&buf).contains("200 OK"));

    // The permit is free again.
    let resp = client
        .get(format!("{base}/probe"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

/// (f) Request trailers are dropped: a chunked POST carrying a trailer
/// reaches the upstream with its data but no trailers frame.
#[tokio::test]
async fn request_trailers_dropped() {
    use tokio::io::AsyncWriteExt;
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    let req = format!(
        "POST /trailers HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nTrailer: X-Evil\r\n\r\n3\r\nabc\r\n0\r\nX-Evil: 1\r\n\r\n"
    );
    wr.write_all(req.as_bytes()).await.unwrap();
    let (resp, _, _) = read_to_end(&mut rd, Duration::from_secs(3)).await;
    let text = String::from_utf8_lossy(&resp).to_string();
    assert!(
        text.contains("trailers:false data:3"),
        "upstream report: {text}"
    );
}

/// (g) Response trailers are dropped: an upstream that ends its chunked
/// body with a Set-Cookie trailer produces no trailer on the wire.
#[tokio::test]
async fn response_trailers_dropped() {
    use tokio::io::AsyncWriteExt;
    let (upstream, _ulog) = spawn_probe_upstream(ProbeUp::Trailers).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(
        format!(
            "GET /t HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\nTE: trailers\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (resp, _, _) = read_to_end(&mut rd, Duration::from_secs(3)).await;
    let text = String::from_utf8_lossy(&resp).to_string();
    assert!(text.contains("200 OK"), "{text}");
    assert!(text.contains("\r\nok\r\n") || text.contains("ok"), "{text}");
    assert!(
        !text.contains("wsb_session=x") && !text.contains("Set-Cookie"),
        "trailer leaked: {text}"
    );
}
