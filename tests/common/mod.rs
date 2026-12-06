/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

// Shared helpers; each test binary uses a different subset.
#![allow(dead_code)]

pub(crate) use std::io::{BufRead, BufReader, Write};
pub(crate) use std::net::SocketAddr;
pub(crate) use std::path::PathBuf;
pub(crate) use std::process::{Command, Stdio};
pub(crate) use std::sync::Arc;
pub(crate) use std::sync::atomic::{AtomicUsize, Ordering};
pub(crate) use std::time::Duration;

pub(crate) use axum::Router;
pub(crate) use axum::extract::Request;
pub(crate) use axum::http::{HeaderValue, header};
pub(crate) use axum::response::{AppendHeaders, IntoResponse};
pub(crate) use axum::routing::any;
pub(crate) use sha2::{Digest, Sha256};
pub(crate) use tokio::net::TcpListener;
pub(crate) use web_safe_block::edge_auth::{self, EdgeAuth};
pub(crate) use web_safe_block::monitor::{self, EventQueue};
pub(crate) use web_safe_block::users::{self, UserStore};
pub(crate) use web_safe_block::{Config, Limits};

pub(crate) fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Dummy upstream: echoes back the Cookie header and path; sets two
/// Set-Cookie headers, one of which targets `wsb_session`.
pub(crate) async fn spawn_upstream(hits: Arc<AtomicUsize>) -> String {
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
fn fresh_path() -> PathBuf {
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

/// A fresh empty directory, removed when the guard drops.
pub(crate) fn temp_dir() -> TempDir {
    TempDir(fresh_path())
}

/// Fresh users.db containing alice; returns (dir guard, db path). The
/// TempDir must outlive the path.
pub(crate) fn user_db() -> (TempDir, PathBuf) {
    let dir = temp_dir();
    let path = dir.join(users::DB_FILE);
    let conn = users::open_for_add(&path).unwrap();
    users::add_users(
        &conn,
        "alice Correct-Horse-Battery-42\n".as_bytes(),
        &mut Vec::new(),
    )
    .unwrap();
    drop(conn);
    (dir, path)
}

pub(crate) fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_web-safe-block"))
}

pub(crate) async fn spawn_proxy(upstream: &str) -> SocketAddr {
    spawn_proxy_with_monitor(upstream, 100).await.0
}

/// Start the proxy plus a monitor thread; returns (proxy addr, monitor addr).
pub(crate) async fn spawn_proxy_with_monitor(
    upstream: &str,
    queue_len: usize,
) -> (SocketAddr, SocketAddr) {
    let (proxy, monitor, _db) = spawn_proxy_full(upstream, queue_len, Limits::default()).await;
    (proxy, monitor)
}

/// Start the proxy on an existing users.db; returns (proxy addr, monitor addr).
pub(crate) async fn spawn_proxy_on_db(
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
        false,
        Arc::new(tokio::sync::Mutex::new(())),
        std::future::pending(),
        None,
    )
    .await;
    (addr, monitor_addr)
}

/// Start the proxy on an existing users.db, serving until `shutdown`
/// resolves; returns (proxy addr, monitor addr, serve task).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_proxy_serve(
    upstream: &str,
    queue_len: usize,
    limits: Limits,
    db: &std::path::Path,
    edge_secret: Option<&str>,
    cookie_secure: bool,
    hash_slot: Arc<tokio::sync::Mutex<()>>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    keep: Option<TempDir>,
) -> (SocketAddr, SocketAddr, tokio::task::JoinHandle<()>) {
    let events = Arc::new(EventQueue::new(queue_len));
    let monitor_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let monitor_addr = monitor_listener.local_addr().unwrap();
    let monitor = monitor::spawn_monitor(
        monitor::MonitorListener::Tcp(monitor_listener),
        events.clone(),
        None,
    )
    .unwrap();
    let edge_path = db
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(edge_auth::EDGE_SECRET_FILE);
    if let Some(phrase) = edge_secret {
        edge_auth::write_secret_file(&edge_path, phrase).unwrap();
    }
    let config = Config {
        users: Arc::new(UserStore::open(db).unwrap()),
        upstream: upstream.parse().unwrap(),
        front_page_message: "Site Description Here".into(),
        session_ttl: Duration::from_secs(600),
        cookie_secure,
        fail_delay: Duration::ZERO,
        limits,
        edge_auth: EdgeAuth::load(&edge_path).unwrap(),
        hash_slot,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = web_safe_block::build_router(config, events).unwrap();
    let serve = tokio::spawn(async move {
        // The db's TempDir and the monitor live exactly as long as the
        // server that uses them.
        let _keep = keep;
        let _monitor = monitor;
        web_safe_block::serve(listener, router, limits, shutdown)
            .await
            .unwrap()
    });
    (addr, monitor_addr, serve)
}

/// Start the proxy with custom limits on a fresh database;
/// returns (proxy addr, monitor addr, users.db path). The db's TempDir
/// is held by the serve task and removed when it ends.
pub(crate) async fn spawn_proxy_full(
    upstream: &str,
    queue_len: usize,
    limits: Limits,
) -> (SocketAddr, SocketAddr, PathBuf) {
    let (dir, db) = user_db();
    let (addr, monitor_addr) = spawn_proxy_on_db_keep(upstream, queue_len, limits, &db, dir).await;
    (addr, monitor_addr, db)
}

/// `spawn_proxy_on_db` plus ownership of the db's TempDir, moved into the
/// serve task.
async fn spawn_proxy_on_db_keep(
    upstream: &str,
    queue_len: usize,
    limits: Limits,
    db: &std::path::Path,
    keep: TempDir,
) -> (SocketAddr, SocketAddr) {
    let (addr, monitor_addr, _serve) = spawn_proxy_serve(
        upstream,
        queue_len,
        limits,
        db,
        None,
        false,
        Arc::new(tokio::sync::Mutex::new(())),
        std::future::pending(),
        Some(keep),
    )
    .await;
    (addr, monitor_addr)
}

/// A raw-TCP keep-alive upstream that replies per path: `/big` and `/mid`
/// carry one oversized header block, anything else a plain 200.
pub(crate) async fn spawn_raw_upstream() -> String {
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

pub(crate) struct MonitorClient {
    pub(crate) r: BufReader<std::net::TcpStream>,
    /// The `daily_counts` lines the monitor sends on connect, oldest first.
    pub(crate) daily: Vec<serde_json::Value>,
    /// First non-daily line read while draining the daily block.
    pub(crate) pending: Option<serde_json::Value>,
}

impl MonitorClient {
    pub(crate) fn connect(addr: SocketAddr) -> Self {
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
        // The rest of the daily block was already written in one write:
        // complete lines already in the buffer are drained for free, and
        // an unbuffered read probes for at most 50 ms before the block is
        // declared over.
        loop {
            if !m.r.buffer().contains(&b'\n') {
                m.r.get_ref()
                    .set_read_timeout(Some(Duration::from_millis(50)))
                    .unwrap();
            }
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
    pub(crate) fn line(&mut self) -> Option<String> {
        if let Some(v) = self.pending.take() {
            return Some(v.to_string());
        }
        let mut line = String::new();
        (self.r.read_line(&mut line).unwrap() > 0).then_some(line)
    }

    pub(crate) fn event(&mut self) -> serde_json::Value {
        if let Some(v) = self.pending.take() {
            return v;
        }
        serde_json::from_str(&self.line().expect("monitor closed")).unwrap()
    }
}
/// Connect once the previous monitor's slot has been released. Also returns
/// the first event if one arrives straight away.
pub(crate) fn connect_when_free(addr: SocketAddr) -> (MonitorClient, Option<serde_json::Value>) {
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

pub(crate) fn set_cookie_values(resp: &reqwest::Response) -> Vec<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

/// POST the login form; returns the raw wsb_session token.
pub(crate) async fn login_token(client: &reqwest::Client, base: &str) -> String {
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

pub(crate) async fn token_status(client: &reqwest::Client, base: &str, token: &str) -> u16 {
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
pub(crate) fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn run_add_user(dir: &std::path::Path, input: &str) -> std::process::Output {
    let mut child = bin()
        .arg("add-user")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A child that exits before reading stdin (e.g. its open step failed)
    // closes the pipe first; that is the case under test, not a panic.
    if let Err(e) = child.stdin.take().unwrap().write_all(input.as_bytes())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        panic!("{e}");
    }
    child.wait_with_output().unwrap()
}

/// The phrase used for the monitor in CLI tests (meets the strength rules).
pub(crate) const MONITOR_PHRASE: &str = "monitor test phrase 99! 012345678901";
/// The phrase used for edge authentication in CLI tests (32+ characters,
/// with ASCII digits and punctuation).
pub(crate) const EDGE_SECRET: &str = "edge-test-secret-000000000000000000001!";

pub(crate) fn run_set_monitor_passphrase(
    dir: &std::path::Path,
    input: &str,
) -> std::process::Output {
    let mut child = bin()
        .arg("set-monitor-passphrase")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(e) = child.stdin.take().unwrap().write_all(input.as_bytes())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        panic!("{e}");
    }
    child.wait_with_output().unwrap()
}

pub(crate) fn run_generate_edge_secret(dir: &std::path::Path) -> std::process::Output {
    bin()
        .arg("generate-edge-secret")
        .current_dir(dir)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .unwrap()
}

pub(crate) fn serve_fails_with(dir: &std::path::Path, needle: &str) {
    let out = bin().arg("serve").current_dir(dir).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(needle), "stderr: {stderr}");
    assert!(stderr.contains("add-user"), "stderr: {stderr}");
}

/// Fresh temp dir with a default ./config.toml written by `write-config`.
/// The dir is removed when the returned guard drops.
pub(crate) fn config_dir() -> TempDir {
    let dir = TempDir::new();
    let out = bin()
        .arg("write-config")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    dir
}

pub(crate) fn edit_config(path: &std::path::Path, key: &str, line: &str) {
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

/// Spawn `serve` and return the child plus the address on its
/// "monitor on ADDR (...)" line.
pub(crate) fn spawn_serve_monitor(dir: &std::path::Path) -> (std::process::Child, SocketAddr) {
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

/// Spawn `serve` with piped stdout and return the child plus the address it
/// reports on its "listening on ADDR, ..." line — no port guessing, so a
/// restarted child may land on a different port.
pub(crate) fn spawn_serve_bound(dir: &std::path::Path) -> (std::process::Child, SocketAddr) {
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

/// Stalled upstream: sends one body byte then holds the connection open
/// forever. Returns the address plus a counter that ticks each time a
/// request's headers were fully read — the moment the stalled response
/// starts, so callers can wait for it without guessing.
pub(crate) fn spawn_stalled_upstream() -> tokio::task::JoinHandle<(String, Arc<AtomicUsize>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    tokio::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let requests = requests.clone();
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
                    requests.fetch_add(1, Ordering::SeqCst);
                    // Hold the connection open without sending more.
                    std::future::pending::<()>().await;
                });
            }
        });
        (addr, counter)
    })
}

/// Unix-socket upstream: echoes Host, X-Forwarded-For, Cookie and path so the
/// test can see exactly what the gate forwarded.
/// Returns (dir guard, socket path): the TempDir must outlive the socket.
pub(crate) async fn spawn_unix_upstream() -> (TempDir, PathBuf) {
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
    let dir = temp_dir();
    let sock = dir.join("s.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let app = Router::new().fallback(any(echo));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (dir, sock)
}

/// Read a raw connection until the response head is complete.
pub(crate) async fn read_head(s: &mut tokio::net::TcpStream) -> String {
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

// ---------------------------------------------------------------------
// Raw upstream + raw client probes
// ---------------------------------------------------------------------
#[derive(Clone, Copy)]
pub(crate) enum ProbeUp {
    /// Read the declared Content-Length fully, then reply 200 "ok".
    DrainThenReply,
    /// Read requests and their bodies but never reply.
    Never,
    /// Reply 200 "ok" immediately, then read the declared body before
    /// serving the next request on this connection.
    ReplyFirst,
    /// Chunked 200 immediately, then one chunk every 300ms until the
    /// connection dies.
    DripChunks,
    /// Chunked 200 carrying a Set-Cookie trailer for wsb_session.
    Trailers,
    /// Read the request headers, then stop draining: a request with a
    /// body is held unanswered, a GET gets a plain 200.
    Hold,
}

/// Raw-TCP keep-alive upstream for the item-3/5 tests; logs every body
/// read, EOF and error into `log` ("conn N: ..." lines).
pub(crate) async fn spawn_probe_upstream(
    behavior: ProbeUp,
) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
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
                    buf.drain(..head_end + 4);
                    let first = head.lines().next().unwrap_or("").to_string();
                    push(format!("headers for {first}"));
                    let cl: usize = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);

                    match behavior {
                        ProbeUp::DrainThenReply | ProbeUp::ReplyFirst | ProbeUp::Never => {
                            if matches!(behavior, ProbeUp::ReplyFirst)
                                && s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                    .await
                                    .is_err()
                            {
                                return;
                            }
                            // Consume exactly the declared body. Bytes beyond
                            // it stay in `buf`: they may be a pipelined next
                            // request. Consumed bytes are drained, so a parsed
                            // header is never mistaken for a new one.
                            let mut total = 0usize;
                            while total < cl {
                                if buf.is_empty() {
                                    let mut tmp = [0u8; 8192];
                                    match s.read(&mut tmp).await {
                                        Ok(0) => {
                                            push("EOF".into());
                                            return;
                                        }
                                        Ok(k) => buf.extend_from_slice(&tmp[..k]),
                                        Err(e) => {
                                            push(format!("read error {e}"));
                                            return;
                                        }
                                    }
                                }
                                let take = (cl - total).min(buf.len());
                                buf.drain(..take);
                                total += take;
                                push(format!("read {take} body bytes (total {total})"));
                            }
                            if matches!(behavior, ProbeUp::DrainThenReply)
                                && s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                    .await
                                    .is_err()
                            {
                                return;
                            }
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
                        ProbeUp::Hold => {
                            if cl > 0 {
                                // A body it never drains and never
                                // answers: the gate's upstream
                                // write-stall timeout must end this.
                                std::future::pending::<()>().await;
                            }
                            if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await
                                .is_err()
                            {
                                return;
                            }
                            continue 'conn;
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
pub(crate) async fn read_to_end(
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

pub(crate) fn post_head(proxy: SocketAddr, token: &str, path: &str, len: usize) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\n\r\n"
    )
}

pub(crate) fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A unique temp dir removed on drop, for tests whose children finish in-test.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new() -> TempDir {
        TempDir(fresh_path())
    }
}

impl std::ops::Deref for TempDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TempDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
