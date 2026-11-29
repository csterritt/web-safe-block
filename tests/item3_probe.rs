/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Behavioural probes: how the gate handles stalled / dripped proxied
//! request bodies and dripping upstream responses. These tests print
//! timelines; they do not assert on the behaviour being observed.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::header;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use web_safe_block::monitor::EventQueue;
use web_safe_block::users::{self, UserStore};
use web_safe_block::{Config, Limits};

fn limits() -> Limits {
    Limits {
        max_upstream_requests: 1,
        upstream_response_timeout: Duration::from_millis(500),
        upstream_body_idle_timeout: Duration::from_secs(1),
        ..Limits::default()
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Fresh empty directory under the system temp dir.
fn temp_dir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "wsb-probe-{}-{}",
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

/// Start the proxy against `upstream` with the given limits.
async fn spawn_proxy(upstream: &str, limits: Limits) -> SocketAddr {
    let events = Arc::new(EventQueue::new(100));
    let config = Config {
        users: Arc::new(UserStore::open(&user_db()).unwrap()),
        upstream: upstream.parse().unwrap(),
        front_page_message: "Site Description Here".into(),
        session_ttl: Duration::from_secs(600),
        cookie_secure: false,
        fail_delay: Duration::ZERO,
        limits,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = web_safe_block::build_router(config, events).unwrap();
    tokio::spawn(async move {
        web_safe_block::serve(listener, router, limits, std::future::pending())
            .await
            .unwrap()
    });
    addr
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
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect::<Vec<_>>()[0]
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("wsb_session=")
        .unwrap()
        .to_string()
}

// ---------------------------------------------------------------------
// Timeline

type Timeline = Arc<Mutex<Vec<(u128, String)>>>;

fn tl_new() -> Timeline {
    Arc::new(Mutex::new(Vec::new()))
}

fn log(tl: &Timeline, start: Instant, msg: impl Into<String>) {
    tl.lock()
        .unwrap()
        .push((start.elapsed().as_millis(), msg.into()));
}

fn dump(name: &str, tl: &Timeline) {
    let mut rows = tl.lock().unwrap().clone();
    rows.sort_by_key(|(ms, _)| *ms);
    eprintln!("===== TIMELINE {name} =====");
    for (ms, msg) in &rows {
        eprintln!("{ms:>6}ms {msg}");
    }
    eprintln!("===== END {name} =====");
}

// ---------------------------------------------------------------------
// Fake upstream

#[derive(Clone, Copy)]
enum UpBehavior {
    /// Read the request body until Content-Length bytes, then reply 200.
    Buffer,
    /// Reply a complete 200 immediately without reading the body.
    EarlyComplete,
    /// Reply 200 chunked immediately, drip one chunk every 300ms.
    Drip,
}

/// Raw TCP upstream; each connection is numbered for visibility.
async fn spawn_upstream(tl: Timeline, start: Instant, behavior: UpBehavior) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut n = 0usize;
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            n += 1;
            let tl = tl.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_conn(stream, n, tl.clone(), start, behavior).await {
                    log(&tl, start, format!("upstream conn {n}: io error {e}"));
                }
            });
        }
    });
    addr
}

/// Log a body read on an upstream connection.
fn log_body_read(tl: &Timeline, start: Instant, n: usize, k: usize, total: usize) {
    log(
        tl,
        start,
        format!("conn {n}: read {k} body bytes (total {total})"),
    );
}

/// Read+log request-body bytes until EOF or error; returns (total, ended).
async fn read_body_until_end(
    rd: &mut OwnedReadHalf,
    tl: &Timeline,
    start: Instant,
    n: usize,
    mut total: usize,
) -> (usize, bool) {
    let mut tmp = [0u8; 8192];
    loop {
        match rd.read(&mut tmp).await {
            Ok(0) => {
                log(tl, start, format!("upstream conn {n}: EOF"));
                return (total, true);
            }
            Ok(k) => {
                total += k;
                log_body_read(tl, start, n, k, total);
            }
            Err(e) => {
                log(
                    tl,
                    start,
                    format!("upstream conn {n}: read error {:?}: {e}", e.kind()),
                );
                return (total, true);
            }
        }
    }
}

/// Read HTTP requests on one upstream connection until it dies.
async fn handle_conn(
    stream: TcpStream,
    n: usize,
    tl: Timeline,
    start: Instant,
    behavior: UpBehavior,
) -> std::io::Result<()> {
    let (mut rd, mut wr) = stream.into_split();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        // Accumulate until a full header block is in `buf`.
        let head_end = loop {
            if let Some(p) = find(&buf, b"\r\n\r\n") {
                break p;
            }
            let mut tmp = [0u8; 8192];
            let k = rd.read(&mut tmp).await?;
            if k == 0 {
                log(&tl, start, format!("upstream conn {n}: EOF during headers"));
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..k]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let mut body_start = buf.split_off(head_end + 4);
        buf.clear();
        let first = head.lines().next().unwrap_or("").to_string();
        let method = first.split_whitespace().next().unwrap_or("?").to_string();
        let path = first.split_whitespace().nth(1).unwrap_or("?").to_string();
        let cl: usize = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse().ok())
            .unwrap_or(0);
        log(&tl, start, format!("conn {n}: headers for {method} {path}"));

        if path == "/probe" {
            wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await?;
            log(&tl, start, format!("conn {n}: probe served"));
            continue;
        }

        // Body-carrying request: dispatch on the scenario behaviour.
        let mut total = body_start.len();
        if total > 0 {
            log_body_read(&tl, start, n, total, total);
        }
        match behavior {
            UpBehavior::Buffer => {
                // Read until the whole declared body arrived, then reply.
                while total < cl {
                    let (t, ended) = read_body_until_end(&mut rd, &tl, start, n, total).await;
                    total = t;
                    if ended {
                        return Ok(());
                    }
                }
                log(&tl, start, format!("conn {n}: body complete, replying 200"));
                wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await?;
                // Keep serving further requests on this connection.
            }
            UpBehavior::EarlyComplete => {
                wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await?;
                log(
                    &tl,
                    start,
                    format!("conn {n}: wrote complete 200 immediately"),
                );
                read_body_until_end(&mut rd, &tl, start, n, total).await;
                return Ok(());
            }
            UpBehavior::Drip => {
                wr.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await?;
                log(&tl, start, format!("conn {n}: wrote chunked 200 header"));
                let wtl = tl.clone();
                let writer = tokio::spawn(async move {
                    for _ in 0..34 {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        if let Err(e) = wr.write_all(b"1\r\nx\r\n").await {
                            log(
                                &wtl,
                                start,
                                format!("conn {n}: chunk write error {:?}: {e}", e.kind()),
                            );
                            return;
                        }
                        log(&wtl, start, format!("conn {n}: wrote chunk"));
                    }
                });
                read_body_until_end(&mut rd, &tl, start, n, total).await;
                writer.abort();
                return Ok(());
            }
        }
        // Any leftover bytes past the headers of the previous request were
        // already counted as body; clear so they aren't reparsed.
        body_start.clear();
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------
// Client side

/// Read half logger: logs the status line, every chunk, EOF, errors.
fn spawn_client_reader(
    mut rd: OwnedReadHalf,
    tl: Timeline,
    start: Instant,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf: Vec<u8> = Vec::new();
        let mut status_logged = false;
        let mut total = 0usize;
        let mut tmp = [0u8; 8192];
        loop {
            match rd.read(&mut tmp).await {
                Ok(0) => {
                    log(&tl, start, "client: downstream EOF".to_string());
                    return;
                }
                Ok(k) => {
                    buf.extend_from_slice(&tmp[..k]);
                    if !status_logged && let Some(p) = find(&buf, b"\r\n") {
                        let line = String::from_utf8_lossy(&buf[..p]).to_string();
                        log(&tl, start, format!("client: response status '{line}'"));
                        status_logged = true;
                    }
                    total += k;
                    log(
                        &tl,
                        start,
                        format!("client: read {k} response bytes (total {total})"),
                    );
                }
                Err(e) => {
                    log(
                        &tl,
                        start,
                        format!("client: downstream read error {:?}: {e}", e.kind()),
                    );
                    return;
                }
            }
        }
    })
}

/// Permit probe: GET /probe every 100ms starting at +100ms, logging only
/// status changes, until `window` elapses.
fn spawn_probe(
    tl: Timeline,
    start: Instant,
    proxy: SocketAddr,
    token: String,
    window: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = client();
        let url = format!("http://{proxy}/probe");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut last: Option<String> = None;
        while start.elapsed() < window {
            let st = match client
                .get(&url)
                .header(header::COOKIE, format!("wsb_session={token}"))
                .send()
                .await
            {
                Ok(r) => r.status().as_u16().to_string(),
                Err(e) => format!("ERR {e}"),
            };
            if last.as_deref() != Some(st.as_str()) {
                log(&tl, start, format!("probe: {st}"));
                last = Some(st);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
}

/// Connect to the proxy and send a raw request head; returns the halves.
async fn connect_and_head(
    proxy: SocketAddr,
    req_head: &str,
    tl: &Timeline,
    start: Instant,
) -> (OwnedReadHalf, OwnedWriteHalf) {
    let stream = TcpStream::connect(proxy).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    wr.write_all(req_head.as_bytes()).await.unwrap();
    log(tl, start, "client: sent request headers".to_string());
    (rd, wr)
}

fn post_head(proxy: SocketAddr, token: &str) -> String {
    format!(
        "POST /up HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000\r\n\r\n"
    )
}

fn get_head(proxy: SocketAddr, token: &str) -> String {
    format!("GET /drip HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\n\r\n")
}

/// Write `k` body bytes, logging the outcome.
async fn write_body(wr: &mut OwnedWriteHalf, tl: &Timeline, start: Instant, k: usize) -> bool {
    match wr.write_all(&vec![b'x'; k]).await {
        Ok(()) => {
            log(tl, start, format!("client: wrote {k} body bytes"));
            true
        }
        Err(e) => {
            log(
                tl,
                start,
                format!("client: write error {:?}: {e}", e.kind()),
            );
            false
        }
    }
}

async fn sleep_until(start: Instant, ms: u64) {
    let target = Duration::from_millis(ms);
    if start.elapsed() < target {
        tokio::time::sleep(target - start.elapsed()).await;
    }
}

// ---------------------------------------------------------------------
// Scenarios

async fn setup(behavior: UpBehavior) -> (Timeline, Instant, SocketAddr, String) {
    let tl = tl_new();
    let start = Instant::now();
    let upstream = spawn_upstream(tl.clone(), start, behavior).await;
    let proxy = spawn_proxy(&format!("http://{upstream}"), limits()).await;
    let token = login_token(&client(), &format!("http://{proxy}")).await;
    (tl, start, proxy, token)
}

/// S1: stalled upload against an upstream that waits for the full body.
#[tokio::test(flavor = "multi_thread")]
async fn buffering_upstream_stalled_upload() {
    let (tl, start, proxy, token) = setup(UpBehavior::Buffer).await;
    let window = Duration::from_secs(4);
    let probe = spawn_probe(tl.clone(), start, proxy, token.clone(), window);

    let (rd, mut wr) = connect_and_head(proxy, &post_head(proxy, &token), &tl, start).await;
    let reader = spawn_client_reader(rd, tl.clone(), start);

    let wtl = tl.clone();
    let writer = tokio::spawn(async move {
        write_body(&mut wr, &wtl, start, 10).await;
        sleep_until(start, 1500).await;
        write_body(&mut wr, &wtl, start, 100).await;
        sleep_until(start, 2500).await;
        write_body(&mut wr, &wtl, start, 100).await;
    });

    tokio::time::sleep(window).await;
    probe.abort();
    reader.abort();
    writer.abort();
    dump("S1 buffering_upstream_stalled_upload", &tl);
}

/// S2: steadily dripped upload; is the 500ms response timeout total?
#[tokio::test(flavor = "multi_thread")]
async fn buffering_upstream_dripped_upload() {
    let (tl, start, proxy, token) = setup(UpBehavior::Buffer).await;
    let window = Duration::from_secs(3);
    let probe = spawn_probe(tl.clone(), start, proxy, token.clone(), window);

    let (rd, mut wr) = connect_and_head(proxy, &post_head(proxy, &token), &tl, start).await;
    let reader = spawn_client_reader(rd, tl.clone(), start);

    let wtl = tl.clone();
    let writer = tokio::spawn(async move {
        let mut at = 100u64;
        loop {
            sleep_until(start, at).await;
            if !write_body(&mut wr, &wtl, start, 1).await {
                return;
            }
            at += 100;
        }
    });

    tokio::time::sleep(window).await;
    probe.abort();
    reader.abort();
    writer.abort();
    dump("S2 buffering_upstream_dripped_upload", &tl);
}

/// S3: upstream sends a complete 200 without reading the body.
#[tokio::test(flavor = "multi_thread")]
async fn early_complete_response() {
    let (tl, start, proxy, token) = setup(UpBehavior::EarlyComplete).await;
    let window = Duration::from_secs(4);
    let probe = spawn_probe(tl.clone(), start, proxy, token.clone(), window);

    let (rd, mut wr) = connect_and_head(proxy, &post_head(proxy, &token), &tl, start).await;
    let reader = spawn_client_reader(rd, tl.clone(), start);

    let wtl = tl.clone();
    let writer = tokio::spawn(async move {
        write_body(&mut wr, &wtl, start, 10).await;
        sleep_until(start, 1500).await;
        write_body(&mut wr, &wtl, start, 100).await;
        sleep_until(start, 2500).await;
        write_body(&mut wr, &wtl, start, 100).await;
    });

    tokio::time::sleep(window).await;
    probe.abort();
    reader.abort();
    writer.abort();
    dump("S3 early_complete_response", &tl);
}

/// S4: upstream starts a chunked response immediately while the upload stalls.
#[tokio::test(flavor = "multi_thread")]
async fn early_streaming_response_stalled_upload() {
    let (tl, start, proxy, token) = setup(UpBehavior::Drip).await;
    let window = Duration::from_secs(5);
    let probe = spawn_probe(tl.clone(), start, proxy, token.clone(), window);

    let (rd, mut wr) = connect_and_head(proxy, &post_head(proxy, &token), &tl, start).await;
    let reader = spawn_client_reader(rd, tl.clone(), start);

    let wtl = tl.clone();
    let writer = tokio::spawn(async move {
        write_body(&mut wr, &wtl, start, 10).await;
        // Stall: no further writes. At +4000ms drop the connection.
        sleep_until(start, 4000).await;
        wr.shutdown().await.ok();
        log(&wtl, start, "client: dropped connection".to_string());
    });

    tokio::time::sleep(window).await;
    probe.abort();
    reader.abort();
    writer.abort();
    dump("S4 early_streaming_response_stalled_upload", &tl);
}

/// S3b: like S3 but the client keeps its write half open for the whole
/// window, so a downstream/upstream close would be the gate's doing.
#[tokio::test(flavor = "multi_thread")]
async fn early_complete_response_body_kept_open() {
    let (tl, start, proxy, token) = setup(UpBehavior::EarlyComplete).await;
    let window = Duration::from_secs(8);
    let probe = spawn_probe(tl.clone(), start, proxy, token.clone(), window);

    let (rd, mut wr) = connect_and_head(proxy, &post_head(proxy, &token), &tl, start).await;
    let reader = spawn_client_reader(rd, tl.clone(), start);

    let wtl = tl.clone();
    let writer = tokio::spawn(async move {
        write_body(&mut wr, &wtl, start, 10).await;
        for at in [1500u64, 2500, 4000, 6000] {
            sleep_until(start, at).await;
            write_body(&mut wr, &wtl, start, 100).await;
        }
        wr
    });

    tokio::time::sleep(window).await;
    let _wr = writer.await.unwrap(); // held open until the window ends
    probe.abort();
    reader.abort();
    dump("S3b early_complete_response_body_kept_open", &tl);
}

/// S5: GET with no body; upstream drips a chunked response.
#[tokio::test(flavor = "multi_thread")]
async fn dripping_response_get() {
    let (tl, start, proxy, token) = setup(UpBehavior::Drip).await;
    let window = Duration::from_secs(5);
    let probe = spawn_probe(tl.clone(), start, proxy, token.clone(), window);

    let (rd, mut wr) = connect_and_head(proxy, &get_head(proxy, &token), &tl, start).await;
    let reader = spawn_client_reader(rd, tl.clone(), start);

    let wtl = tl.clone();
    let writer = tokio::spawn(async move {
        // No body. At +4000ms drop the connection.
        sleep_until(start, 4000).await;
        wr.shutdown().await.ok();
        log(&wtl, start, "client: dropped connection".to_string());
    });

    tokio::time::sleep(window).await;
    probe.abort();
    reader.abort();
    writer.abort();
    dump("S5 dripping_response_get", &tl);
}
