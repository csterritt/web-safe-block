/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

mod common;

use common::*;

// With no edge secret file (as in most of these tests), the loopback
// peer is trusted and CF-Connecting-IP keys the rate limit — that is the
// no-file contract; edge_secret_gates_and_trusts_cf_ip covers the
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

/// With an edge secret file present, every request must carry exactly one matching
/// X-WSB-Edge-Auth or it is 403 (reported as `edge_auth_failed`); a matching
/// request trusts CF-Connecting-IP regardless of the peer address, and
/// the edge header is never forwarded upstream.
#[tokio::test]
async fn edge_secret_gates_and_trusts_cf_ip() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (_dir, db) = user_db();
    let secret = "edge-test-secret-000000000000000000001!";
    let (proxy, monitor_addr, _serve) = spawn_proxy_serve(
        &upstream,
        10,
        Limits::default(),
        &db,
        Some(secret),
        false,
        Arc::new(tokio::sync::Mutex::new(())),
        std::future::pending(),
        None,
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
        .header("x-wsb-edge-auth", secret)
        .header("x-wsb-edge-auth", secret)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    for _ in 0..5 {
        assert_eq!(monitor.event()["kind"], "edge_auth_failed");
    }

    // A request with no Host at all still gets 403: the edge check runs
    // before Host validation.
    {
        use tokio::io::AsyncWriteExt;
        let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let (mut rd, mut wr) = s.into_split();
        wr.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let (resp, _, _) = read_to_end(&mut rd, Duration::from_secs(2)).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 403"), "{text}");
        assert_eq!(monitor.event()["kind"], "edge_auth_failed");
    }

    // Correct header: CF-Connecting-IP is trusted for the event ip and the
    // stamped X-Forwarded-For, and the edge header never reaches upstream.
    let cf = "198.51.100.9";
    // Whitespace is stripped before verification (case is significant).
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(
            "x-wsb-edge-auth",
            "edge-test-secret-000000000000000000001 !",
        )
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
        .header("x-wsb-edge-auth", secret)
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
            .header("x-wsb-edge-auth", secret)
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
        .header("x-wsb-edge-auth", secret)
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
        .header("x-wsb-edge-auth", secret)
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
async fn successful_login_does_not_reset_failures() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let _dir = temp_dir();
    let db = _dir.join(users::DB_FILE);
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

/// Cross-site POSTs are rejected on their headers alone, before the
/// login body is buffered: a wrong Content-Type, a missing field, or a
/// body that never arrives all get a prompt 403 (forbidden event), not
/// 415/422/408.
// The stalled raw socket and the monitor drain block; give the runtime
// another worker so the server keeps running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_site_post_rejected_before_body() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 100).await;
    let base = format!("http://{proxy}");
    let client = client();

    // Non-form Content-Type or a JSON/missing field body: 403, not
    // 415/422 — the body is never parsed.
    for (ct, body) in [
        ("text/plain", "user=alice&phrase=x"),
        ("application/json", "{\"user\":\"alice\"}"),
    ] {
        let resp = client
            .post(format!("{base}/__wsb/login"))
            .header(header::CONTENT_TYPE, ct)
            .header("sec-fetch-site", "cross-site")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "{ct}");
        assert_eq!(resp.text().await.unwrap(), "Forbidden");
    }

    // A cross-site POST whose body never arrives gets 403 promptly —
    // far under the request_body_timeout a buffered body would get.
    use std::io::Read;
    let mut s = std::net::TcpStream::connect(proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(
        format!(
            "POST /__wsb/login HTTP/1.1\r\nHost: {proxy}\r\n\
             Sec-Fetch-Site: cross-site\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: 100\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let t = std::time::Instant::now();
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => response.extend_from_slice(&buf[..n]),
        }
        if String::from_utf8_lossy(&response).contains("\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(
        t.elapsed() < Duration::from_secs(4),
        "cross-site stall was not rejected promptly: {:?}",
        t.elapsed()
    );

    // The rejections are recorded as forbidden, not a body-error `other`.
    let m = MonitorClient::connect(monitor_addr);
    let forbidden: u64 = m
        .daily
        .iter()
        .map(|d| d["counts"]["forbidden"].as_u64().unwrap_or(0))
        .sum();
    assert!(forbidden >= 3, "daily: {:?}", m.daily);

    // The login and logout redirects carry Set-Cookie and must not be
    // cached.
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let cookie = set_cookie_values(&resp)[0]
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let resp = client
        .post(format!("{base}/__wsb/logout"))
        .header(header::COOKIE, cookie)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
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

/// With every login-waiter slot held (here a single one, parked behind a
/// held hash slot), a further login is refused 503 `login_busy`.
#[tokio::test(flavor = "multi_thread")]
async fn login_waiters_saturated_is_busy() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let hash_slot = Arc::new(tokio::sync::Mutex::new(()));
    let limits = Limits {
        max_login_waiters: 1,
        ..Limits::default()
    };
    let (_dir, db) = user_db();
    let (proxy, _monitor_addr, _serve) = spawn_proxy_serve(
        &upstream,
        10,
        limits,
        &db,
        None,
        false,
        hash_slot.clone(),
        std::future::pending(),
        None,
    )
    .await;
    let _held = hash_slot.lock().await;
    let base = format!("http://{proxy}");
    let client = client();
    let login = |client: &reqwest::Client| {
        client
            .post(format!("{base}/__wsb/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body("user=alice&phrase=wrong&next=%2F")
            .send()
    };
    // Some login takes the only waiter permit and parks on the hash slot
    // we hold — which request wins the race does not matter.
    let first = tokio::spawn(login(&client));
    // Probe until a login is refused: that proves a request holds the
    // permit, after which every probe is refused deterministically. A
    // probe can itself win the race and park on the hash slot — keep it
    // spawned rather than awaiting it (an awaited probe would block the
    // test; a cancelled one releases the permit again), and let the next
    // probe prove saturation.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut parked = Vec::new();
    loop {
        let mut probe = tokio::spawn(login(&client));
        match tokio::time::timeout(Duration::from_secs(2), &mut probe).await {
            Ok(Ok(Ok(resp))) if resp.status() == 503 => break,
            // A completed probe that was not refused should be impossible
            // while the hash slot is held, but keep probing regardless.
            Ok(Ok(Ok(resp))) => eprintln!("probe answered {}, retrying", resp.status()),
            Ok(Ok(Err(e))) => panic!("probe failed: {e}"),
            Ok(Err(e)) => panic!("probe task failed: {e}"),
            Err(_) => {
                // The probe parked on the hash slot: its handler now
                // holds the permit, so a further probe is refused.
                parked.push(probe);
                let resp = tokio::time::timeout(Duration::from_secs(2), login(&client))
                    .await
                    .expect("a parked login must busy the queue")
                    .unwrap();
                assert_eq!(resp.status(), 503);
                break;
            }
        }
        assert!(std::time::Instant::now() < deadline, "never saw 503");
        tokio::task::yield_now().await;
    }
    let resp = login(&client).await.unwrap();
    assert_eq!(resp.status(), 503);
    assert!(resp.text().await.unwrap().contains("Server busy"));
    drop(_held);
    first.await.unwrap().unwrap();
    for p in parked {
        let _ = p.await;
    }
}

/// `cookie_secure = true` end to end: the session cookie is
/// `__Host-wsb_session` with Secure, an http Origin is cross-site, the
/// upstream sees `X-Forwarded-Proto: https`, and a plain `wsb_session`
/// cookie is not a credential.
#[tokio::test]
async fn cookie_secure_cookie_and_headers() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (_dir, db) = user_db();
    let (proxy, _monitor_addr, _serve) = spawn_proxy_serve(
        &upstream,
        100,
        Limits::default(),
        &db,
        None,
        true,
        Arc::new(tokio::sync::Mutex::new(())),
        std::future::pending(),
        None,
    )
    .await;
    let base = format!("http://{proxy}");
    let client = client();

    // Under cookie_secure the gate speaks https upstream-side: an http
    // Origin is cross-site.
    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, format!("http://{proxy}"))
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    let resp = client
        .post(format!("{base}/__wsb/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body("user=alice&phrase=Correct-Horse-Battery-42&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    let cookies = set_cookie_values(&resp);
    let cookie = cookies
        .iter()
        .find(|c| c.starts_with("__Host-wsb_session="))
        .unwrap_or_else(|| panic!("no __Host- cookie in {cookies:?}"));
    assert!(cookie.contains("Secure"), "{cookie}");
    let token = cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("__Host-wsb_session=")
        .unwrap();

    // The plain name is not a credential under cookie_secure.
    let resp = client
        .get(format!("{base}/dump"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // The __Host- cookie is, and the upstream sees https.
    let resp = client
        .get(format!("{base}/dump"))
        .header(header::COOKIE, format!("__Host-wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("x-forwarded-proto: https"), "{body}");
}
