/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

mod common;

use common::*;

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

    // 1 MiB header does not fit the 64 KiB upstream buffer → 502.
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

/// An authenticated CONNECT request is 501 and reported as `upgrade`;
/// nothing is forwarded upstream.
#[tokio::test(flavor = "multi_thread")]
async fn connect_requests_get_501() {
    use tokio::io::AsyncWriteExt;
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits.clone()).await;
    let (proxy, monitor_addr) = spawn_proxy_with_monitor(&upstream, 10).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;
    let mut monitor = MonitorClient::connect(monitor_addr);
    assert_eq!(monitor.event()["kind"], "login_succeeded");

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(
        format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nCookie: wsb_session={token}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (resp, _, _) = read_to_end(&mut rd, Duration::from_secs(2)).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 501"), "{text}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let e = monitor.event();
    assert_eq!(e["kind"], "upgrade", "{e}");
    assert_eq!(e["status"], 501, "{e}");
}

/// An upstream that stalls mid-body is cut off by the idle body timeout.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_upstream_body_times_out() {
    let (upstream, ..) = spawn_stalled_upstream().await.unwrap();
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
    let (upstream, served) = spawn_stalled_upstream().await.unwrap();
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
    // Wait until the upstream has seen the first request's headers —
    // from that point it holds the sole permit until its body times out.
    // Polling /bar would race for the permit itself, so the readiness
    // signal is the upstream's own request counter.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while served.load(Ordering::SeqCst) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the stalled request never reached the upstream"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // A second request finds no permit — 503, not a wait.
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

/// An authenticated request to a unix-socket upstream keeps the visitor's
/// Host header, gets X-Forwarded-For, and has wsb_session stripped.
#[tokio::test]
async fn unix_upstream_forwards() {
    let (_dir, sock) = spawn_unix_upstream().await;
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
#[tokio::test]
async fn unix_upstream_missing_socket_is_502() {
    let _dir = temp_dir();
    let sock = _dir.join("missing.sock");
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
    assert_eq!(
        h.get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=3600"
    );
    assert_eq!(h.get(header::VARY).unwrap(), "Cookie");
    assert_eq!(h.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(h.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
    assert_eq!(h.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    let body = resp.text().await.unwrap();
    let front = body.find("<p>Site Description Here</p>").unwrap();
    assert!(front < body.find("<form").unwrap(), "{body}");

    // Non-root paths render per request with their own `next`.
    let resp = client.get(format!("{base}/wp-admin")).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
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

    // A non-GET on /robots.txt is a 405, marked no-store like the other
    // gate answers, naming GET/HEAD in Allow.
    let resp = client
        .post(format!("{base}/robots.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 405);
    let h = resp.headers();
    assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(h.get(header::ALLOW).unwrap(), "GET, HEAD");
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
    let (_dir, db) = user_db();
    // With no connections, shutdown returns promptly.
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (_, _, serve) = spawn_proxy_serve(
        &upstream,
        100,
        Limits::default(),
        &db,
        None,
        false,
        Arc::new(tokio::sync::Mutex::new(())),
        async move {
            let _ = rx.await;
        },
        None,
    )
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
    let (proxy, _, serve) = spawn_proxy_serve(
        &upstream,
        100,
        limits,
        &db,
        None,
        false,
        Arc::new(tokio::sync::Mutex::new(())),
        async move {
            let _ = rx.await;
        },
        None,
    )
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
/// fails closed to the peer address. Runs without an edge secret file, so
/// believing a loopback client's CF-Connecting-IP here is the documented
/// no-file loopback-trust contract (see edge_secret_gates_and_trusts_cf_ip).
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

/// (a) S1: a buffering upstream + stalled upload → the upload idle
/// timeout aborts it (408), upstream sees EOF, the client connection is
/// closed, the permit is freed, and bytes written after the 408 never
/// reach upstream.
#[tokio::test]
async fn stalled_upload_408_closes_both_sides() {
    use tokio::io::AsyncWriteExt;
    let (upstream, ulog) = spawn_probe_upstream(ProbeUp::DrainThenReply).await;
    let limits = Limits {
        max_upstream_requests: 1,
        upstream_body_idle_timeout: Duration::from_millis(400),
        upstream_response_timeout: Duration::from_secs(30),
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
    assert!(text.contains("408"), "no 408 in: {text}");
    assert!(eof, "client connection was not closed");
    assert!(ms < 2000, "response took {ms}ms");

    // Bytes written after the 408 may be accepted by TCP but must never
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
        "post-408 bytes reached upstream: {log:?}"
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

/// A client upload that stalls mid-body hits upstream_body_idle_timeout:
/// the exchange aborts with a 408 and the upstream sees its body read
/// end in error.
#[tokio::test]
async fn stalled_upload_idle_timeout() {
    use tokio::io::AsyncWriteExt;
    let (upstream, ulog) = spawn_probe_upstream(ProbeUp::DrainThenReply).await;
    let limits = Limits {
        upstream_body_idle_timeout: Duration::from_millis(400),
        upstream_response_timeout: Duration::from_secs(30),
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
    // Nothing more is sent: the idle timeout must end the exchange even
    // though the total response timeout is far away.
    let (resp, _, ms) = read_to_end(&mut rd, Duration::from_secs(4)).await;
    let text = String::from_utf8_lossy(&resp).to_string();
    assert!(text.contains("408"), "no 408 in: {text}");
    assert!(ms < 3000, "upload never timed out ({ms}ms): {text}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = ulog.lock().unwrap().clone();
    assert!(
        log.iter().any(|l| l.contains("EOF") || l.contains("error")),
        "upstream saw no connection end: {log:?}"
    );
}

/// (b) S2: a steadily dripped upload that takes longer than
/// `upstream_response_timeout` to a body-buffering upstream now
/// SUCCEEDS — the header timeout starts only when the upload ends;
/// stalls stay bounded by the upload idle timeout.
#[tokio::test]
async fn dripped_upload_completes_and_gets_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    wr.write_all(post_head(proxy, &token, "/up", 20).as_bytes())
        .await
        .unwrap();
    // Drip the 20-byte body over ~1.5s — well past the 500ms header
    // timeout — then finish it.
    // The write half stays open well past the response: a half-close
    // right at upload end could race the reply and discard it.
    let writer = tokio::spawn(async move {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(75)).await;
            if wr.write_all(b"x").await.is_err() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() > Duration::from_secs(4) {
            panic!("no response within 4s");
        }
        match tokio::time::timeout(Duration::from_secs(4), rd.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(k)) => buf.extend_from_slice(&tmp[..k]),
            Err(_) => panic!("read timed out"),
        }
        if find_bytes(&buf, b"\r\n\r\n").is_some() {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    assert!(text.contains("200 OK"), "no 200 in: {text}");
    assert!(
        start.elapsed() > Duration::from_millis(500),
        "answered before the upload ended?"
    );
    writer.abort();
    let log = ulog.lock().unwrap().clone();
    assert!(
        log.iter().any(|l| l.contains("total 20")),
        "full upload never reached upstream: {log:?}"
    );
}

/// A GET (no body) to an upstream that never answers still 504s at
/// `upstream_response_timeout`, measured from request start.
#[tokio::test]
async fn unanswered_get_504s_at_response_timeout() {
    let (upstream, _ulog) = spawn_probe_upstream(ProbeUp::Never).await;
    let limits = Limits {
        upstream_response_timeout: Duration::from_millis(400),
        ..Limits::default()
    };
    let proxy = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let start = std::time::Instant::now();
    let resp = client
        .get(format!("{base}/never"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 504);
    assert!(start.elapsed() < Duration::from_secs(2));
}

/// Once the upload is complete the response-header timeout runs from
/// that moment, not from request start: an upstream that drains the body
/// but never answers 504s `upstream_response_timeout` after the upload
/// ended.
#[tokio::test]
async fn unanswered_upload_504s_after_upload_ends() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (upstream, _ulog) = spawn_probe_upstream(ProbeUp::Never).await;
    let limits = Limits {
        upstream_response_timeout: Duration::from_millis(400),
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
    // Finish the upload 400ms in; a request-start timer would fire about
    // now, the upload-end one only ~400ms later.
    tokio::time::sleep(Duration::from_millis(400)).await;
    wr.write_all(&[b'x'; 10]).await.unwrap();

    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let start = std::time::Instant::now();
    while find_bytes(&buf, b"\r\n\r\n").is_none() {
        match tokio::time::timeout(Duration::from_secs(3), rd.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(k)) => buf.extend_from_slice(&tmp[..k]),
            Err(_) => panic!("no response within 3s"),
        }
    }
    let ms = start.elapsed().as_millis() as u64;
    let text = String::from_utf8_lossy(&buf).to_string();
    assert!(text.contains("504"), "no 504 in: {text}");
    assert!(
        ms >= 300,
        "504 came {ms}ms in — timer ran from request start, not upload end"
    );
    assert!(ms < 2500, "504 took {ms}ms");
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

/// An upstream that stops draining a large upload is cut off by
/// `upstream_write_stall_timeout` (no exchange deadline configured): the
/// request fails promptly and the upstream permit is released.
#[tokio::test(flavor = "multi_thread")]
async fn upstream_stall_on_upload_times_out() {
    let (upstream, _ulog) = spawn_probe_upstream(ProbeUp::Hold).await;
    let limits = Limits {
        max_upstream_requests: 1,
        upstream_write_stall_timeout: Duration::from_millis(400),
        upstream_response_timeout: Duration::from_secs(30),
        upstream_body_idle_timeout: Duration::from_secs(30),
        upstream_exchange_max: None,
        ..Limits::default()
    };
    let proxy = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    // 8 MiB far exceeds the socket buffers: once the upstream stops
    // reading, the write to it stalls.
    let start = std::time::Instant::now();
    let resp = client
        .post(format!("{base}/big"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .body(vec![b'x'; 8 * 1024 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "stalled upstream write never timed out: {:?}",
        start.elapsed()
    );

    // The permit is free again: a GET (which the upstream answers)
    // gets through on the sole permit.
    let resp = client
        .get(format!("{base}/ok"))
        .header(header::COOKIE, format!("wsb_session={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

/// The shared exchange deadline firing mid-upload ends the request with
/// a 504 right away — the response-header wait never begins.
#[tokio::test(flavor = "multi_thread")]
async fn exchange_max_during_upload_504s() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (upstream, _ulog) = spawn_probe_upstream(ProbeUp::Never).await;
    let limits = Limits {
        upstream_exchange_max: Some(Duration::from_millis(400)),
        upstream_response_timeout: Duration::from_secs(30),
        ..Limits::default()
    };
    let proxy = spawn_proxy_full(&upstream, 100, limits).await.0;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(post_head(proxy, &token, "/up", 40).as_bytes())
        .await
        .unwrap();
    // Upload still in progress well past the 400ms exchange deadline.
    let writer = tokio::spawn(async move {
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if wr.write_all(b"x").await.is_err() {
                break;
            }
        }
    });
    let start = std::time::Instant::now();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    while find_bytes(&buf, b"\r\n\r\n").is_none() {
        match tokio::time::timeout(Duration::from_secs(3), rd.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(k)) => buf.extend_from_slice(&tmp[..k]),
            Err(_) => panic!("no response within 3s"),
        }
    }
    writer.abort();
    let text = String::from_utf8_lossy(&buf).to_string();
    assert!(text.contains("504"), "no 504 in: {text}");
    assert!(
        start.elapsed() < Duration::from_millis(2500),
        "504 took {:?} — the header wait ran after the deadline",
        start.elapsed()
    );
}

/// An authenticated `OPTIONS *` cannot be rewritten into an upstream
/// URI: it is answered 400, not 502, and nothing is forwarded.
#[tokio::test]
async fn options_star_gets_400() {
    use tokio::io::AsyncWriteExt;
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_upstream(hits.clone()).await;
    let proxy = spawn_proxy(&upstream).await;
    let base = format!("http://{proxy}");
    let client = client();
    let token = login_token(&client, &base).await;

    let s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    wr.write_all(
        format!("OPTIONS * HTTP/1.1\r\nHost: {proxy}\r\nCookie: wsb_session={token}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let (resp, _, _) = read_to_end(&mut rd, Duration::from_secs(2)).await;
    let text = String::from_utf8_lossy(&resp).to_string();
    assert!(text.starts_with("HTTP/1.1 400"), "{text}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}
