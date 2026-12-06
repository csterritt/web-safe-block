/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

mod common;

use common::*;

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

#[tokio::test]
async fn sessions_survive_restart() {
    let upstream = spawn_upstream(Arc::new(AtomicUsize::new(0))).await;
    let (_dir, db) = user_db();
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

    // The purge tick (200 ms) reloads sessions from the db; poll until
    // the token stops resolving rather than sleeping a fixed interval.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if token_status(&client, &base, &token).await == 401 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "removed user's session stayed valid"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let conn = users::open_for_remove(&db).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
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
}
