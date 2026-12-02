/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

mod common;

use common::*;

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
    // A TCP monitor needs a pass phrase: serve refuses without the file.
    edit_config(
        &dir.join("config.toml"),
        "monitor_addr",
        "monitor_addr = \"127.0.0.1:0\"",
    );
    let out = bin().arg("serve").current_dir(&dir).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("is a TCP port, which needs a monitor pass phrase"),
        "{stderr}"
    );
    assert!(stderr.contains("set-monitor-passphrase"), "{stderr}");

    // Weak phrases are refused and write nothing, including a phrase that
    // met the old 20-non-whitespace-character monitor minimum.
    for weak in ["short\n", "monitor test phrase 99!\n"] {
        let out = run_set_monitor_passphrase(&dir, weak);
        assert!(!out.status.success(), "{weak}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("too weak"), "{stderr}");
        assert!(!dir.join("monitor-passphrase").exists());
    }

    let out = run_set_monitor_passphrase(&dir, &format!("{MONITOR_PHRASE}\n"));
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("monitor-passphrase").exists());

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
}

/// serve under `umask 000` still creates the monitor unix socket with mode
/// 0600, and a client can connect and read it.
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
}

/// `web-safe-block monitor` on the default unix socket: with no pass
/// phrase it streams daily_counts directly.
#[test]
fn cli_monitor_unix_streams() {
    use std::io::BufReader;
    let dir = config_dir();
    assert!(
        run_add_user(&dir, "alice Correct-Horse-Battery-42\n")
            .status
            .success()
    );
    edit_config(
        &dir.join("config.toml"),
        "listen_addr",
        "listen_addr = \"127.0.0.1:0\"",
    );
    let sock = dir.join("monitor.sock");
    let mut serve = bin()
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
        assert!(serve.try_wait().unwrap().is_none(), "serve exited early");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut m = bin()
        .arg("monitor")
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(m.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("\"daily_counts\""), "{line}");
    m.kill().unwrap();
    m.wait().unwrap();
    serve.kill().unwrap();
    serve.wait().unwrap();
}

/// With a `monitor-passphrase` file the unix socket asks for the phrase
/// too: a wrong one exits 1 with the auth error on stderr, the right one
/// on piped stdin (non-TTY) gets the stream.
#[test]
fn cli_monitor_unix_auth() {
    use std::io::BufReader;
    let dir = config_dir();
    assert!(
        run_add_user(&dir, "alice Correct-Horse-Battery-42\n")
            .status
            .success()
    );
    let out = run_set_monitor_passphrase(&dir, &format!("{MONITOR_PHRASE}\n"));
    assert!(out.status.success(), "{out:?}");
    edit_config(
        &dir.join("config.toml"),
        "listen_addr",
        "listen_addr = \"127.0.0.1:0\"",
    );
    let sock = dir.join("monitor.sock");
    let mut serve = bin()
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
        assert!(serve.try_wait().unwrap().is_none(), "serve exited early");
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut m = bin()
        .arg("monitor")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    m.stdin
        .take()
        .unwrap()
        .write_all(b"a wrong phrase 000?\n")
        .unwrap();
    let out = m.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("authentication failed"), "{stderr}");

    let mut m = bin()
        .arg("monitor")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    m.stdin
        .take()
        .unwrap()
        .write_all(format!("{MONITOR_PHRASE}\n").as_bytes())
        .unwrap();
    let mut line = String::new();
    BufReader::new(m.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("\"daily_counts\""), "{line}");
    m.kill().unwrap();
    m.wait().unwrap();
    serve.kill().unwrap();
    serve.wait().unwrap();
}
