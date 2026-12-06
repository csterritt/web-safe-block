/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

mod common;

use common::*;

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
    let dir = TempDir::new();
    for cmd in [
        "serve",
        "add-user",
        "set-monitor-passphrase",
        "generate-edge-secret",
    ] {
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
}

/// `generate-edge-secret` prints a random secret once, writes only a 0600
/// sha256 digest file named `edge_secret`, and resolves that file next to
/// `-c` config.
#[test]
fn cli_generate_edge_secret() {
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir();
    let path = dir.join("edge_secret");

    let out = run_generate_edge_secret(&dir);
    assert!(out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("wrote edge secret digest"), "{stderr}");
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("sha256:"), "{text}");

    // The printed secret is 64 hex chars, is not stored, and its digest is.
    let secret = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert_eq!(secret.len(), 64, "{secret}");
    assert!(
        secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert!(!text.contains(&secret), "plaintext secret stored: {text}");
    assert_eq!(text, format!("sha256:{}\n", sha256_hex(&secret)));

    // A second run rotates: a different secret, and the file follows.
    let out2 = run_generate_edge_secret(&dir);
    assert!(out2.status.success());
    let secret2 = String::from_utf8(out2.stdout).unwrap().trim().to_string();
    assert_ne!(secret, secret2);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("sha256:{}\n", sha256_hex(&secret2))
    );

    // A `-c` config in a subdirectory puts edge_secret beside it.
    let dir = TempDir::new();
    std::fs::create_dir(dir.join("sub")).unwrap();
    let out = bin()
        .args(["-c", "sub/my.toml", "write-config"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let out = bin()
        .args(["generate-edge-secret", "-c", "sub/my.toml"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("sub/edge_secret").exists());
    assert!(!dir.join("edge_secret").exists());
}

#[test]
fn cli_write_config_and_c_flag() {
    let dir = TempDir::new();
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
    // The removed plaintext `edge_secret` key must never come back,
    // though the comment does mention the edge_secret file.
    assert!(!written.contains("edge_secret ="), "{written}");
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
}

#[test]
fn cli_add_user() {
    let dir = config_dir();
    let out = run_add_user(
        &dir,
        "alice Open Sesame Number Forty 4!\nbob  Big Secret Phrase Number 99!\n",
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
            .lookup("bob", "big secret phrase number 99!")
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .lookup("alice", "open sesame number forty 4!")
            .unwrap()
            .is_some()
    );
    // carol shares alice's phrase and logs in with it too.
    assert_eq!(
        store
            .lookup("carol", "open sesame number forty 4!")
            .unwrap(),
        Some("carol".into())
    );
    assert_eq!(
        store.lookup("dave", "fine but good enough 88!").unwrap(),
        Some("dave".into())
    );
    assert!(
        store
            .lookup("alice", "another good phrase 77!")
            .unwrap()
            .is_none()
    );
}

#[test]
fn cli_remove_user() {
    let dir = config_dir();
    let out = run_add_user(
        &dir,
        "alice Correct-Horse-Battery-42\nbob Big Secret Phrase Number 99!\n",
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
            .lookup("bob", "big secret phrase number 99!")
            .unwrap()
            .is_some()
    );

    // Removing the last user leaves a database `serve` refuses.
    let out = bin()
        .args(["remove-user", "bob"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    serve_fails_with(&dir, "has no users");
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
        "alice Correct-Horse-Battery-42\nbob Big Secret Phrase Number 99!\n",
    );
    let out = bin().arg("list-users").current_dir(&dir).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, ["alice", "bob"], "{stdout}");
}

/// A users_db path that is a dangling symlink is never followed: SQLite
/// would otherwise create the uncontrolled target.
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
}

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
}

/// write-config creates config.toml 0600 even under a permissive umask,
/// and a looser config warns on every command that loads it.
#[test]
fn cli_config_file_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let out = Command::new("sh")
        .arg("-c")
        .arg("umask 022; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_web-safe-block"))
        .arg("write-config")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let config = dir.join("config.toml");
    assert_eq!(
        config.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );

    // A looser config warns, naming the file, but is never chmodded.
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = bin().arg("list-users").current_dir(&dir).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("accessible to other users"), "{stderr}");
    assert!(stderr.contains("mode 0644"), "{stderr}");
    assert!(stderr.contains("config.toml"), "{stderr}");
    // CLI warnings are untimestamped — no RFC 3339 log prefix.
    assert!(
        stderr.lines().all(|l| l.starts_with("web-safe-block:")),
        "{stderr}"
    );
    assert_eq!(
        config.metadata().unwrap().permissions().mode() & 0o777,
        0o644
    );
}

/// An edge_secret file that is malformed, a dangling symlink, or
/// unreadable fails serve at startup — never silently ignored.
#[test]
fn cli_bad_edge_secret_refuses_serve() {
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir();
    assert!(
        run_add_user(&dir, "alice Correct-Horse-Battery-42\n")
            .status
            .success()
    );
    let path = dir.join("edge_secret");
    let serve_fails = |needle: &str| {
        let out = bin().arg("serve").current_dir(&dir).output().unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("edge secret"), "stderr: {stderr}");
        assert!(stderr.contains(needle), "stderr: {stderr}");
    };

    std::fs::write(&path, "not-a-hash\n").unwrap();
    serve_fails("invalid");

    // A dangling symlink is a startup error, not a missing file.
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(dir.join("no-such-target"), &path).unwrap();
    serve_fails("dangling symlink");

    // An unreadable file is a startup error — but root reads anything.
    if unsafe { libc::geteuid() } != 0 {
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, format!("sha256:{}\n", "a".repeat(64))).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        serve_fails("cannot read");
    }
}

/// The default `unix:monitor.sock` resolves next to the config file; for
/// a config in the cwd that is the bare name `monitor.sock`, whose parent
/// is `.` — and a world-writable `.` must still warn.
#[test]
fn cli_unix_monitor_warns_on_writable_dir() {
    use std::io::BufRead;
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir();
    assert!(
        run_add_user(&dir, "alice Correct-Horse-Battery-42\n")
            .status
            .success()
    );
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut child = bin()
        .arg("serve")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The warning fires during startup; wait for the listening line.
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    for _ in 0..10 {
        line.clear();
        if out.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if line.contains("listening on") {
            break;
        }
    }
    assert!(line.contains("listening on"), "{line}");
    // Stop the process cleanly and collect its stderr.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("writable by other users"), "{stderr}");
}

/// `web-safe-block monitor` over a TCP monitor_addr: the pass phrase is
/// read from stdin, a second client gets the busy refusal, and a clean
/// server close exits the connected client 0. (The auth throttle would
/// need many failures and a wait, so it stays untested here.)
#[test]
fn cli_monitor_tcp() {
    use std::io::{BufRead, Write};
    let dir = config_dir();
    assert!(
        run_add_user(&dir, "alice Correct-Horse-Battery-42\n")
            .status
            .success()
    );
    assert!(
        run_set_monitor_passphrase(&dir, &format!("{MONITOR_PHRASE}\n"))
            .status
            .success()
    );
    let free_port = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let port = free_port();
    let listen = free_port();
    edit_config(
        &dir.join("config.toml"),
        "monitor_addr",
        &format!("monitor_addr = \"127.0.0.1:{port}\""),
    );
    // Other tests run serve in parallel; do not collide on the default
    // listen port.
    edit_config(
        &dir.join("config.toml"),
        "listen_addr",
        &format!("listen_addr = \"127.0.0.1:{listen}\""),
    );
    let serve = bin()
        .arg("serve")
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Wait until the monitor accepts.
    let mut up = false;
    for _ in 0..200 {
        if let Ok(s) = std::net::TcpStream::connect(format!("127.0.0.1:{port}")) {
            drop(s);
            up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(up, "monitor never listened");

    // First client: stdin phrase, then the stream's first line.
    let mut mon1 = bin()
        .arg("monitor")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    mon1.stdin
        .take()
        .unwrap()
        .write_all(format!("{MONITOR_PHRASE}\n").as_bytes())
        .unwrap();
    let mut out1 = BufReader::new(mon1.stdout.take().unwrap());
    let mut line = String::new();
    out1.read_line(&mut line).unwrap();
    assert!(line.contains("\"kind\""), "{line}");

    // A second client authenticates, then is refused: the busy error
    // lands on stderr with a nonzero exit.
    let mut mon2 = bin()
        .arg("monitor")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    mon2.stdin
        .take()
        .unwrap()
        .write_all(format!("{MONITOR_PHRASE}\n").as_bytes())
        .unwrap();
    let out2 = mon2.wait_with_output().unwrap();
    assert_eq!(out2.status.code(), Some(1), "{out2:?}");
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("another monitor is already connected"),
        "{stderr2}"
    );

    // A clean server close ends the connected client with exit 0.
    unsafe { libc::kill(serve.id() as i32, libc::SIGTERM) };
    serve.wait_with_output().unwrap();
    let out1 = mon1.wait_with_output().unwrap();
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
}
