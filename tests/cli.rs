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
        "set-edge-passphrase",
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

/// `set-edge-passphrase` validates its phrase, writes only a 0600 hash
/// file named `edge_passphrase`, and resolves that file next to `-c` config.
#[test]
fn cli_set_edge_passphrase() {
    use std::os::unix::fs::PermissionsExt;
    let dir = config_dir();
    let path = dir.join("edge_passphrase");

    for weak in [
        "short
",
        "edge-secret-without-any-digit!!
",
        "edge000000000000000000000000000000
",
    ] {
        let out = run_set_edge_passphrase(&dir, weak);
        assert!(!out.status.success(), "{weak}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("too weak"), "{stderr}");
        assert!(!path.exists());
    }

    let out = run_set_edge_passphrase(&dir, &format!("{EDGE_PHRASE}\n"));
    assert!(out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("wrote edge pass phrase hash"), "{stderr}");
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("argon2id:"), "{text}");
    assert!(
        !text.contains(EDGE_PHRASE),
        "plaintext phrase stored: {text}"
    );

    // A `-c` config in a subdirectory puts edge_passphrase beside it.
    let dir = TempDir::new();
    std::fs::create_dir(dir.join("sub")).unwrap();
    let out = bin()
        .args(["-c", "sub/my.toml", "write-config"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let mut child = bin()
        .args(["set-edge-passphrase", "-c", "sub/my.toml"])
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{EDGE_PHRASE}\n").as_bytes())
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    assert!(dir.join("sub/edge_passphrase").exists());
    assert!(!dir.join("edge_passphrase").exists());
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
    assert!(!written.contains("edge_secret"), "{written}");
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
    assert_eq!(
        config.metadata().unwrap().permissions().mode() & 0o777,
        0o644
    );
}
