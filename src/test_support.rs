/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Shared fixtures for unit tests: a self-cleaning temp directory and an
//! [`AppState`] over a fresh users.db.

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::monitor::EventQueue;
use crate::state::{AppState, Config, Limits};
use crate::users::{self, UserStore};

/// A unique directory under the system temp dir, removed recursively on
/// drop.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wsb-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    #[allow(dead_code)]
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An [`AppState`] over a fresh users.db containing `alice` with the
/// phrase `Correct-Horse-Battery-42`. The returned [`TempDir`] must be
/// held for the state's lifetime — dropping it deletes the db the state
/// still points at.
pub(crate) fn state_with_alice(fail_delay: Duration) -> (TempDir, AppState) {
    let dir = TempDir::new("state");
    let path = dir.join(users::DB_FILE);
    let conn = users::open_for_add(&path).unwrap();
    users::add_users(
        &conn,
        "alice Correct-Horse-Battery-42\n".as_bytes(),
        &mut Vec::new(),
    )
    .unwrap();
    drop(conn);
    let hash_slot = Arc::new(tokio::sync::Mutex::new(()));
    let config = Config {
        users: Arc::new(UserStore::open(&path).unwrap()),
        upstream: "http://127.0.0.1:1".parse().unwrap(),
        front_page_message: "Site Description Here".into(),
        session_ttl: Duration::from_secs(600),
        cookie_secure: false,
        fail_delay,
        limits: Limits::default(),
        edge_auth: crate::edge_auth::EdgeAuth::new(
            dir.join(crate::edge_auth::EDGE_PASSPHRASE_FILE),
            hash_slot.clone(),
        ),
        hash_slot,
    };
    (dir, AppState::new(config, Arc::new(EventQueue::new(10))))
}
