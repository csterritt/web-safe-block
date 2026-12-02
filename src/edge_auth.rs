/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! The edge pass phrase: an Argon2id hash stored next to the config file,
//! checked lazily on the first request. The first matching normalized header
//! value is kept in memory so later requests need only a constant-time
//! comparison.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::HeaderMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::users;
use crate::util::{EDGE_AUTH_HEADER, LockExt, LogThrottle};

/// File name of the edge pass phrase hash, resolved against the config
/// file's directory like `users_db`.
pub const EDGE_PASSPHRASE_FILE: &str = "edge_passphrase";

/// Edge secrets are machine-generated, so they get a longer minimum than
/// human login phrases. Whitespace is stripped before hashing, so it does
/// not count toward the minimum.
pub const MIN_EDGE_PHRASE_CHARS: usize = users::MIN_MONITOR_EDGE_PHRASE_CHARS;

static VERIFY_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(10));

/// The request's edge-authentication outcome, computed once per request by
/// the outer middleware and carried in request extensions for the rest of
/// the router.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EdgeTrust {
    /// An edge_passphrase file is in force: a mismatch is a 403 rather
    /// than a fall-back to the peer address.
    pub(crate) enabled: bool,
    /// Whether CF-Connecting-IP may be believed. With no file this is the
    /// loopback-peer rule; with a file it is the header match.
    pub(crate) trusted: bool,
}

impl EdgeTrust {
    fn enabled(trusted: bool) -> EdgeTrust {
        EdgeTrust {
            enabled: true,
            trusted,
        }
    }

    fn disabled(trusted: bool) -> EdgeTrust {
        EdgeTrust {
            enabled: false,
            trusted,
        }
    }
}

/// Lazily loaded edge pass-phrase state. Verification runs under the shared
/// Argon2 slot so at most one ~12 MiB run happens at a time process-wide.
#[derive(Clone)]
pub struct EdgeAuth {
    inner: Arc<Inner>,
}

struct Inner {
    path: PathBuf,
    /// Shared with login hashing (`Config::hash_slot`).
    hash_slot: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<State>,
}

enum State {
    Unloaded,
    /// No file: the pre-edge-secret loopback-peer rule applies.
    Disabled,
    Enabled(Enabled),
    /// An unreadable or malformed file fails closed for the life of the
    /// process (the operator restarts after fixing it).
    Invalid,
}

struct Enabled {
    salt: String,
    hash: String,
    /// The first header value that matched. Later requests compare with it
    /// directly instead of paying for another Argon2 run.
    accepted: Option<Zeroizing<String>>,
}

impl EdgeAuth {
    /// Create a lazy checker for `path`. Nothing is read until the first
    /// request; the result (present, absent, or invalid) is then cached for
    /// the life of the process.
    pub fn new(path: PathBuf, hash_slot: Arc<tokio::sync::Mutex<()>>) -> EdgeAuth {
        EdgeAuth {
            inner: Arc::new(Inner {
                path,
                hash_slot,
                state: Mutex::new(State::Unloaded),
            }),
        }
    }

    /// Authenticate the edge header and derive whether CF-Connecting-IP may
    /// be trusted. Exactly one header value is required; zero, duplicated,
    /// or non-UTF-8 values never match.
    pub(crate) async fn check(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> EdgeTrust {
        let candidate = single_header(headers).map(users::normalize_phrase);
        let loopback = peer.is_some_and(|p| p.ip().to_canonical().is_loopback());
        if let Some(t) = self.fast(candidate.as_ref().map(|s| s.as_str()), loopback) {
            return t;
        }
        let inner = self.inner.clone();
        match tokio::task::spawn_blocking(move || inner.check_slow(candidate, loopback)).await {
            Ok(t) => t,
            Err(e) => {
                VERIFY_FAILED.log(&format!(
                    "web-safe-block: edge pass phrase check failed: {e}"
                ));
                EdgeTrust::enabled(false)
            }
        }
    }

    /// The no-hashing outcomes: an already-loaded disabled/invalid file,
    /// or an accepted value already in memory.
    fn fast(&self, candidate: Option<&str>, loopback: bool) -> Option<EdgeTrust> {
        let state = self.inner.state.lock_or_recover();
        match &*state {
            State::Unloaded => None,
            State::Disabled => Some(EdgeTrust::disabled(loopback)),
            State::Invalid => Some(EdgeTrust::enabled(false)),
            State::Enabled(enabled) => enabled.accepted.as_ref().map(|accepted| {
                EdgeTrust::enabled(
                    candidate.is_some_and(|c| bool::from(c.as_bytes().ct_eq(accepted.as_bytes()))),
                )
            }),
        }
    }
}

impl Inner {
    /// Load the file if needed, then verify `candidate`. This runs on the
    /// blocking pool; holding the state mutex across the hash serializes
    /// first-time checks so a burst of correct requests hashes only once.
    fn check_slow(&self, candidate: Option<Zeroizing<String>>, loopback: bool) -> EdgeTrust {
        let mut state = self.state.lock_or_recover();
        if matches!(&*state, State::Unloaded) {
            *state = load_state(&self.path);
        }
        match &mut *state {
            State::Unloaded => unreachable!(),
            State::Disabled => EdgeTrust::disabled(loopback),
            State::Invalid => EdgeTrust::enabled(false),
            State::Enabled(enabled) => {
                if let Some(accepted) = enabled.accepted.as_ref() {
                    return EdgeTrust::enabled(
                        candidate
                            .as_deref()
                            .is_some_and(|c| bool::from(c.as_bytes().ct_eq(accepted.as_bytes()))),
                    );
                }
                let Some(candidate) = candidate else {
                    return EdgeTrust::enabled(false);
                };
                let _slot = self.hash_slot.blocking_lock();
                match users::verify_normalized_phrase(&enabled.salt, &candidate, &enabled.hash) {
                    Ok(true) => {
                        enabled.accepted = Some(candidate);
                        EdgeTrust::enabled(true)
                    }
                    Ok(false) => EdgeTrust::enabled(false),
                    Err(e) => {
                        VERIFY_FAILED.log(&format!(
                            "web-safe-block: edge pass phrase check failed: {e}"
                        ));
                        EdgeTrust::enabled(false)
                    }
                }
            }
        }
    }
}

/// Exactly one UTF-8 edge-auth header value, or None. Header bytes are
/// opaque, but the phrase file can only have been written from UTF-8 input,
/// so non-UTF-8 bytes can never match.
fn single_header(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(EDGE_AUTH_HEADER).iter();
    match (values.next(), values.next()) {
        (Some(v), None) => std::str::from_utf8(v.as_bytes()).ok(),
        _ => None,
    }
}

fn load_state(path: &Path) -> State {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return State::Disabled,
        Err(e) => {
            crate::util::log_err(&format!(
                "web-safe-block: cannot read edge pass phrase file {}: {e}; edge authentication is failing closed",
                path.display()
            ));
            return State::Invalid;
        }
    };
    users::warn_if_files_exposed(&[path.to_path_buf()]);
    match crate::passphrase_file::parse(&text) {
        Ok((salt, hash)) => State::Enabled(Enabled {
            salt,
            hash,
            accepted: None,
        }),
        Err(m) => {
            crate::util::log_err(&format!(
                "web-safe-block: invalid edge pass phrase file {}: {m}; edge authentication is failing closed",
                path.display()
            ));
            State::Invalid
        }
    }
}

/// Hash `phrase` and atomically write the edge's `argon2id:salt:hash` file
/// (0600) with a rename onto `path`. The phrase is normalized like a user
/// pass phrase — whitespace stripped and lower-cased — so harmless copy or
/// formatting differences in the CDN header do not become a different secret.
pub fn write_passphrase_file(path: &Path, phrase: &str) -> Result<(), String> {
    crate::passphrase_file::write(path, phrase, "edge")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn temp_dir() -> crate::test_support::TempDir {
        crate::test_support::TempDir::new("edgeauth")
    }

    fn slot() -> Arc<tokio::sync::Mutex<()>> {
        Arc::new(tokio::sync::Mutex::new(()))
    }

    const PHRASE: &str = "edge-test-secret-000000000000000000001!";
    const WRONG: &str = "edge-test-secret-000000000000000000002!";

    fn header(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(EDGE_AUTH_HEADER, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn write_creates_0600_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        let path = dir.join(EDGE_PASSPHRASE_FILE);
        write_passphrase_file(&path, PHRASE).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("argon2id:"), "{text}");
    }

    #[test]
    fn write_rejects_weak_phrases() {
        let dir = temp_dir();
        let path = dir.join(EDGE_PASSPHRASE_FILE);
        for phrase in [
            "short",
            // 32+ non-whitespace characters but no digit.
            "edge-secret-without-any-digit!!!",
            // 32+ non-whitespace characters but no punctuation.
            "edge0000000000000000000000000000",
            // 31 non-whitespace characters even with both classes.
            "edge-secret-000000000000000001!",
        ] {
            let err = write_passphrase_file(&path, phrase).unwrap_err();
            assert!(err.contains("too weak"), "{phrase}: {err}");
            assert!(!path.exists());
        }
    }

    #[test]
    fn write_ignores_whitespace_for_length() {
        let dir = temp_dir();
        let path = dir.join(EDGE_PASSPHRASE_FILE);
        // 33 characters overall but only 29 non-whitespace: whitespace is
        // removed before the secret is hashed, so it does not count.
        let err = write_passphrase_file(&path, "edge secret with spaces 00000001!").unwrap_err();
        assert!(err.contains("at least 32"), "{err}");
        assert!(!path.exists());
        write_passphrase_file(&path, "edge secret with spaces 0000000000001!").unwrap();
    }

    #[test]
    fn write_normalizes_case_and_whitespace() {
        let dir = temp_dir();
        let path = dir.join(EDGE_PASSPHRASE_FILE);
        write_passphrase_file(&path, " EDGE-TEST-SECRET- 000000000000000000001! ").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let (salt, hash) = crate::passphrase_file::parse(&text).unwrap();
        assert!(users::verify_phrase(&salt, PHRASE, &hash).unwrap());
    }

    #[tokio::test]
    async fn missing_file_uses_loopback_rule() {
        let dir = temp_dir();
        let auth = EdgeAuth::new(dir.join(EDGE_PASSPHRASE_FILE), slot());
        let loopback: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let public: SocketAddr = "9.9.9.9:1234".parse().unwrap();
        let h = header("anything");
        let t = auth.check(&h, Some(loopback)).await;
        assert_eq!(t, EdgeTrust::disabled(true));
        let t = auth.check(&h, Some(public)).await;
        assert_eq!(t, EdgeTrust::disabled(false));
    }

    #[tokio::test]
    async fn correct_header_is_required_and_cached() {
        let dir = temp_dir();
        let path = dir.join(EDGE_PASSPHRASE_FILE);
        write_passphrase_file(&path, PHRASE).unwrap();
        let hash_slot = slot();
        let auth = EdgeAuth::new(path, hash_slot.clone());
        let public: SocketAddr = "9.9.9.9:1234".parse().unwrap();

        assert_eq!(
            auth.check(&HeaderMap::new(), Some(public)).await,
            EdgeTrust::enabled(false)
        );
        assert_eq!(
            auth.check(&header(WRONG), Some(public)).await,
            EdgeTrust::enabled(false)
        );
        assert_eq!(
            auth.check(&header(PHRASE), Some(public)).await,
            EdgeTrust::enabled(true)
        );
        // Case and whitespace differences normalize to the same secret.
        assert_eq!(
            auth.check(
                &header("EDGE-TEST-SECRET-000000000000000000001 !"),
                Some(public)
            )
            .await,
            EdgeTrust::enabled(true)
        );

        // Once a value has matched, neither the right nor a wrong value
        // needs the Argon2 slot again.
        let _held = hash_slot.lock().await;
        let check = tokio::time::timeout(
            Duration::from_millis(200),
            auth.check(&header(PHRASE), Some(public)),
        )
        .await
        .expect("cached correct value needed the hash slot");
        assert_eq!(check, EdgeTrust::enabled(true));
        let check = tokio::time::timeout(
            Duration::from_millis(200),
            auth.check(&header(WRONG), Some(public)),
        )
        .await
        .expect("cached mismatch needed the hash slot");
        assert_eq!(check, EdgeTrust::enabled(false));
    }

    #[tokio::test]
    async fn duplicate_headers_never_match() {
        let dir = temp_dir();
        let path = dir.join(EDGE_PASSPHRASE_FILE);
        write_passphrase_file(&path, PHRASE).unwrap();
        let auth = EdgeAuth::new(path, slot());
        let mut h = HeaderMap::new();
        let v = HeaderValue::from_str(PHRASE).unwrap();
        h.append(EDGE_AUTH_HEADER, v.clone());
        h.append(EDGE_AUTH_HEADER, v);
        assert_eq!(
            auth.check(&h, Some("127.0.0.1:1".parse().unwrap())).await,
            EdgeTrust::enabled(false)
        );
    }

    #[tokio::test]
    async fn malformed_file_fails_closed() {
        let dir = temp_dir();
        let path = dir.join(EDGE_PASSPHRASE_FILE);
        std::fs::write(&path, "not-a-hash\n").unwrap();
        let auth = EdgeAuth::new(path, slot());
        assert_eq!(
            auth.check(&header(PHRASE), Some("127.0.0.1:1".parse().unwrap()))
                .await,
            EdgeTrust::enabled(false)
        );
    }
}
