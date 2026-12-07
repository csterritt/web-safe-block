/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! The monitor pass phrase: an Argon2id PHC string stored next to the
//! config file, checked before a monitor client may see any events.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::rate_limit::GlobalBudget;
use crate::users;
use crate::util::{LockExt, LogThrottle};

/// File name of the monitor pass phrase hash, resolved against the config
/// file's directory like `users_db`.
pub const MONITOR_PASSPHRASE_FILE: &str = "monitor-passphrase";

/// How long a client may take to send its phrase after connecting.
const MONITOR_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
/// Delay before answering a failed attempt.
const MONITOR_AUTH_FAIL_DELAY: Duration = Duration::from_secs(1);
/// Failed monitor logins allowed per `MONITOR_AUTH_FAILURE_WINDOW` across
/// all clients, after which attempts are refused without hashing.
pub const MONITOR_AUTH_MAX_FAILURES: usize = 20;
/// The window `max_failures` is counted over.
pub const MONITOR_AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);

static VERIFY_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(10));

/// A parsed monitor pass phrase hash. Verification runs under the shared
/// Argon2 slot so at most one ~12 MiB run happens at a time process-wide.
pub struct MonitorAuth {
    /// The stored Argon2id PHC string; verification uses the cost
    /// parameters encoded in it.
    phc: String,
    /// Shared with login hashing (`Config::hash_slot`).
    pub hash_slot: Arc<tokio::sync::Mutex<()>>,
    /// Deadline for the client to send its phrase.
    pub timeout: Duration,
    /// Delay before answering a failed attempt.
    pub fail_delay: Duration,
    /// Failed attempts allowed inside `MONITOR_AUTH_FAILURE_WINDOW` across
    /// all monitor clients (one shared budget: the loopback client IP is
    /// meaningless). Once spent, attempts are refused without hashing.
    pub max_failures: usize,
    /// The shared failure budget; reservations that turn out not to be
    /// failures (success) are refunded.
    failures: Mutex<GlobalBudget>,
}

impl MonitorAuth {
    /// Load the pass phrase file: `Ok(None)` when it does not exist —
    /// unless it is a dangling symlink, which is never silently treated as
    /// absent — `Err` when it is malformed.
    pub fn load(
        path: &Path,
        hash_slot: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<Option<MonitorAuth>, String> {
        use crate::passphrase_file::{Presence, presence};
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if matches!(presence(path), Ok(Presence::DanglingSymlink)) {
                    return Err(format!("{} is a dangling symlink", path.display()));
                }
                return Ok(None);
            }
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        users::warn_if_files_exposed(&[path.to_path_buf()]);
        let phc = crate::passphrase_file::parse_phc(&text)
            .map_err(|m| format!("invalid monitor pass phrase file {}: {m}", path.display()))?;
        Ok(Some(MonitorAuth::new(phc, hash_slot)))
    }

    fn new(phc: String, hash_slot: Arc<tokio::sync::Mutex<()>>) -> MonitorAuth {
        MonitorAuth {
            phc,
            hash_slot,
            timeout: MONITOR_AUTH_TIMEOUT,
            fail_delay: MONITOR_AUTH_FAIL_DELAY,
            max_failures: MONITOR_AUTH_MAX_FAILURES,
            failures: Mutex::new(GlobalBudget::default()),
        }
    }

    /// Hash `phrase` under a fresh salt; for tests and library users.
    pub fn from_phrase(
        phrase: &str,
        hash_slot: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<MonitorAuth, String> {
        let phc = users::hash_phrase(phrase).map_err(|e| e.to_string())?;
        Ok(MonitorAuth::new(phc, hash_slot))
    }

    /// True if `phrase` matches the stored hash. The monitor runs on plain
    /// OS threads, so `blocking_lock` is allowed. A hashing error (corrupt
    /// stored hash) is logged and fails closed.
    pub fn verify(&self, phrase: &str) -> bool {
        let _slot = self.hash_slot.blocking_lock();
        match users::verify_phrase(phrase, &self.phc) {
            Ok(ok) => ok,
            Err(e) => {
                VERIFY_FAILED.log(&format!(
                    "web-safe-block: monitor pass phrase check failed: {e}"
                ));
                false
            }
        }
    }

    /// Reserve one failure-budget slot before an attempt is judged.
    pub(crate) fn reserve_failure(&self) -> crate::rate_limit::GlobalReserve {
        self.failures.lock_or_recover().reserve(
            std::time::Instant::now(),
            self.max_failures,
            MONITOR_AUTH_FAILURE_WINDOW,
        )
    }

    /// Refund a reservation whose attempt turned out not to be a failure.
    pub(crate) fn refund_failure(&self, t: std::time::Instant) {
        self.failures.lock_or_recover().refund(t);
    }
}

impl std::fmt::Debug for MonitorAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonitorAuth")
            .field("phc", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("fail_delay", &self.fail_delay)
            .finish_non_exhaustive()
    }
}

/// Hash `phrase` and atomically write the monitor's PHC file (0600)
/// with a rename onto `path`.
pub fn write_passphrase_file(path: &Path, phrase: &str) -> Result<(), String> {
    crate::passphrase_file::write_monitor_file(path, phrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> crate::test_support::TempDir {
        crate::test_support::TempDir::new("monauth")
    }

    fn slot() -> Arc<tokio::sync::Mutex<()>> {
        Arc::new(tokio::sync::Mutex::new(()))
    }

    fn file_with(dir: &Path, text: &str) -> std::path::PathBuf {
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        std::fs::write(&path, text).unwrap();
        path
    }

    // Exactly 32 non-whitespace characters, with digits and punctuation.
    const PHRASE: &str = "correct horse battery 42! 0123456789";
    const OTHER: &str = "another fine phrase 77! 012345678901";

    #[test]
    fn load_missing_is_none() {
        let dir = temp_dir();
        assert!(
            MonitorAuth::load(&dir.join("nope"), slot())
                .unwrap()
                .is_none()
        );
    }

    /// A dangling symlink fails closed rather than disabling auth.
    #[test]
    fn load_dangling_symlink_is_err() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        std::os::unix::fs::symlink(dir.join("gone"), &path).unwrap();
        let err = MonitorAuth::load(&path, slot()).unwrap_err();
        assert!(err.contains("dangling symlink"), "{err}");
        assert!(err.contains(MONITOR_PASSPHRASE_FILE), "{err}");
    }

    /// A syntactically valid PHC string; the salt and hash bytes are
    /// placeholders — load does not verify them against any phrase.
    const PHC: &str = "$argon2id$v=19$m=12288,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn load_parses_good_file() {
        let dir = temp_dir();
        let path = file_with(&dir, &format!("{PHC}\n"));
        let auth = MonitorAuth::load(&path, slot()).unwrap().unwrap();
        assert_eq!(auth.phc, PHC);
        assert_eq!(auth.timeout, Duration::from_secs(15));
        assert_eq!(auth.fail_delay, Duration::from_secs(1));
        assert_eq!(auth.max_failures, MONITOR_AUTH_MAX_FAILURES);
    }

    #[test]
    fn load_rejects_malformed() {
        for (text, needle) in [
            // Not an argon2id PHC string at all.
            ("sha256:aaaa:bbbb\n".into(), "valid argon2id PHC"),
            ("argon2id:aabb\n".into(), "valid argon2id PHC"),
            (format!("{PHC}\nextra\n"), "single line"),
            // Missing the hash field.
            (
                "$argon2id$v=19$m=12288,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA\n".into(),
                "valid argon2id PHC",
            ),
            // Cost parameters outside the sanity bounds.
            (PHC.replace("m=12288", "m=2097152"), "valid argon2id PHC"),
            (PHC.replace("t=3", "t=32"), "valid argon2id PHC"),
            (PHC.replace("p=1", "p=9"), "valid argon2id PHC"),
            // The wrong algorithm.
            (PHC.replace("argon2id", "argon2i"), "valid argon2id PHC"),
            // A version other than v=19 is rejected at startup.
            (PHC.replace("v=19", "v=99"), "valid argon2id PHC"),
            // Salt/hash output below the PHC minimums.
            (
                "$argon2id$v=19$m=12288,t=3,p=1$AA$AA".into(),
                "valid argon2id PHC",
            ),
            ("".into(), "empty"),
            ("\n".into(), "empty"),
        ] {
            let dir = temp_dir();
            let path = file_with(&dir, &text);
            let err = MonitorAuth::load(&path, slot()).unwrap_err();
            assert!(err.contains(needle), "{text:?}: {err}");
            assert!(err.contains(path.to_str().unwrap()), "{err}");
        }
    }

    #[test]
    fn verify_roundtrip() {
        let auth = MonitorAuth::from_phrase(PHRASE, slot()).unwrap();
        assert!(auth.verify(PHRASE));
        assert!(auth.verify("  Correct  Horse BATTERY 42! 0123456789 "));
        assert!(!auth.verify("wrong horse battery 42! 0123456789"));
    }

    #[test]
    fn write_creates_0600_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        write_passphrase_file(&path, PHRASE).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        let auth = MonitorAuth::load(&path, slot()).unwrap().unwrap();
        assert!(auth.verify(PHRASE));
        assert!(
            text.starts_with("$argon2id$v=19$m=12288,t=3,p=1$"),
            "{text}"
        );
    }

    #[test]
    fn write_rejects_weak_phrase() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        for phrase in [
            "short",
            // 32+ non-whitespace characters but no digit.
            "mon-secret-without-any-digit!!!!",
            // 32+ non-whitespace characters but no punctuation.
            "monitor0000000000000000000000000",
            // 31 non-whitespace characters even with both classes.
            "monitor-secret-000000000000001!",
        ] {
            let err = write_passphrase_file(&path, phrase).unwrap_err();
            assert!(err.contains("too weak"), "{phrase}: {err}");
            assert!(!path.exists());
        }
    }

    #[test]
    fn write_replaces_existing_file() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        write_passphrase_file(&path, PHRASE).unwrap();
        write_passphrase_file(&path, OTHER).unwrap();
        let auth = MonitorAuth::load(&path, slot()).unwrap().unwrap();
        assert!(auth.verify(OTHER));
        assert!(!auth.verify(PHRASE));
    }

    #[test]
    fn write_refuses_dangling_symlink() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        std::os::unix::fs::symlink(dir.join("gone"), &path).unwrap();
        let err = write_passphrase_file(&path, PHRASE).unwrap_err();
        assert!(err.contains("dangling symlink"), "{err}");
        assert!(!dir.join("gone").exists());
    }

    #[test]
    fn write_leaves_no_temp_file() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        write_passphrase_file(&path, PHRASE).unwrap();
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(MONITOR_PASSPHRASE_FILE)]);
        // A failed write cleans its temp file too.
        let bad = dir.join("sub").join(MONITOR_PASSPHRASE_FILE);
        write_passphrase_file(&bad, PHRASE).unwrap_err();
        assert!(!dir.join("sub").exists());
    }
}
