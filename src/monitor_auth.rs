/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! The monitor pass phrase: an Argon2id hash stored next to the config
//! file, checked before a monitor client may see any events.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::users;

/// File name of the monitor pass phrase hash, resolved against the config
/// file's directory like `users_db`.
pub const MONITOR_PASSPHRASE_FILE: &str = "monitor-passphrase";

/// How long a client may take to send its phrase after connecting.
const MONITOR_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
/// Delay before answering a failed attempt.
const MONITOR_AUTH_FAIL_DELAY: Duration = Duration::from_secs(1);

const PREFIX: &str = "argon2id";

/// A parsed monitor pass phrase hash. Verification runs under the shared
/// Argon2 slot so at most one ~12 MiB run happens at a time process-wide.
pub struct MonitorAuth {
    salt: String,
    hash: String,
    /// Shared with login hashing (`Config::hash_slot`).
    pub hash_slot: Arc<tokio::sync::Mutex<()>>,
    /// Deadline for the client to send its phrase.
    pub timeout: Duration,
    /// Delay before answering a failed attempt.
    pub fail_delay: Duration,
}

impl MonitorAuth {
    /// Load the pass phrase file: `Ok(None)` when it does not exist, `Err`
    /// when it is malformed.
    pub fn load(
        path: &Path,
        hash_slot: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<Option<MonitorAuth>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        users::warn_if_exposed(path);
        let (salt, hash) = parse(&text)
            .map_err(|m| format!("invalid monitor pass phrase file {}: {m}", path.display()))?;
        Ok(Some(MonitorAuth {
            salt,
            hash,
            hash_slot,
            timeout: MONITOR_AUTH_TIMEOUT,
            fail_delay: MONITOR_AUTH_FAIL_DELAY,
        }))
    }

    /// Hash `phrase` under a fresh salt; for tests and library users.
    pub fn from_phrase(
        phrase: &str,
        hash_slot: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<MonitorAuth, String> {
        let salt = users::new_salt();
        let hash = users::hash_phrase(&salt, phrase).map_err(|e| e.to_string())?;
        Ok(MonitorAuth {
            salt,
            hash,
            hash_slot,
            timeout: MONITOR_AUTH_TIMEOUT,
            fail_delay: MONITOR_AUTH_FAIL_DELAY,
        })
    }

    /// True if `phrase` matches the stored hash. The monitor runs on plain
    /// OS threads, so `blocking_lock` is allowed.
    pub fn verify(&self, phrase: &str) -> bool {
        let _slot = self.hash_slot.blocking_lock();
        users::verify_phrase(&self.salt, phrase, &self.hash).unwrap_or(false)
    }
}

impl std::fmt::Debug for MonitorAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonitorAuth")
            .field("salt", &"<redacted>")
            .field("hash", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("fail_delay", &self.fail_delay)
            .finish_non_exhaustive()
    }
}

/// Parse `argon2id:<salt-hex>:<hash-hex>` (one line) into (salt, hash).
fn parse(text: &str) -> Result<(String, String), String> {
    let line = text.trim_end_matches(['\r', '\n']);
    if line.is_empty() {
        return Err("file is empty".into());
    }
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() != 3 {
        return Err(format!("expected {PREFIX}:<salt-hex>:<hash-hex>"));
    }
    if fields[0] != PREFIX {
        return Err(format!("expected prefix {PREFIX:?}, got {:?}", fields[0]));
    }
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex(fields[1]) || !hex(fields[2]) {
        return Err("salt and hash must be non-empty hex".into());
    }
    Ok((fields[1].to_string(), fields[2].to_string()))
}

/// Hash `phrase` and atomically write the `argon2id:salt:hash` file:
/// a 0600 temp file in the same directory, then a rename onto `path`.
pub fn write_passphrase_file(path: &Path, phrase: &str) -> Result<(), String> {
    if let Some(p) = users::phrase_problem(phrase) {
        return Err(format!("monitor pass phrase {p}"));
    }
    // Same refusal as users.db: a dangling symlink still resolves for
    // rename(), which would create the (uncontrolled) target.
    if !path.exists() && std::fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "{} is a dangling symlink; refusing to write through it",
            path.display()
        ));
    }
    let salt = users::new_salt();
    let hash = users::hash_phrase(&salt, phrase).map_err(|e| e.to_string())?;
    let line = format!("{PREFIX}:{salt}:{hash}\n");
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".monitor-passphrase.{}.tmp", std::process::id()));
    let result = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        f.write_all(line.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        drop(f);
        std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir() -> std::path::PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wsb-monauth-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn slot() -> Arc<tokio::sync::Mutex<()>> {
        Arc::new(tokio::sync::Mutex::new(()))
    }

    fn file_with(dir: &Path, text: &str) -> std::path::PathBuf {
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn load_missing_is_none() {
        let dir = temp_dir();
        assert!(
            MonitorAuth::load(&dir.join("nope"), slot())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn load_parses_good_file() {
        let dir = temp_dir();
        let path = file_with(&dir, "argon2id:aabbcc:0011ff\n");
        let auth = MonitorAuth::load(&path, slot()).unwrap().unwrap();
        assert_eq!(auth.salt, "aabbcc");
        assert_eq!(auth.hash, "0011ff");
        assert_eq!(auth.timeout, Duration::from_secs(15));
        assert_eq!(auth.fail_delay, Duration::from_secs(1));
    }

    #[test]
    fn load_rejects_malformed() {
        for (text, needle) in [
            ("sha256:aabb:ccdd\n", "prefix"),
            ("argon2id:aabb\n", "expected argon2id"),
            ("argon2id:a:b:c:d\n", "expected argon2id"),
            ("argon2id:zz:0011\n", "hex"),
            ("argon2id::0011\n", "hex"),
            ("", "empty"),
            ("\n", "empty"),
        ] {
            let dir = temp_dir();
            let path = file_with(&dir, text);
            let err = MonitorAuth::load(&path, slot()).unwrap_err();
            assert!(err.contains(needle), "{text:?}: {err}");
            assert!(err.contains(path.to_str().unwrap()), "{err}");
        }
    }

    #[test]
    fn verify_roundtrip() {
        let auth = MonitorAuth::from_phrase("correct horse battery 42!", slot()).unwrap();
        assert!(auth.verify("correct horse battery 42!"));
        assert!(auth.verify("  Correct  Horse BATTERY 42! "));
        assert!(!auth.verify("wrong horse battery 42!"));
    }

    #[test]
    #[cfg(unix)]
    fn write_creates_0600_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        write_passphrase_file(&path, "correct horse battery 42!").unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        let auth = MonitorAuth::load(&path, slot()).unwrap().unwrap();
        assert!(auth.verify("correct horse battery 42!"));
        assert!(text.starts_with("argon2id:"), "{text}");
    }

    #[test]
    fn write_rejects_weak_phrase() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        let err = write_passphrase_file(&path, "short").unwrap_err();
        assert!(err.contains("too weak"), "{err}");
        assert!(!path.exists());
    }

    #[test]
    fn write_replaces_existing_file() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        write_passphrase_file(&path, "correct horse battery 42!").unwrap();
        write_passphrase_file(&path, "another fine phrase 77!").unwrap();
        let auth = MonitorAuth::load(&path, slot()).unwrap().unwrap();
        assert!(auth.verify("another fine phrase 77!"));
        assert!(!auth.verify("correct horse battery 42!"));
    }

    #[test]
    #[cfg(unix)]
    fn write_refuses_dangling_symlink() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        std::os::unix::fs::symlink(dir.join("gone"), &path).unwrap();
        let err = write_passphrase_file(&path, "correct horse battery 42!").unwrap_err();
        assert!(err.contains("dangling symlink"), "{err}");
        assert!(!dir.join("gone").exists());
    }

    #[test]
    fn write_leaves_no_temp_file() {
        let dir = temp_dir();
        let path = dir.join(MONITOR_PASSPHRASE_FILE);
        write_passphrase_file(&path, "correct horse battery 42!").unwrap();
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(MONITOR_PASSPHRASE_FILE)]);
        // A failed write cleans its temp file too.
        let bad = dir.join("sub").join(MONITOR_PASSPHRASE_FILE);
        write_passphrase_file(&bad, "correct horse battery 42!").unwrap_err();
        assert!(!dir.join("sub").exists());
    }
}
