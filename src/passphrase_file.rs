/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! The shared `argon2id:<salt-hex>:<hash-hex>` pass-phrase file format:
//! atomically written owner-only, strictly parsed on load.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use crate::users;

pub(crate) const PREFIX: &str = "argon2id";

/// Whether the phrase is normalized like a user pass phrase or hashed as
/// exact bytes like a machine-generated shared secret.
#[derive(Clone, Copy)]
pub(crate) enum Hashing {
    Normalized,
    Exact,
}

/// Parse `argon2id:<salt-hex>:<hash-hex>` (one line) into (salt, hash).
pub(crate) fn parse(text: &str) -> Result<(String, String), String> {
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
    // new_salt emits 32 lowercase hex chars, the hash 64; anything else
    // (truncated, uppercase) is a malformed file, not a weird hash.
    let hex = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !hex(fields[1], 32) || !hex(fields[2], 64) {
        return Err("expected a 32-char hex salt and a 64-char hex hash".into());
    }
    Ok((fields[1].to_string(), fields[2].to_string()))
}

/// Hash `phrase` and atomically write the `argon2id:salt:hash` file:
/// a 0600 temp file in the same directory, then a rename onto `path`.
/// `label` is the pass phrase's name in errors ("monitor", "edge").
pub(crate) fn write(
    path: &Path,
    phrase: &str,
    min_chars: usize,
    label: &str,
    hashing: Hashing,
) -> Result<(), String> {
    let problem = match hashing {
        Hashing::Normalized => users::phrase_strength_problem(phrase, min_chars),
        Hashing::Exact => users::exact_phrase_strength_problem(phrase, min_chars),
    };
    if let Some(p) = problem {
        return Err(format!("{label} pass phrase {p}"));
    }
    // rename(2) replaces a symlink at the destination rather than
    // following it, so this is not a write-through hazard — but a dangling
    // symlink here is almost certainly a misconfiguration; refuse rather
    // than silently replace the link.
    if !path.exists() && std::fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "{} is a dangling symlink; refusing to replace it",
            path.display()
        ));
    }
    let salt = users::new_salt();
    let hash = match hashing {
        Hashing::Normalized => users::hash_phrase(&salt, phrase),
        Hashing::Exact => users::hash_exact_phrase(&salt, phrase),
    }
    .map_err(|e| e.to_string())?;
    let line = format!("{PREFIX}:{salt}:{hash}\n");
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("passphrase");
    let tmp = dir.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        users::new_salt()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&tmp) {
        Err(e) => Err(format!("cannot create {}: {e}", tmp.display())),
        // The temp file exists now; clean it up on any later failure.
        Ok(mut f) => (|| {
            f.write_all(line.as_bytes())
                .and_then(|()| f.sync_all())
                .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
            drop(f);
            std::fs::rename(&tmp, path)
                .map_err(|e| format!("cannot replace {}: {e}", path.display()))
        })()
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        }),
    }
}
