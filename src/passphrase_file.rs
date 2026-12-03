/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Credential-file machinery: atomically written owner-only files whose
//! directory entries are synced for crash durability, plus the monitor
//! pass-phrase format — one standard Argon2 PHC string on a single line,
//! strictly validated on load. (The edge secret file has its own fast
//! format; see `edge_auth`.)

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use crate::users;

/// The directory a file is created or renamed in: `path`'s parent, or
/// `.` when it has none — including a bare file name, whose parent is
/// the empty path.
pub(crate) fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// fsync a directory so a file creation or rename in it is crash-durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), String> {
    std::fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("cannot sync directory {}: {e}", dir.display()))
}

/// Atomically write `contents` to `path` as an owner-only (0600) file:
/// a temp file in the same directory, synced, renamed onto `path`, and
/// the directory entry synced so the rename itself survives a crash.
pub(crate) fn write_private_atomic(path: &Path, contents: &str) -> Result<(), String> {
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
    let dir = parent_dir(path);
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
            f.write_all(contents.as_bytes())
                .and_then(|()| f.sync_all())
                .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
            drop(f);
            std::fs::rename(&tmp, path)
                .map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
            // The rename is atomic, but the directory entry itself only
            // survives a crash once the directory is synced.
            sync_dir(dir)
        })()
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        }),
    }
}

/// The one content line of a credential file: no leading/trailing blank
/// lines, nothing after the first line terminator.
pub(crate) fn single_line(text: &str) -> Result<&str, String> {
    let line = text.trim_end_matches(['\r', '\n']);
    if line.is_empty() {
        return Err("file is empty".into());
    }
    if line.contains(['\r', '\n']) {
        return Err("expected a single line".into());
    }
    Ok(line)
}

/// Parse the monitor pass-phrase file: one standard Argon2id PHC string.
/// Strictly validated, including the sanity bounds on its cost parameters,
/// so a malformed file fails closed rather than at first use.
pub(crate) fn parse_phc(text: &str) -> Result<String, String> {
    let line = single_line(text)?;
    users::checked_phc(line).map_err(|e| format!("expected a valid argon2id PHC string: {e}"))?;
    Ok(line.to_string())
}

/// Check the pass phrase's strength, hash it as a PHC string, and write
/// the monitor file atomically. `label` is the pass phrase's name in
/// errors ("monitor").
pub(crate) fn write_monitor_file(path: &Path, phrase: &str, label: &str) -> Result<(), String> {
    let problem = users::phrase_strength_problem(phrase, users::MIN_MONITOR_PHRASE_CHARS);
    if let Some(p) = problem {
        return Err(format!("{label} pass phrase {p}"));
    }
    let phc = users::hash_phrase(phrase).map_err(|e| e.to_string())?;
    write_private_atomic(path, &format!("{phc}\n"))
}
