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

/// What `path` resolves to at stat() time.
#[derive(Debug)]
pub(crate) enum Presence {
    Present,
    Missing,
    DanglingSymlink,
}

/// stat()s `path`: `NotFound` with an existing link itself means the link
/// dangles; `NotFound` alone means truly absent. Any other stat error —
/// EACCES into an unreadable directory, an ELOOP link cycle — is NOT a
/// dangling link and comes back as Err.
pub(crate) fn presence(path: &Path) -> std::io::Result<Presence> {
    match std::fs::metadata(path) {
        Ok(_) => Ok(Presence::Present),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(path).is_ok() {
                Ok(Presence::DanglingSymlink)
            } else {
                Ok(Presence::Missing)
            }
        }
        Err(e) => Err(e),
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
    match presence(path) {
        Ok(Presence::DanglingSymlink) => {
            return Err(format!(
                "{} is a dangling symlink; refusing to replace it",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) => return Err(format!("cannot access {}: {e}", path.display())),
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
/// lines, nothing after the first line terminator — at most ONE `\n` or
/// `\r\n` terminator is stripped, so `"x\n\n"` is not a single line.
pub(crate) fn single_line(text: &str) -> Result<&str, String> {
    let line = match text.strip_suffix('\n') {
        Some(l) => l.strip_suffix('\r').unwrap_or(l),
        None => text,
    };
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

/// Check the monitor pass phrase's strength, hash it as a PHC string,
/// and write the file atomically.
pub(crate) fn write_monitor_file(path: &Path, phrase: &str) -> Result<(), String> {
    let problem = users::phrase_strength_problem(phrase, users::MIN_MONITOR_PHRASE_CHARS);
    if let Some(p) = problem {
        return Err(format!("monitor pass phrase {p}"));
    }
    let phc = users::hash_phrase(phrase).map_err(|e| e.to_string())?;
    write_private_atomic(path, &format!("{phc}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> crate::test_support::TempDir {
        crate::test_support::TempDir::new("pfile")
    }

    #[test]
    fn presence_cases() {
        let dir = temp_dir();
        let file = dir.join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(matches!(presence(&file), Ok(Presence::Present)));
        assert!(matches!(presence(&dir.join("nope")), Ok(Presence::Missing)));
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("dangling")).unwrap();
        assert!(matches!(
            presence(&dir.join("dangling")),
            Ok(Presence::DanglingSymlink)
        ));
        // A link cycle fails stat() with ELOOP — not a dangling link.
        std::os::unix::fs::symlink(dir.join("cycle"), dir.join("cycle")).unwrap();
        let err = presence(&dir.join("cycle")).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
    }

    #[test]
    fn single_line_cases() {
        for ok in ["x", "x\n", "x\r\n", "x y\n"] {
            let want = ok.trim_end_matches(['\r', '\n']);
            assert_eq!(single_line(ok).unwrap(), want, "{ok:?}");
        }
        for (bad, needle) in [
            ("x\n\n", "single line"),
            ("x\ny\n", "single line"),
            ("x\ry\n", "single line"),
            ("\n", "empty"),
            ("\r\n", "empty"),
            ("", "empty"),
        ] {
            assert!(single_line(bad).unwrap_err().contains(needle), "{bad:?}");
        }
    }

    /// A link cycle is an access error, not "dangling symlink".
    #[test]
    fn write_private_atomic_link_cycle() {
        let dir = temp_dir();
        let path = dir.join("cycle");
        std::os::unix::fs::symlink(&path, &path).unwrap();
        let err = write_private_atomic(&path, "x").unwrap_err();
        assert!(err.contains("cannot access"), "{err}");
        assert!(!err.contains("dangling"), "{err}");
    }
}
