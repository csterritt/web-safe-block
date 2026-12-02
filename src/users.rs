/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use rand::Rng;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use subtle::ConstantTimeEq;

use crate::util::{LockExt, to_hex};

pub const DB_FILE: &str = "users.db";

/// `PRAGMA user_version` stamped at creation; any other value is rejected.
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS users (
    user_name   TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    salt        TEXT    NOT NULL,
    pass_phrase TEXT    NOT NULL,
    is_admin    BOOLEAN NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    user_name     TEXT    NOT NULL REFERENCES users(user_name) ON DELETE CASCADE,
    cookie_string TEXT    NOT NULL UNIQUE,
    timestamp     INTEGER NOT NULL,
    created       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_name)";

/// Per-connection setup for a file database: WAL journal mode, which puts
/// live data in users.db-wal/-shm as well — required for Litestream backups.
/// `open` has already set the busy timeout, so this pragma also waits.
fn configure(conn: &Connection) -> rusqlite::Result<()> {
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get::<_, String>(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            Some(format!(
                "WAL journal mode could not be enabled (got {mode:?})"
            )),
        ));
    }
    Ok(())
}

/// Foreign keys, every table the file should have, and the schema-version
/// stamp. The busy timeout is already set per connection by `open`.
fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(&format!(
        "PRAGMA foreign_keys = ON;\n{SCHEMA};\nPRAGMA user_version = {SCHEMA_VERSION}"
    ))
}

/// True for sqlite's "no such table" error (vs. locking or corruption).
fn is_no_table(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(_, Some(m)) if m.contains("no such table"))
}

fn unix_secs(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

/// Remove all whitespace and lower-case the phrase.
pub fn normalize_phrase(s: &str) -> zeroize::Zeroizing<String> {
    // Exact capacity: `to_lowercase` can expand, so a growing String
    // would leave an unzeroized copy of the phrase on the heap.
    let capacity: usize = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .map(char::len_utf8)
        .sum();
    let mut out = zeroize::Zeroizing::new(String::with_capacity(capacity));
    out.extend(
        s.chars()
            .filter(|c| !c.is_whitespace())
            .flat_map(char::to_lowercase),
    );
    out
}

pub const MIN_PHRASE_CHARS: usize = 20;

fn strength_problem(chars: &[char], min_chars: usize, length: &str) -> Option<String> {
    let mut problems = Vec::new();
    if chars.len() < min_chars {
        problems.push(format!(
            "at least {min_chars} {length} (has {})",
            chars.len()
        ));
    }
    if !chars.iter().any(|c| c.is_ascii_digit()) {
        problems.push("a number".to_string());
    }
    if !chars.iter().any(|c| c.is_ascii_punctuation()) {
        problems.push("a punctuation character".to_string());
    }
    if problems.is_empty() {
        None
    } else {
        Some(format!("is too weak: needs {}", problems.join(", ")))
    }
}

/// Problems with a normalized pass phrase under a minimum-length policy, or
/// None if it is acceptable. Whitespace never counts toward the length: user
/// pass phrases are memorable because of their words, not their spaces.
pub(crate) fn phrase_strength_problem(phrase: &str, min_chars: usize) -> Option<String> {
    let chars: Vec<char> = phrase.chars().filter(|c| !c.is_whitespace()).collect();
    strength_problem(&chars, min_chars, "non-whitespace characters")
}

/// Problems with an exact machine pass phrase under a minimum-length policy.
/// Every character counts because every byte is significant in the header.
pub(crate) fn exact_phrase_strength_problem(phrase: &str, min_chars: usize) -> Option<String> {
    let chars: Vec<char> = phrase.chars().collect();
    strength_problem(&chars, min_chars, "characters")
}

/// Problems with a pass phrase under the policy, or None if it is acceptable.
pub fn phrase_problem(phrase: &str) -> Option<String> {
    phrase_strength_problem(phrase, MIN_PHRASE_CHARS)
}

/// 16 random bytes as hex; a fresh per-user salt for `add-user`.
pub fn new_salt() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    to_hex(&bytes)
}

/// Argon2id parameters: OWASP's 12 MiB / t=3, p=1 option, chosen because the
/// target server has ~67 MB free.
const ARGON2_M_COST_KIB: u32 = 12 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const ARGON2_OUT_LEN: usize = 32;

/// Fixed salt hashed for unknown user names so lookup time is uniform.
const DUMMY_SALT: &str = "00000000000000000000000000000000";

/// Argon2id (version 0x13) of `input` with `salt`, as lowercase hex.
fn hash_bytes(salt: &str, input: &[u8]) -> Result<String, argon2::Error> {
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(ARGON2_OUT_LEN),
    )
    .expect("fixed argon2 parameters are valid");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; ARGON2_OUT_LEN];
    argon2.hash_password_into(input, salt.as_bytes(), &mut out)?;
    Ok(to_hex(&out))
}

/// Argon2id (version 0x13) of the normalized phrase with the per-user salt,
/// as lowercase hex; this is what is stored in the database.
pub fn hash_phrase(salt: &str, phrase: &str) -> Result<String, argon2::Error> {
    let normalized = normalize_phrase(phrase);
    hash_bytes(salt, normalized.as_bytes())
}

/// Argon2id of the exact phrase bytes, without user-pass-phrase
/// normalization; for machine-generated shared secrets such as the edge
/// header, where byte-for-byte equality is the contract.
pub(crate) fn hash_exact_phrase(salt: &str, phrase: &str) -> Result<String, argon2::Error> {
    hash_bytes(salt, phrase.as_bytes())
}

/// Constant-time check that `phrase` hashes under `salt` to `expected_hex`;
/// shared by user logins and the monitor pass phrase.
pub fn verify_phrase(salt: &str, phrase: &str, expected_hex: &str) -> Result<bool, argon2::Error> {
    let computed = hash_phrase(salt, phrase)?;
    Ok(hex_eq(&computed, expected_hex))
}

/// Constant-time check of exact phrase bytes under `salt`; for the edge
/// pass phrase.
pub(crate) fn verify_exact_phrase(
    salt: &str,
    phrase: &str,
    expected_hex: &str,
) -> Result<bool, argon2::Error> {
    let computed = hash_exact_phrase(salt, phrase)?;
    Ok(hex_eq(&computed, expected_hex))
}

/// `name` as a double-quoted SQL identifier (PRAGMAs take no bind params).
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Column metadata as read by `table_info`: (name, declared type, NOT NULL).
type ColInfo = (String, String, bool);

/// Key columns of one unique index: (column name — `None` for an
/// expression key, collation).
type IndexKeys = Vec<(Option<String>, String)>;

/// Column (name, declared type, NOT NULL) tuples of `table`, or an empty
/// Vec if it does not exist.
fn table_info(conn: &Connection, table: &str) -> rusqlite::Result<Vec<ColInfo>> {
    conn.prepare(&format!("PRAGMA table_info({})", quoted(table)))?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
            ))
        })?
        .collect()
}

/// Key columns (name, collation) of every UNIQUE index on `table`. An
/// expression key (e.g. `lower(salt)`) has a NULL name and is kept as
/// `None` so the column count still reflects every key.
fn unique_indexes(conn: &Connection, table: &str) -> rusqlite::Result<Vec<IndexKeys>> {
    let mut stmt = conn.prepare(&format!("PRAGMA index_list({})", quoted(table)))?;
    let names: Vec<String> = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        // A partial index enforces uniqueness on a subset only; it does not
        // count.
        .filter(|(_, unique, partial)| *unique != 0 && *partial == 0)
        .map(|(n, _, _)| n)
        .collect();
    drop(stmt);
    let mut out = Vec::new();
    for idx in names {
        let mut stmt = conn.prepare(&format!("PRAGMA index_xinfo({})", quoted(&idx)))?;
        let cols: Vec<(Option<String>, String)> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter(|(_, _, key)| *key != 0)
            .map(|(name, coll, _)| (name, coll))
            .collect();
        out.push(cols);
    }
    Ok(out)
}

/// The first structural schema problem found in the db, if any. A table
/// that exists must have exactly the expected columns — same (name,
/// declared type, NOT NULL), no extras — plus the UNIQUE constraints and
/// the sessions→users foreign key the code relies on. Missing tables are
/// fine: `init` creates them on read-write paths and `list-users` does
/// not need `sessions`.
fn schema_problem(
    conn: &Connection,
    users: &[ColInfo],
    sessions: &[ColInfo],
) -> rusqlite::Result<Option<String>> {
    const EXPECTED: &[(&str, &[(&str, &str)])] = &[
        (
            "users",
            &[
                ("user_name", "TEXT"),
                ("salt", "TEXT"),
                ("pass_phrase", "TEXT"),
                ("is_admin", "BOOLEAN"),
            ],
        ),
        (
            "sessions",
            &[
                ("user_name", "TEXT"),
                ("cookie_string", "TEXT"),
                ("timestamp", "INTEGER"),
                ("created", "INTEGER"),
            ],
        ),
    ];
    for (&(table, cols), actual) in EXPECTED.iter().zip([users, sessions]) {
        if actual.is_empty() {
            continue;
        }
        for &(name, ty) in cols {
            match actual.iter().find(|(n, _, _)| n == name) {
                None => return Ok(Some(format!("{table} is missing column {name}"))),
                Some((_, aty, not_null)) => {
                    if !aty.eq_ignore_ascii_case(ty) || !not_null {
                        return Ok(Some(format!("{table}.{name} must be {ty} NOT NULL")));
                    }
                }
            }
        }
        for (n, _, _) in actual {
            if !cols.iter().any(|&(name, _)| name == n) {
                return Ok(Some(format!("{table} has unexpected column {n}")));
            }
        }
    }
    if !users.is_empty()
        && !unique_indexes(conn, "users")?.iter().any(|cols| {
            cols.len() == 1
                && cols[0].0.as_deref() == Some("user_name")
                && cols[0].1.eq_ignore_ascii_case("nocase")
        })
    {
        return Ok(Some("users.user_name must be UNIQUE COLLATE NOCASE".into()));
    }
    if !sessions.is_empty() {
        if !unique_indexes(conn, "sessions")?
            .iter()
            .any(|cols| cols.len() == 1 && cols[0].0.as_deref() == Some("cookie_string"))
        {
            return Ok(Some("sessions.cookie_string must be UNIQUE".into()));
        }
        let mut stmt = conn.prepare("PRAGMA foreign_key_list(\"sessions\")")?;
        let fk_ok = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .any(|(t, from, to, on_delete)| {
                t == "users"
                    && from == "user_name"
                    && to.as_deref() == Some("user_name")
                    && on_delete.eq_ignore_ascii_case("cascade")
            });
        if !fk_ok {
            return Ok(Some(
                "sessions must reference users(user_name) ON DELETE CASCADE".into(),
            ));
        }
    }
    Ok(None)
}

/// Create an empty db file mode 0600 so SQLite opens it owner-only;
/// SQLite's unix VFS gives -wal/-shm files the db file's permissions.
fn create_private_db(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("cannot create {}: {e}", path.display())),
    }
}

/// `path` with a SQLite sidecar suffix appended (`-wal`, `-shm`).
fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_os_string();
    p.push(suffix);
    PathBuf::from(p)
}

/// The db file and its WAL sidecars.
fn db_files(path: &Path) -> [PathBuf; 3] {
    [
        path.to_path_buf(),
        sidecar(path, "-wal"),
        sidecar(path, "-shm"),
    ]
}

/// The existing files among `paths` that are accessible to group/other
/// users, with each file's mode (stat'ed once here).
fn exposed_files(paths: &[PathBuf]) -> Vec<(PathBuf, u32)> {
    use std::os::unix::fs::PermissionsExt;
    paths
        .iter()
        .filter_map(|p| {
            let mode = p.metadata().ok()?.permissions().mode() & 0o777;
            (mode & 0o077 != 0).then_some((p.clone(), mode))
        })
        .collect()
}

/// Warn (never chmod) if an existing db or its WAL sidecars are accessible
/// to group/other users.
pub(crate) fn warn_if_exposed(path: &Path) {
    warn_if_files_exposed(&db_files(path));
}

/// Warn (never chmod) on every existing file in `paths` that is accessible
/// to group/other users.
pub(crate) fn warn_if_files_exposed(paths: &[PathBuf]) {
    let exposed = exposed_files(paths);
    if exposed.is_empty() {
        return;
    }
    let files: Vec<String> = exposed
        .iter()
        .map(|(p, mode)| format!("{} (mode {mode:04o})", p.display()))
        .collect();
    let paths: Vec<String> = exposed
        .iter()
        .map(|(p, _)| p.display().to_string())
        .collect();
    crate::util::log_err(&format!(
        "web-safe-block: warning: {} accessible to other users; run: chmod 600 {}",
        files.join(", "),
        paths.join(" ")
    ));
}

enum OpenKind {
    /// `add-user`: create the file if missing; no users table required.
    Add,
    /// `remove-user`: read-write, requires the users table.
    ReadWrite,
    /// `list-users`: read-only; no WAL conversion, no schema creation.
    ReadOnly,
    /// `serve`: read-write, requires the users table and at least one user.
    Serve,
}

/// Every database open: busy timeout first, then validation (so a rejected
/// database is never converted to WAL and gets no -wal/-shm files), then
/// WAL and schema creation for the read-write paths.
fn open(path: &Path, kind: OpenKind) -> Result<Connection, String> {
    let cannot_open = |e: rusqlite::Error| format!("cannot open {}: {e}", path.display());
    let hint = "add users with: web-safe-block add-user < users.txt";
    let missing = || format!("no users database at {}; {hint}", path.display());
    if !path.exists() {
        // A dangling symlink still resolves for open(): SQLite would create
        // the (uncontrolled) target, so refuse before touching the file.
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(match kind {
                OpenKind::Add => format!(
                    "{} is a dangling symlink; refusing to create the database through it",
                    path.display()
                ),
                _ => format!("{} is a dangling symlink; {hint}", path.display()),
            });
        }
        match kind {
            OpenKind::Add => create_private_db(path)?,
            _ => return Err(missing()),
        }
    }
    warn_if_exposed(path);
    let conn = match kind {
        OpenKind::Add => Connection::open(path).map_err(cannot_open)?,
        OpenKind::ReadOnly => Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(cannot_open)?,
        _ => Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(cannot_open)?,
    };
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(cannot_open)?;
    let users: Option<i64> = match kind {
        OpenKind::Add => None,
        _ => Some(
            conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
                .map_err(|e| {
                    if is_no_table(&e) {
                        match kind {
                            OpenKind::Serve => missing(),
                            _ => format!("{} does not contain a users table", path.display()),
                        }
                    } else {
                        cannot_open(e)
                    }
                })?,
        ),
    };
    let users_info = table_info(&conn, "users").map_err(cannot_open)?;
    let sessions_info = table_info(&conn, "sessions").map_err(cannot_open)?;
    if !users_info.is_empty() {
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(cannot_open)?;
        if version != SCHEMA_VERSION {
            return Err(format!(
                "{} has schema version {version}, expected {SCHEMA_VERSION}; stop serve, move users.db together with \
                 users.db-wal and users.db-shm aside, and re-add users with: \
                 web-safe-block add-user < users.txt",
                path.display()
            ));
        }
    }
    if let Some(what) = schema_problem(&conn, &users_info, &sessions_info).map_err(cannot_open)? {
        return Err(format!(
            "{} has an unexpected schema: {what}; stop serve, move users.db together with \
             users.db-wal and users.db-shm aside, and re-add users with: \
             web-safe-block add-user < users.txt",
            path.display()
        ));
    }
    if matches!(kind, OpenKind::Serve | OpenKind::ReadOnly) && users == Some(0) {
        return Err(format!(
            "users database {} has no users; {hint}",
            path.display()
        ));
    }
    if matches!(kind, OpenKind::ReadOnly) {
        return Ok(conn);
    }
    configure(&conn).map_err(cannot_open)?;
    init(&conn).map_err(cannot_open)?;
    Ok(conn)
}

/// Open (creating if needed) the database for `add-user`.
pub fn open_for_add(path: &Path) -> Result<Connection, String> {
    open(path, OpenKind::Add)
}

/// Open an existing database read-write for `remove-user`.
pub fn open_for_remove(path: &Path) -> Result<Connection, String> {
    open(path, OpenKind::ReadWrite)
}

/// Open an existing database read-only for `list-users`.
pub fn open_read_only(path: &Path) -> Result<Connection, String> {
    open(path, OpenKind::ReadOnly)
}

/// Remove the user `name` and their sessions; returns whether a row was deleted.
pub fn remove_user(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    let name = name.trim();
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    // Sessions.user_name has BINARY collation; match the stored spelling so
    // a differently-cased argument still deletes the user's sessions.
    tx.execute(
        "DELETE FROM sessions WHERE user_name = \
         (SELECT user_name FROM users WHERE user_name = ?1)",
        [name],
    )?;
    let removed = tx.execute("DELETE FROM users WHERE user_name = ?1", [name])?;
    tx.commit()?;
    Ok(removed > 0)
}

/// Every user, sorted by name.
pub fn list_users(conn: &Connection) -> rusqlite::Result<Vec<User>> {
    conn.prepare("SELECT user_name, is_admin FROM users ORDER BY user_name")?
        .query_map([], |r| {
            Ok(User {
                name: r.get(0)?,
                is_admin: r.get(1)?,
            })
        })?
        .collect()
}

/// Longest stdin line `add-user` accepts, newline excluded.
const MAX_LINE: usize = 1024;

/// Read `user-name pass phrase words...` lines and insert them. Bad lines are
/// reported to `err` and skipped. Returns (added, skipped).
///
/// Up to 64 valid lines are Argon2-hashed and then inserted in one IMMEDIATE
/// transaction per batch, so no write lock is held while hashing or while
/// waiting on stdin — and a database error part-way leaves earlier batches
/// committed (`err` reports how many were added before the error).
pub fn add_users(
    conn: &Connection,
    input: impl BufRead,
    err: &mut impl Write,
) -> rusqlite::Result<(usize, usize)> {
    add_users_chunked(conn, input, err, 64)
}

/// Read one line into `buf` — at most MAX_LINE+2 bytes (content plus a
/// CRLF terminator), so an over-long line is recognizable. Ok(false) at
/// EOF with nothing read.
fn read_line_capped(input: &mut impl BufRead, buf: &mut Vec<u8>) -> std::io::Result<bool> {
    buf.clear();
    while buf.len() <= MAX_LINE + 1 {
        let avail = match input.fill_buf() {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => r?,
        };
        if avail.is_empty() {
            return Ok(!buf.is_empty());
        }
        let room = MAX_LINE + 2 - buf.len();
        let n = match avail.iter().position(|b| *b == b'\n') {
            Some(i) if i < room => i + 1,
            _ => room,
        };
        buf.extend_from_slice(&avail[..n]);
        input.consume(n);
        if buf.last() == Some(&b'\n') {
            return Ok(true);
        }
    }
    Ok(true)
}

/// Discard bytes up to and including the next newline (or EOF), without
/// storing them.
fn discard_line(input: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let avail = match input.fill_buf() {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => r?,
        };
        if avail.is_empty() {
            return Ok(());
        }
        match avail.iter().position(|b| *b == b'\n') {
            Some(i) => {
                input.consume(i + 1);
                return Ok(());
            }
            None => {
                let n = avail.len();
                input.consume(n);
            }
        }
    }
}

fn add_users_chunked(
    conn: &Connection,
    mut input: impl BufRead,
    err: &mut impl Write,
    chunk: usize,
) -> rusqlite::Result<(usize, usize)> {
    let mut skipped = 0;
    let mut added = 0;
    let r = add_users_inner(conn, input.by_ref(), err, chunk, &mut skipped, &mut added);
    if let Err(e) = r {
        if added > 0 {
            let _ = writeln!(err, "added {added} user(s) before the error");
        }
        return Err(e);
    }
    Ok((added, skipped))
}

fn add_users_inner(
    conn: &Connection,
    mut input: impl BufRead,
    err: &mut impl Write,
    chunk: usize,
    skipped: &mut usize,
    added: &mut usize,
) -> rusqlite::Result<()> {
    let mut pending: Vec<Pending> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(MAX_LINE + 2));
    let mut line_no = 0;
    loop {
        match read_line_capped(&mut input, &mut buf) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                let _ = writeln!(err, "line {}: unreadable: {e}", line_no + 1);
                *skipped += 1;
                break;
            }
        }
        line_no += 1;
        // A line is at most MAX_LINE bytes excluding its terminator; the
        // buffer may hold MAX_LINE content bytes plus CR and LF.
        let ended = buf.last() == Some(&b'\n');
        if ended {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        if buf.len() > MAX_LINE {
            if !ended && let Err(e) = discard_line(&mut input) {
                let _ = writeln!(err, "line {line_no}: unreadable: {e}");
                *skipped += 1;
                break;
            }
            let _ = writeln!(err, "line {line_no}: skipped: longer than {MAX_LINE} bytes");
            *skipped += 1;
            continue;
        }
        let line = match std::str::from_utf8(&buf) {
            Ok(l) => l,
            Err(e) => {
                let _ = writeln!(err, "line {line_no}: unreadable: {e}");
                *skipped += 1;
                continue;
            }
        };
        let mut words = line.split_whitespace();
        let Some(name) = words.next() else { continue };
        // Sized to the whole line: a growing String would leave unzeroized
        // copies of the phrase on the heap.
        let mut phrase = zeroize::Zeroizing::new(String::with_capacity(line.len()));
        for w in words {
            phrase.push_str(w);
        }
        let problem = if name.len() > 64 || !name.chars().all(|c| c.is_ascii_graphic()) {
            Some(format!(
                "user name '{name}' must be 1-64 printable ASCII characters"
            ))
        } else if phrase.is_empty() {
            Some(format!("user '{name}' has no pass phrase"))
        } else if let Some(p) = phrase_problem(&phrase) {
            Some(format!("pass phrase for '{name}' {p}"))
        } else if seen.contains(&name.to_ascii_lowercase()) || user_exists(conn, name)? {
            Some(format!("user '{name}' already exists"))
        } else {
            None
        };
        if let Some(p) = problem {
            let _ = writeln!(err, "line {line_no}: skipped: {p}");
            *skipped += 1;
            continue;
        }
        let is_admin = name.to_lowercase().contains("admin");
        let salt = new_salt();
        match hash_phrase(&salt, &phrase) {
            Ok(hash) => {
                seen.insert(name.to_ascii_lowercase());
                pending.push(Pending {
                    line_no,
                    name: name.to_string(),
                    salt,
                    hash,
                    is_admin,
                });
            }
            Err(e) => {
                let _ = writeln!(
                    err,
                    "line {line_no}: skipped: could not hash pass phrase for '{name}': {e}"
                );
                *skipped += 1;
            }
        }
        if pending.len() >= chunk {
            commit_users(conn, &pending, err, skipped, added)?;
            pending.clear();
            seen.clear();
        }
    }
    commit_users(conn, &pending, err, skipped, added)
}

struct Pending {
    line_no: usize,
    name: String,
    salt: String,
    hash: String,
    is_admin: bool,
}

/// Insert the hashed batch in one IMMEDIATE transaction; a concurrent
/// writer can never leave a stale read snapshot behind.
fn commit_users(
    conn: &Connection,
    pending: &[Pending],
    err: &mut impl Write,
    skipped: &mut usize,
    added: &mut usize,
) -> rusqlite::Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    // Counts and messages are buffered until the commit succeeds: an
    // insert error or a failed commit rolls the whole batch back, and
    // callers must not see rolled-back users reported as added.
    let mut batch_added = 0;
    let mut batch_skipped = 0;
    let mut messages = Vec::new();
    for p in pending {
        let changed = tx.execute(
            "INSERT INTO users (user_name, salt, pass_phrase, is_admin) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(user_name) DO NOTHING",
            params![p.name, p.salt, p.hash, p.is_admin],
        )?;
        if changed == 0 {
            let _ = writeln!(
                messages,
                "line {}: skipped: user '{}' already exists",
                p.line_no, p.name
            );
            batch_skipped += 1;
        } else {
            batch_added += 1;
        }
    }
    tx.commit()?;
    let _ = err.write_all(&messages);
    *skipped += batch_skipped;
    *added += batch_added;
    Ok(())
}

fn user_exists(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row("SELECT 1 FROM users WHERE user_name = ?1", [name], |_| {
        Ok(())
    })
    .optional()
    .map(|r| r.is_some())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub is_admin: bool,
}

/// A session row: the SHA-256 of the cookie token, its user, its expiry, and
/// its creation stamp (unix microseconds, unique and increasing).
pub struct StoredSession {
    pub cookie_string: String,
    pub user_name: String,
    pub expires: SystemTime,
    pub created: i64,
}

/// Access to the users database for `serve`: reads users, writes sessions.
/// These are blocking calls; async callers should use `spawn_blocking` and
/// serialize hashing through `Config::hash_slot`.
#[derive(Debug)]
pub struct UserStore {
    conn: Mutex<Connection>,
}

impl UserStore {
    /// Open an existing database; errors if it is missing or has no users.
    pub fn open(path: &Path) -> Result<Self, String> {
        open(path, OpenKind::Serve).map(|conn| UserStore {
            conn: Mutex::new(conn),
        })
    }

    /// Every session whose expiry is still in the future.
    pub fn load_sessions(&self, now: SystemTime) -> rusqlite::Result<Vec<StoredSession>> {
        self.conn
            .lock_or_recover()
            .prepare(
                "SELECT cookie_string, user_name, timestamp, created FROM sessions \
                 WHERE timestamp > ?1",
            )?
            .query_map([unix_secs(now)], |r| {
                let ts: i64 = r.get(2)?;
                let secs = u64::try_from(ts).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Integer,
                        Box::new(e),
                    )
                })?;
                let expires = UNIX_EPOCH
                    .checked_add(Duration::from_secs(secs))
                    .ok_or_else(|| {
                        rusqlite::Error::FromSqlConversionFailure(
                            2,
                            rusqlite::types::Type::Integer,
                            "timestamp out of range".into(),
                        )
                    })?;
                Ok(StoredSession {
                    cookie_string: r.get(0)?,
                    user_name: r.get(1)?,
                    expires,
                    created: r.get(3)?,
                })
            })?
            .collect()
    }

    /// Insert `new` and delete each `removed` cookie string, in one transaction.
    pub fn save_session(&self, new: &StoredSession, removed: &[String]) -> rusqlite::Result<()> {
        let conn = self.conn.lock_or_recover();
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        for cookie in removed {
            tx.execute("DELETE FROM sessions WHERE cookie_string = ?1", [cookie])?;
        }
        tx.execute(
            "INSERT INTO sessions (user_name, cookie_string, timestamp, created) \
             VALUES (?1, ?2, ?3, ?4)",
            params![
                new.user_name,
                new.cookie_string,
                unix_secs(new.expires),
                new.created
            ],
        )?;
        tx.commit()
    }

    /// Delete the sessions with these cookie strings, in one transaction.
    pub fn delete_sessions(&self, cookie_strings: &[String]) -> rusqlite::Result<()> {
        let conn = self.conn.lock_or_recover();
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        for cookie in cookie_strings {
            tx.execute("DELETE FROM sessions WHERE cookie_string = ?1", [cookie])?;
        }
        tx.commit()
    }

    /// Delete sessions at or past their expiry; returns how many were removed.
    /// Checks first so an all-live database takes no write lock at all.
    pub fn delete_expired_sessions(&self, now: SystemTime) -> rusqlite::Result<usize> {
        let conn = self.conn.lock_or_recover();
        let any: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE timestamp <= ?1)",
            [unix_secs(now)],
            |r| r.get(0),
        )?;
        if !any {
            return Ok(0);
        }
        conn.execute(
            "DELETE FROM sessions WHERE timestamp <= ?1",
            [unix_secs(now)],
        )
    }

    /// The user named `user_name` (case-insensitive) if `phrase` matches their
    /// salted hash; None for an unknown name or wrong phrase. Always runs one
    /// Argon2 hash so response time doesn't reveal whether the name exists.
    pub fn lookup(&self, user_name: &str, phrase: &str) -> rusqlite::Result<Option<User>> {
        let row = self
            .conn
            .lock_or_recover()
            .query_row(
                "SELECT user_name, salt, pass_phrase, is_admin FROM users \
                 WHERE user_name = ?1",
                [user_name.trim()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, bool>(3)?,
                    ))
                },
            )
            .optional()?;
        // Callers serialize hashing (Config::hash_slot) so at most one
        // 12 MiB Argon2 run happens at a time.
        match row {
            Some((name, salt, hash, is_admin)) => {
                // A stored row whose salt cannot be hashed is a data error.
                let ok = verify_phrase(&salt, phrase, &hash).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                Ok(ok.then_some(User { name, is_admin }))
            }
            None => {
                let _ = hash_phrase(DUMMY_SALT, phrase);
                Ok(None)
            }
        }
    }
}

/// Constant-time comparison of two same-format hash strings (hex).
fn hex_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn mem_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init(&conn).unwrap();
        conn
    }

    #[test]
    fn normalize_cases() {
        assert_eq!(
            normalize_phrase("  Open  Sesame\t\n").as_str(),
            "opensesame"
        );
        assert_eq!(normalize_phrase("ÄBC d").as_str(), "äbcd");
    }

    #[test]
    fn hash_is_argon2id_of_normalized() {
        // Deterministic, and the phrase is normalized before hashing.
        assert_eq!(
            hash_phrase("aaaaaaaa", "abc").unwrap(),
            hash_phrase("aaaaaaaa", "abc").unwrap()
        );
        assert_eq!(
            hash_phrase("aaaaaaaa", " A b C ").unwrap(),
            hash_phrase("aaaaaaaa", "abc").unwrap()
        );
        assert_eq!(hash_phrase("aaaaaaaa", "abc").unwrap().len(), 64);
        // Same phrase, different salts -> different hashes.
        assert_ne!(
            hash_phrase("aaaaaaaa", "abc").unwrap(),
            hash_phrase("bbbbbbbb", "abc").unwrap()
        );
        // Known answer: computed independently via the argon2 crate; the hex
        // encode is kept local (not util::to_hex) so it stays an oracle.
        let params = Params::new(12 * 1024, 3, 1, Some(32)).unwrap();
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut expected = [0u8; 32];
        argon2
            .hash_password_into(b"abc", b"somesalt", &mut expected)
            .unwrap();
        let expected = expected
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(hash_phrase("somesalt", "abc").unwrap(), expected);
    }

    #[test]
    fn phrase_problem_cases() {
        // Exactly 20 non-whitespace chars with digit and punctuation is fine.
        assert_eq!(phrase_problem("abcd efgh ijkl mnop qr1!"), None);
        // 19 is rejected.
        let p = phrase_problem("abcdefghijklmnopqrs").unwrap();
        assert!(
            p.contains("at least 20 non-whitespace characters (has 19)"),
            "{p}"
        );
        // Whitespace is not counted.
        let p = phrase_problem("a b c d e f g h i j 1 !").unwrap();
        assert!(p.contains("(has 12)"), "{p}");
        // Missing digit.
        let p = phrase_problem("abcdefghij!klmnopqrst").unwrap();
        assert_eq!(p, "is too weak: needs a number");
        // Missing punctuation.
        let p = phrase_problem("abcdefghij1klmnopqrst").unwrap();
        assert_eq!(p, "is too weak: needs a punctuation character");
        // Several problems are listed together.
        let p = phrase_problem("short").unwrap();
        assert_eq!(
            p,
            "is too weak: needs at least 20 non-whitespace characters (has 5), a number, a punctuation character"
        );
    }

    #[test]
    fn add_users_rules() {
        let conn = mem_db();
        let input = "alice Correct Horse Battery Staple 42!\n\
                     \n\
                     bob correct horse battery staple 42!\n\
                     alice Another Valid Phrase 99!\n\
                     ALICE Yet Another Valid Phrase 88!\n\
                     carol\n\
                     mallory weak\n\
                     SuperAdmin  Very  Long  Admin  Pass  Phrase 9!\n";
        let mut err = Vec::new();
        let (added, skipped) = add_users(&conn, input.as_bytes(), &mut err).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!((added, skipped), (3, 4), "{err}");
        assert!(err.contains("line 4: skipped: user 'alice' already exists"));
        assert!(err.contains("line 5: skipped: user 'ALICE' already exists"));
        assert!(err.contains("line 6: skipped: user 'carol' has no pass phrase"));
        assert!(err.contains("line 7: skipped: pass phrase for 'mallory' is too weak"));
        assert!(!err.to_lowercase().contains("staple"));

        let rows: Vec<(String, String, String, bool)> = conn
            .prepare("SELECT user_name, salt, pass_phrase, is_admin FROM users ORDER BY rowid")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].0, "alice");
        assert_eq!(rows[0].1.len(), 32, "salt is 16 hex bytes");
        assert_eq!(
            rows[0].2,
            hash_phrase(&rows[0].1, "correcthorsebatterystaple42!").unwrap()
        );
        assert!(!rows[0].3);
        // bob may share alice's phrase, but his salt and hash differ.
        assert_eq!(rows[1].0, "bob");
        assert_eq!(
            rows[1].2,
            hash_phrase(&rows[1].1, "correct horse battery staple 42!").unwrap()
        );
        assert_ne!(rows[0].1, rows[1].1);
        assert_ne!(rows[0].2, rows[1].2);
        assert_eq!(rows[2].0, "SuperAdmin");
        assert!(rows[2].3);
    }

    #[test]
    fn add_users_rejects_bad_names() {
        let conn = mem_db();
        let long = "x".repeat(65);
        let input = format!(
            "{long} Correct Horse Battery Staple 42!\n\
             bad\x07name Correct Horse Battery Staple 42!\n\
             naïf Correct Horse Battery Staple 42!\n\
             good-name Correct Horse Battery Staple 42!\n"
        );
        let mut err = Vec::new();
        let (added, skipped) = add_users(&conn, input.as_bytes(), &mut err).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!((added, skipped), (1, 3), "{err}");
        assert!(err.contains("1-64 printable ASCII"), "{err}");
    }

    #[test]
    fn add_users_line_cap_and_crlf() {
        let conn = mem_db();
        let long = "x".repeat(10 * 1024);
        // Exactly 1024 bytes ("e " + 1022 phrase chars) is accepted.
        let edge = format!("e {}1!", "a".repeat(1020));
        assert_eq!(edge.len(), 1024);
        let input = format!(
            "alice Correct Horse Battery Staple 42!\r\n{long}\n{edge}\nbob Correct Horse Battery Staple 42!\n"
        );
        let mut err = Vec::new();
        let (added, skipped) = add_users(&conn, input.as_bytes(), &mut err).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!((added, skipped), (3, 1), "{err}");
        assert!(
            err.contains("line 2: skipped: longer than 1024 bytes"),
            "{err}"
        );
        for n in ["alice", "e", "bob"] {
            assert!(user_exists(&conn, n).unwrap(), "{n}");
        }
    }

    /// A BufRead whose first fill_buf returns EINTR, then serves data.
    struct InterruptedOnce {
        inner: std::io::Cursor<Vec<u8>>,
        erred: bool,
    }

    impl std::io::Read for InterruptedOnce {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl std::io::BufRead for InterruptedOnce {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            if !self.erred {
                self.erred = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "eintr",
                ));
            }
            self.inner.fill_buf()
        }
        fn consume(&mut self, n: usize) {
            self.inner.consume(n);
        }
    }

    /// A signal interrupting a buffered read retries, not fails the line.
    #[test]
    fn add_users_retries_interrupted_reads() {
        let conn = mem_db();
        let input = InterruptedOnce {
            inner: std::io::Cursor::new(b"alice Correct Horse Battery 42!\n".to_vec()),
            erred: false,
        };
        let mut err = Vec::new();
        let (added, skipped) = add_users(&conn, input, &mut err).unwrap();
        assert_eq!(
            (added, skipped),
            (1, 0),
            "{}",
            String::from_utf8_lossy(&err)
        );
    }

    #[test]
    fn add_users_commits_in_chunks() {
        let conn = mem_db();
        let mut input = String::new();
        for i in 0..5 {
            input.push_str(&format!("user{i} Correct Horse Battery Staple 42!\n"));
        }
        // A duplicate name across a chunk boundary is still reported.
        input.push_str("user1 Correct Horse Battery Staple 42!\n");
        let mut err = Vec::new();
        let (added, skipped) = add_users_chunked(&conn, input.as_bytes(), &mut err, 2).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!((added, skipped), (5, 1), "{err}");
        assert!(err.contains("user 'user1' already exists"), "{err}");
        for i in 0..5 {
            assert!(user_exists(&conn, &format!("user{i}")).unwrap());
        }
    }

    /// A mid-batch insert failure rolls back its whole chunk, so the
    /// reported "added before the error" count matches what committed.
    #[test]
    fn add_users_failed_chunk_reports_committed_count() {
        let conn = mem_db();
        conn.execute(
            "CREATE TRIGGER boom BEFORE INSERT ON users \
             BEGIN SELECT RAISE(ABORT, 'boom') WHERE NEW.user_name = 'boom'; END",
            [],
        )
        .unwrap();
        let mut err = Vec::new();
        let r = add_users_chunked(
            &conn,
            "a Correct Horse Battery 42!\nb Correct Horse Battery 42!\nc Correct Horse Battery 42!\nboom Correct Horse Battery 42!\n"
                .as_bytes(),
            &mut err,
            2,
        );
        assert!(r.is_err(), "{r:?} {}", String::from_utf8_lossy(&err));
        let err = String::from_utf8(err).unwrap();
        assert!(err.contains("added 2 user(s) before the error"), "{err}");
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2, "{err}");
        assert!(!err.contains("skipped: user 'c'"), "{err}");
    }

    #[test]
    fn remove_user_cases() {
        let conn = mem_db();
        add_users(
            &conn,
            "alice Correct Horse Battery 42!\nbob Another Fine Phrase 77!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        let store_sessions = |user: &str| {
            conn.execute(
                "INSERT INTO sessions (user_name, cookie_string, timestamp, created) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![user, format!("c-{user}"), 999_999_999_999i64, 1i64],
            )
            .unwrap();
        };
        store_sessions("alice");
        store_sessions("bob");
        assert!(remove_user(&conn, "alice").unwrap());
        let left: i64 = conn
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 1, "bob's session survives");
        assert!(!remove_user(&conn, "alice").unwrap());
        assert!(!remove_user(&conn, "carol").unwrap());
        let names: Vec<String> = conn
            .prepare("SELECT user_name FROM users")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(names, ["bob"]);
    }

    fn session(user: &str, cookie: &str, secs_from_now: i64) -> StoredSession {
        StoredSession {
            cookie_string: cookie.to_string(),
            user_name: user.to_string(),
            expires: if secs_from_now >= 0 {
                SystemTime::now() + Duration::from_secs(secs_from_now as u64)
            } else {
                SystemTime::now() - Duration::from_secs((-secs_from_now) as u64)
            },
            created: 1,
        }
    }

    fn mem_store() -> UserStore {
        let conn = Connection::open_in_memory().unwrap();
        init(&conn).unwrap();
        UserStore {
            conn: Mutex::new(conn),
        }
    }

    #[test]
    fn session_roundtrip() {
        let store = mem_store();
        let conn = store.conn.lock().unwrap();
        add_users(
            &conn,
            "alice Correct Horse Battery 42!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        drop(conn);

        store
            .save_session(&session("alice", "live", 600), &[])
            .unwrap();
        store
            .save_session(&session("alice", "dead", -10), &[])
            .unwrap();
        let loaded = store.load_sessions(SystemTime::now()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].cookie_string, "live");
        assert_eq!(loaded[0].user_name, "alice");

        // Replacing removes the old rows in the same transaction.
        store
            .save_session(&session("alice", "newer", 600), &["live".into()])
            .unwrap();
        let loaded = store.load_sessions(SystemTime::now()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].cookie_string, "newer");

        store
            .delete_sessions(&["newer".into(), "absent".into()])
            .unwrap();
        assert!(store.load_sessions(SystemTime::now()).unwrap().is_empty());

        store
            .save_session(&session("alice", "gone", -1), &[])
            .unwrap();
        // "dead" (saved above) and "gone" are both expired.
        assert_eq!(store.delete_expired_sessions(SystemTime::now()).unwrap(), 2);
        assert_eq!(store.delete_expired_sessions(SystemTime::now()).unwrap(), 0);
    }

    #[test]
    fn session_for_missing_user_fails() {
        let store = mem_store();
        assert!(
            store.save_session(&session("ghost", "c", 60), &[]).is_err(),
            "foreign key enforced"
        );
    }

    #[test]
    fn add_users_batch_duplicate() {
        let conn = mem_db();
        let mut err = Vec::new();
        let (added, skipped) = add_users(
            &conn,
            "alice Correct Horse Battery 42!\nALICE Another Good Phrase 77!\n".as_bytes(),
            &mut err,
        )
        .unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!((added, skipped), (1, 1), "{err}");
        assert!(
            err.contains("line 2: skipped: user 'ALICE' already exists"),
            "{err}"
        );
    }

    /// A custom BufRead that, while add_users is still reading stdin,
    /// proves no write lock is held: a second connection with a zero busy
    /// timeout can write to the same file database.
    #[test]
    fn add_users_holds_no_lock_while_reading() {
        use std::io::Read;
        struct WriteOnRead {
            inner: std::io::Cursor<Vec<u8>>,
            path: PathBuf,
            fired: bool,
        }
        impl WriteOnRead {
            fn poke(&mut self) {
                if self.fired {
                    return;
                }
                self.fired = true;
                let conn = Connection::open(&self.path).unwrap();
                conn.busy_timeout(Duration::ZERO).unwrap();
                conn.execute(
                    "INSERT INTO users (user_name, salt, pass_phrase, is_admin) \
                     VALUES ('concurrent', 's', 'h', 0)",
                    [],
                )
                .expect("concurrent write while stdin is still open");
            }
        }
        impl Read for WriteOnRead {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.poke();
                self.inner.read(buf)
            }
        }
        impl BufRead for WriteOnRead {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                self.poke();
                self.inner.fill_buf()
            }
            fn consume(&mut self, n: usize) {
                self.inner.consume(n);
            }
        }

        let dir = TempDir::new("nolock");
        let path = dir.join(DB_FILE);
        let conn = open_for_add(&path).unwrap();
        let mut err = Vec::new();
        let (added, skipped) = add_users(
            &conn,
            WriteOnRead {
                inner: std::io::Cursor::new(b"alice Correct Horse Battery 42!\n".to_vec()),
                path: path.clone(),
                fired: false,
            },
            &mut err,
        )
        .unwrap();
        assert_eq!(
            (added, skipped),
            (1, 0),
            "{}",
            String::from_utf8_lossy(&err)
        );
        drop(conn);
    }

    /// A versioned db: `ddl` creates users+sessions, `v` is the stored
    /// PRAGMA user_version.
    fn versioned_db(ddl: &str, v: i64) -> (TempDir, PathBuf) {
        let dir = TempDir::new("ver");
        let path = dir.join(DB_FILE);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!("{ddl}; PRAGMA user_version = {v}"))
            .unwrap();
        drop(conn);
        (dir, path)
    }

    #[test]
    fn wrong_schema_version_rejected() {
        for v in [0, 2] {
            let (_dir, path) = versioned_db(VALID_USERS, v);
            for err in [
                open_for_add(&path).map(|_| ()).unwrap_err(),
                open_for_remove(&path).map(|_| ()).unwrap_err(),
                open_read_only(&path).map(|_| ()).unwrap_err(),
                UserStore::open(&path).map(|_| ()).unwrap_err(),
            ] {
                assert!(
                    err.contains(&format!("schema version {v}, expected {SCHEMA_VERSION}")),
                    "{err}"
                );
                assert!(err.contains("add-user < users.txt"), "{err}");
            }
            // A rejected db is never converted to WAL.
            assert!(!Path::new(&format!("{}-wal", path.display())).exists());
            assert!(!Path::new(&format!("{}-shm", path.display())).exists());
        }
    }

    #[test]
    fn fresh_db_is_stamped_and_reopened() {
        let dir = TempDir::new("fresh");
        let path = dir.join(DB_FILE);
        let conn = open_for_add(&path).unwrap();
        add_users(
            &conn,
            "alice Correct Horse Battery 42!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        let v: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        drop(conn);
        // A version-1 db opens read-only and read-write.
        let conn = open_read_only(&path).unwrap();
        assert_eq!(list_users(&conn).unwrap().len(), 1);
        drop(conn);
        open_for_remove(&path).unwrap();
    }

    /// Build a db file with `ddl` in a fresh temp dir; return (dir, path).
    /// The TempDir must outlive the path.
    fn schema_db(ddl: &str) -> (TempDir, PathBuf) {
        let dir = TempDir::new("schema");
        let path = dir.join(DB_FILE);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!("{ddl}; PRAGMA user_version = {SCHEMA_VERSION}"))
            .unwrap();
        drop(conn);
        (dir, path)
    }

    fn assert_schema_rejected(path: &Path, expect: &str) {
        for err in [
            open_for_add(path).map(|_| ()).unwrap_err(),
            open_for_remove(path).map(|_| ()).unwrap_err(),
            open_read_only(path).map(|_| ()).unwrap_err(),
            UserStore::open(path).map(|_| ()).unwrap_err(),
        ] {
            assert!(err.contains("unexpected schema"), "{err}");
            assert!(err.contains(expect), "{err}");
            assert!(err.contains("add-user < users.txt"), "{err}");
        }
        // A rejected db is never converted to WAL.
        assert!(!Path::new(&format!("{}-wal", path.display())).exists());
        assert!(!Path::new(&format!("{}-shm", path.display())).exists());
    }

    const VALID_USERS: &str = "CREATE TABLE users (
        user_name   TEXT    NOT NULL UNIQUE COLLATE NOCASE,
        salt        TEXT    NOT NULL,
        pass_phrase TEXT    NOT NULL,
        is_admin    BOOLEAN NOT NULL
    )";

    #[test]
    fn unexpected_schema_rejected() {
        let cases: &[(&str, &str)] = &[
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    salt TEXT NOT NULL,
                    is_admin BOOLEAN NOT NULL
                )",
                "users is missing column pass_phrase",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    salt TEXT NOT NULL,
                    pass_phrase TEXT NOT NULL
                )",
                "users is missing column is_admin",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    salt TEXT NOT NULL,
                    pass_phrase TEXT NOT NULL,
                    is_admin BOOLEAN NOT NULL,
                    extra TEXT NOT NULL
                )",
                "users has unexpected column extra",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL UNIQUE,
                    salt TEXT NOT NULL,
                    pass_phrase TEXT NOT NULL,
                    is_admin BOOLEAN NOT NULL
                )",
                "users.user_name must be UNIQUE COLLATE NOCASE",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    pass_phrase TEXT NOT NULL,
                    is_admin BOOLEAN NOT NULL
                )",
                "users.user_name must be UNIQUE COLLATE NOCASE",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT,
                    salt TEXT NOT NULL,
                    pass_phrase TEXT NOT NULL,
                    is_admin BOOLEAN NOT NULL
                )",
                "users.user_name must be TEXT NOT NULL",
            ),
        ];
        for (ddl, expect) in cases {
            let (_dir, path) = schema_db(ddl);
            assert_schema_rejected(&path, expect);
        }
    }

    /// Index names needing quoting work, and a partial unique index does
    /// not satisfy the user_name uniqueness requirement.
    #[test]
    fn punctuated_index_and_partial_index() {
        let (_dir, path) = schema_db(&format!(
            "{VALID_USERS}; CREATE UNIQUE INDEX \"users-name\" ON users(user_name);"
        ));
        let conn = Connection::open(&path).unwrap();
        let u = table_info(&conn, "users").unwrap();
        let s = table_info(&conn, "sessions").unwrap();
        assert_eq!(schema_problem(&conn, &u, &s).unwrap(), None);
        drop(conn);

        let (_dir, path) = schema_db(
            "CREATE TABLE users (
                user_name TEXT NOT NULL COLLATE NOCASE,
                salt TEXT NOT NULL,
                pass_phrase TEXT NOT NULL,
                is_admin BOOLEAN NOT NULL
            ); CREATE UNIQUE INDEX \"part-idx\" ON users(user_name)
               WHERE user_name != '';",
        );
        assert_schema_rejected(&path, "users.user_name must be UNIQUE COLLATE NOCASE");
    }

    /// An expression key in a unique index has no column name; it must
    /// still count toward the key count, not collapse to one column.
    #[test]
    fn expression_key_index_not_single_column() {
        let (_dir, path) = schema_db(
            "CREATE TABLE users (
                user_name TEXT NOT NULL COLLATE NOCASE,
                salt TEXT NOT NULL,
                pass_phrase TEXT NOT NULL,
                is_admin BOOLEAN NOT NULL
            ); CREATE UNIQUE INDEX expr_idx
               ON users(user_name COLLATE NOCASE, lower(salt));",
        );
        let conn = Connection::open(&path).unwrap();
        let u = table_info(&conn, "users").unwrap();
        let s = table_info(&conn, "sessions").unwrap();
        assert_eq!(
            schema_problem(&conn, &u, &s).unwrap().as_deref(),
            Some("users.user_name must be UNIQUE COLLATE NOCASE")
        );
    }

    #[test]
    fn unexpected_sessions_schema_rejected() {
        let cases: &[(&str, &str)] = &[
            // `created` present but no cookie_string.
            (
                "CREATE TABLE sessions (
                    user_name TEXT NOT NULL REFERENCES users(user_name) ON DELETE CASCADE,
                    timestamp INTEGER NOT NULL,
                    created INTEGER NOT NULL
                )",
                "sessions is missing column cookie_string",
            ),
            // Right columns but cookie_string not unique.
            (
                "CREATE TABLE sessions (
                    user_name TEXT NOT NULL REFERENCES users(user_name) ON DELETE CASCADE,
                    cookie_string TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    created INTEGER NOT NULL
                )",
                "sessions.cookie_string must be UNIQUE",
            ),
            // No foreign key at all.
            (
                "CREATE TABLE sessions (
                    user_name TEXT NOT NULL,
                    cookie_string TEXT NOT NULL UNIQUE,
                    timestamp INTEGER NOT NULL,
                    created INTEGER NOT NULL
                )",
                "sessions must reference users(user_name) ON DELETE CASCADE",
            ),
            // FK without ON DELETE CASCADE.
            (
                "CREATE TABLE sessions (
                    user_name TEXT NOT NULL REFERENCES users(user_name),
                    cookie_string TEXT NOT NULL UNIQUE,
                    timestamp INTEGER NOT NULL,
                    created INTEGER NOT NULL
                )",
                "sessions must reference users(user_name) ON DELETE CASCADE",
            ),
            // FK referencing the parent implicitly (`to` is NULL).
            (
                "CREATE TABLE sessions (
                    user_name TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
                    cookie_string TEXT NOT NULL UNIQUE,
                    timestamp INTEGER NOT NULL,
                    created INTEGER NOT NULL
                )",
                "sessions must reference users(user_name) ON DELETE CASCADE",
            ),
        ];
        for (ddl, expect) in cases {
            let (_dir, path) = schema_db(&format!("{VALID_USERS}; {ddl}"));
            assert_schema_rejected(&path, expect);
        }
    }

    #[test]
    fn fresh_and_valid_schema_accepted() {
        // A freshly created database passes the structural check.
        let (_dir, path) = schema_db("");
        open_for_add(&path).unwrap();
        // And so does a fully initialized one.
        let (_dir2, path2) = schema_db(VALID_USERS);
        open_for_add(&path2).unwrap();
    }

    #[test]
    fn list_users_sorted() {
        let conn = mem_db();
        add_users(
            &conn,
            "bob Correct Horse Battery 42!\nadmin-alice Another Fine Phrase 77!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(
            list_users(&conn).unwrap(),
            [
                User {
                    name: "admin-alice".into(),
                    is_admin: true
                },
                User {
                    name: "bob".into(),
                    is_admin: false
                },
            ]
        );
    }

    #[test]
    fn store_open_and_lookup() {
        let dir = TempDir::new("users");
        let path = dir.join(DB_FILE);
        let _ = std::fs::remove_file(&path);

        assert!(UserStore::open(&path).unwrap_err().contains("add-user"));
        let conn = open_for_add(&path).unwrap();
        assert!(UserStore::open(&path).unwrap_err().contains("no users"));
        add_users(
            &conn,
            "admin1 Big Secret Phrase Number 99!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        drop(conn);

        let conn = open_for_add(&path).unwrap();
        add_users(
            &conn,
            "Alice Another Good Phrase 77!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        drop(conn);
        let store = UserStore::open(&path).unwrap();
        // Right name + right phrase -> the stored name.
        assert_eq!(
            store
                .lookup("admin1", "  BIG secret phrase number 99! ")
                .unwrap(),
            Some(User {
                name: "admin1".into(),
                is_admin: true
            })
        );
        // Name matching ignores case and surrounding whitespace.
        assert_eq!(
            store
                .lookup("  ADMIN1  ", "big secret phrase number 99!")
                .unwrap(),
            Some(User {
                name: "admin1".into(),
                is_admin: true
            })
        );
        // Wrong name with a right phrase -> None.
        assert_eq!(
            store
                .lookup("carol", "big secret phrase number 99!")
                .unwrap(),
            None
        );
        assert_eq!(
            store.lookup("", "big secret phrase number 99!").unwrap(),
            None
        );
        // Right name with another user's phrase -> None.
        assert_eq!(
            store.lookup("admin1", "another good phrase 77!").unwrap(),
            None
        );
        // Alice's own phrase works for her.
        assert_eq!(
            store.lookup("alice", "another good phrase 77!").unwrap(),
            Some(User {
                name: "Alice".into(),
                is_admin: false
            })
        );
        assert_eq!(store.lookup("admin1", "bigsecret!").unwrap(), None);
    }

    #[test]
    fn file_dbs_use_wal_journal_mode() {
        let dir = TempDir::new("wal");
        let path = dir.join(DB_FILE);
        let _ = std::fs::remove_file(&path);

        let mode: String = open_for_add(&path)
            .unwrap()
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");

        let conn = open_for_add(&path).unwrap();
        add_users(
            &conn,
            "alice Correct Horse Battery 42!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        drop(conn);
        let store = UserStore::open(&path).unwrap();
        let mode: String = store
            .conn
            .lock()
            .unwrap()
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
    }

    #[test]
    fn exposed_files_includes_wal_sidecars() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("exposed");
        let path = dir.join(DB_FILE);
        let conn = open_for_add(&path).unwrap();
        assert!(
            exposed_files(&db_files(&path)).is_empty(),
            "fresh db is 0600"
        );
        // A loose -wal sidecar is reported even when the db itself is tight.
        conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE IF NOT EXISTS t (x); INSERT INTO t VALUES (1);").unwrap();
        let wal = sidecar(&path, "-wal");
        assert!(wal.exists(), "wal file exists");
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(exposed_files(&db_files(&path)), vec![(wal, 0o644)]);
        drop(conn);
    }

    #[test]
    fn lookup_reports_db_errors() {
        let dir = TempDir::new("err");
        let path = dir.join(DB_FILE);
        let conn = open_for_add(&path).unwrap();
        add_users(
            &conn,
            "alice Correct Horse Battery 42!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        drop(conn);
        let store = UserStore::open(&path).unwrap();
        open_for_add(&path)
            .unwrap()
            .execute("DROP TABLE users", [])
            .unwrap();
        assert!(store.lookup("alice", "anything at all 1!").is_err());
    }
}
