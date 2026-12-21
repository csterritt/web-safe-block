/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{self, PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::Rng;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};

use crate::util::{LockExt, to_hex};

pub const DB_FILE: &str = "users.db";

/// `PRAGMA user_version` stamped at creation; any other value is rejected.
const SCHEMA_VERSION: i64 = 2;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS users (
    user_name   TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    pass_phrase TEXT    NOT NULL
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
    // A database already in WAL is left untouched; the unconditional
    // update would still rewrite the header on every open.
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if mode.eq_ignore_ascii_case("wal") {
        return Ok(());
    }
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

/// Every table the file should have, and the schema-version stamp. The
/// busy timeout is already set per connection by `open`.
fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(&format!(
        "{SCHEMA};\nPRAGMA user_version = {SCHEMA_VERSION}"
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

/// Minimum length for the monitor pass phrase after whitespace is
/// stripped; it is normalized like a user pass phrase.
pub const MIN_MONITOR_PHRASE_CHARS: usize = 32;

fn strength_problem(
    count: usize,
    has_digit: bool,
    has_punct: bool,
    min_chars: usize,
    length: &str,
) -> Option<String> {
    let mut problems = Vec::new();
    if count < min_chars {
        problems.push(format!("at least {min_chars} {length} (has {count})"));
    }
    if !has_digit {
        problems.push("a number".to_string());
    }
    if !has_punct {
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
///
/// Single pass over the phrase — the secret is never copied into a
/// heap `Vec` it would have to be zeroized out of.
pub(crate) fn phrase_strength_problem(phrase: &str, min_chars: usize) -> Option<String> {
    let mut count = 0;
    let mut has_digit = false;
    let mut has_punct = false;
    for c in phrase.chars().filter(|c| !c.is_whitespace()) {
        count += 1;
        has_digit |= c.is_ascii_digit();
        has_punct |= c.is_ascii_punctuation();
    }
    strength_problem(
        count,
        has_digit,
        has_punct,
        min_chars,
        "non-whitespace characters",
    )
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

/// Argon2id parameters for newly written credentials: OWASP's 12 MiB /
/// t=3, p=1 option, chosen because the target server has ~67 MB free.
/// Stored credentials carry their own parameters in the PHC string, so
/// raising these constants does not break existing users; it only makes
/// new (or re-set) pass phrases stronger.
const ARGON2_M_COST_KIB: u32 = 12 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const ARGON2_OUT_LEN: usize = 32;

/// Bounds on the parameters a stored credential may ask for: the memory
/// ceiling is ~5x the generation cost (12 MiB), sized to the ~64 MiB
/// memory budget of the target host — small enough that a corrupt
/// database row or credential file cannot turn verification into a
/// memory or CPU bomb. Raising `ARGON2_M_COST_KIB` past this ceiling
/// requires raising the ceiling deliberately.
const MAX_STORED_M_COST_KIB: u32 = 64 * 1024;
const MAX_STORED_T_COST: u32 = 16;
const MAX_STORED_P_COST: u32 = 4;

fn argon2() -> Argon2<'static> {
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(ARGON2_OUT_LEN),
    )
    .expect("fixed argon2 parameters are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Argon2id of the normalized phrase with a fresh random salt, as a
/// standard PHC string (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`);
/// this is what is stored in the database and credential files.
pub fn hash_phrase(phrase: &str) -> Result<String, password_hash::Error> {
    let normalized = normalize_phrase(phrase);
    hash_normalized_phrase(&normalized)
}

/// [`hash_phrase`] for a phrase already normalized by the caller.
pub(crate) fn hash_normalized_phrase(phrase: &str) -> Result<String, password_hash::Error> {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    argon2()
        .hash_password_with_salt(phrase.as_bytes(), &salt)
        .map(|h| h.to_string())
}

/// Parse a stored PHC string, enforcing the algorithm and the sanity
/// bounds on its cost parameters.
pub(crate) fn checked_phc(phc: &str) -> Result<PasswordHash, password_hash::Error> {
    let parsed = PasswordHash::new(phc)?;
    if parsed.algorithm.as_str() != "argon2id" {
        return Err(password_hash::Error::Algorithm);
    }
    // Only Argon2 v=19 (0x13) hashes are accepted; any other version —
    // or none — is rejected rather than passed to the verifier.
    if parsed.version != Some(Version::V0x13 as u32) {
        return Err(password_hash::Error::ParamsInvalid);
    }
    // A credential must carry both a salt and a hash output; the PHC
    // format itself makes both optional.
    if parsed.salt.is_none() || parsed.hash.is_none() {
        return Err(password_hash::Error::EncodingInvalid);
    }
    let params = Params::try_from(&parsed)?;
    if params.m_cost() > MAX_STORED_M_COST_KIB
        || params.t_cost() > MAX_STORED_T_COST
        || params.p_cost() > MAX_STORED_P_COST
    {
        return Err(password_hash::Error::ParamsInvalid);
    }
    Ok(parsed)
}

/// Constant-time check that `phrase` matches the stored PHC string,
/// using the cost parameters encoded in the string itself; shared by
/// user logins and the monitor pass phrase.
pub fn verify_phrase(phrase: &str, expected_phc: &str) -> Result<bool, password_hash::Error> {
    let normalized = normalize_phrase(phrase);
    verify_normalized_phrase(&normalized, expected_phc)
}

/// Constant-time check for a phrase already normalized by the caller.
pub(crate) fn verify_normalized_phrase(
    phrase: &str,
    expected_phc: &str,
) -> Result<bool, password_hash::Error> {
    let parsed = checked_phc(expected_phc)?;
    match Argon2::default().verify_password(phrase.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(password_hash::Error::PasswordInvalid) => Ok(false),
        Err(e) => Err(e),
    }
}

/// A valid PHC string verified for unknown user names so lookup time is
/// uniform. Computed once per process with the current cost parameters;
/// the phrase itself is irrelevant because only the cost matters.
static DUMMY_PHC: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| hash_normalized_phrase("00000000000000000000dummy").unwrap());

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
        ("users", &[("user_name", "TEXT"), ("pass_phrase", "TEXT")]),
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
    crate::util::log_warn(&format!(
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

const HINT: &str = "add users with: web-safe-block add-user < users.txt";

fn missing_db(path: &Path) -> String {
    format!("no users database at {}; {HINT}", path.display())
}

fn dangling_db(path: &Path) -> String {
    format!("{} is a dangling symlink; {HINT}", path.display())
}

/// Every database open: busy timeout first, then validation (so a rejected
/// database is never converted to WAL and gets no -wal/-shm files), then
/// WAL and schema creation for the read-write paths.
fn open(path: &Path, kind: OpenKind) -> Result<Connection, String> {
    let cannot_open = |e: rusqlite::Error| format!("cannot open {}: {e}", path.display());
    match crate::passphrase_file::presence(path) {
        // A dangling symlink still resolves for open(): SQLite would create
        // the (uncontrolled) target, so refuse before touching the file.
        Ok(crate::passphrase_file::Presence::DanglingSymlink) => {
            return Err(match kind {
                OpenKind::Add => format!(
                    "{} is a dangling symlink; refusing to create the database through it",
                    path.display()
                ),
                _ => dangling_db(path),
            });
        }
        Ok(crate::passphrase_file::Presence::Missing) => match kind {
            OpenKind::Add => create_private_db(path)?,
            _ => return Err(missing_db(path)),
        },
        Ok(crate::passphrase_file::Presence::Present) => {}
        Err(e) => return Err(format!("cannot open {}: {e}", path.display())),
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
                            OpenKind::Serve => missing_db(path),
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
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(cannot_open)?;
    if (!users_info.is_empty() || !sessions_info.is_empty()) && version != SCHEMA_VERSION {
        return Err(format!(
            "{} has schema version {version}, expected {SCHEMA_VERSION}; stop serve, move users.db together with \
             users.db-wal and users.db-shm aside, and re-add users with: \
             web-safe-block add-user < users.txt",
            path.display()
        ));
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
            "users database {} has no users; {HINT}",
            path.display()
        ));
    }
    if matches!(kind, OpenKind::ReadOnly) {
        return Ok(conn);
    }
    configure(&conn).map_err(cannot_open)?;
    // Foreign-key enforcement is per connection, so it is switched on for
    // every read-write open — including the ones that skip `init` below.
    conn.execute_batch("PRAGMA foreign_keys = ON")
        .map_err(cannot_open)?;
    // Schema creation and the version stamp only when actually needed: a
    // database already at SCHEMA_VERSION with both tables is untouched.
    if version != SCHEMA_VERSION || users_info.is_empty() || sessions_info.is_empty() {
        init(&conn).map_err(cannot_open)?;
    }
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

/// Exclusive lock on a users.db for `serve`: the database must already
/// exist (nothing is created for a missing or dangling-symlink db), then
/// the sidecar `<db>.serve-lock` file is opened next to the canonicalized
/// — symlinks resolved — database path, so two `serve` commands naming
/// the same db through different symlink aliases contend on one lock.
/// The lock file is created mode 0600 and never followed through a
/// symlink; a pre-existing one must be 0600 and owned by the serve user.
/// The returned [`std::fs::File`] is the guard: the lock releases when it
/// drops. Only one `serve` may use a users.db at a time; administrative
/// commands do not take this lock, and the lock file is never deleted.
pub fn lock_for_serve(db: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    match crate::passphrase_file::presence(db) {
        Ok(crate::passphrase_file::Presence::Present) => {}
        Ok(crate::passphrase_file::Presence::Missing) => return Err(missing_db(db)),
        Ok(crate::passphrase_file::Presence::DanglingSymlink) => return Err(dangling_db(db)),
        Err(e) => return Err(format!("cannot open {}: {e}", db.display())),
    }
    let canonical =
        std::fs::canonicalize(db).map_err(|e| format!("cannot open {}: {e}", db.display()))?;
    let mut lock_name = canonical.as_os_str().to_os_string();
    lock_name.push(".serve-lock");
    let lock = PathBuf::from(lock_name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock)
        .map_err(|e| format!("cannot open {}: {e}", lock.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", lock.display()))?;
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "lock file {} is accessible to other users (mode {:04o}); run: chmod 600 {}",
            lock.display(),
            meta.mode() & 0o777,
            lock.display()
        ));
    }
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(format!(
            "lock file {} is owned by uid {}, not the serve user",
            lock.display(),
            meta.uid()
        ));
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(format!(
            "users db {} is in use by another web-safe-block serve (lock file {}); \
             only one serve may use a users.db at a time",
            db.display(),
            lock.display()
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("cannot lock {}: {e}", lock.display())),
    }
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
pub fn list_users(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare("SELECT user_name FROM users ORDER BY user_name")?
        .query_map([], |r| r.get(0))?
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
            _ => room.min(avail.len()),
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
        } else if name.starts_with('-') {
            // A leading dash would collide with command-line flags in
            // operator tooling.
            Some(format!("user name '{name}' must not start with '-'"))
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
        match hash_phrase(&phrase) {
            Ok(hash) => {
                seen.insert(name.to_ascii_lowercase());
                pending.push(Pending {
                    line_no,
                    name: name.to_string(),
                    hash,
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
    hash: String,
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
            "INSERT INTO users (user_name, pass_phrase) \
             VALUES (?1, ?2) ON CONFLICT(user_name) DO NOTHING",
            params![p.name, p.hash],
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
        // Warm the dummy PHC here, off the request path: the first
        // unknown-user login then costs one Argon2 hash, not two
        // back-to-back through the serialized hash slot.
        std::sync::LazyLock::force(&DUMMY_PHC);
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

    /// The stored spelling of `user_name` (matched case-insensitively) if
    /// `phrase` matches its stored PHC hash; None for an unknown name or
    /// wrong phrase. Always runs one Argon2 hash so response time doesn't
    /// reveal whether the name exists.
    pub fn lookup(&self, user_name: &str, phrase: &str) -> rusqlite::Result<Option<String>> {
        let row = self
            .conn
            .lock_or_recover()
            .query_row(
                "SELECT user_name, pass_phrase FROM users \
                 WHERE user_name = ?1",
                [user_name.trim()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        // Callers serialize hashing (Config::hash_slot) so at most one
        // 12 MiB Argon2 run happens at a time.
        match row {
            Some((name, phc)) => {
                // A stored row that cannot be parsed is a data error.
                let ok = verify_phrase(phrase, &phc).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                Ok(ok.then_some(name))
            }
            None => {
                let _ = verify_phrase(phrase, &DUMMY_PHC);
                Ok(None)
            }
        }
    }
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
    fn hash_is_phc_argon2id_of_normalized() {
        // A fresh random salt each time, in a standard PHC string that
        // records the cost parameters with the hash.
        let a = hash_phrase("abc").unwrap();
        let b = hash_phrase("abc").unwrap();
        assert_ne!(a, b, "salts differ");
        assert!(a.starts_with("$argon2id$v=19$m=12288,t=3,p=1$"), "{a}");
        // The phrase is normalized before hashing, and verification uses
        // the parameters encoded in the string.
        assert!(verify_phrase("abc", &a).unwrap());
        assert!(verify_phrase(" A b C ", &a).unwrap());
        assert!(verify_phrase("abc", &b).unwrap());
        assert!(!verify_phrase("abd", &a).unwrap());
        // Malformed or foreign strings are data errors, not mismatches.
        assert!(verify_phrase("abc", "not-a-phc").is_err());
        assert!(verify_phrase("abc", &a.replace("argon2id", "argon2i")).is_err());
        // Cost parameters outside the sanity bounds are rejected even
        // though the string is syntactically valid.
        assert!(verify_phrase("abc", &a.replace("m=12288", "m=2097152")).is_err());
        assert!(verify_phrase("abc", &a.replace("t=3", "t=32")).is_err());
        // A syntactically valid PHC string with different (weaker, but
        // in-bounds) parameters verifies with *those* parameters — the
        // format is upgrade-compatible.
        let weak = a.replace("m=12288", "m=8").replace("t=3", "t=1");
        // (The hash bytes no longer match the phrase because the cost
        // changed, but parsing and verification must follow the string.)
        assert!(!verify_phrase("abc", &weak).unwrap());
    }

    #[test]
    fn checked_phc_requires_argon2id_v19() {
        let good = hash_phrase("abc").unwrap();
        assert!(checked_phc(&good).is_ok(), "{good}");
        // Any version other than v=19 (0x13) — or none — is rejected.
        assert!(checked_phc(&good.replace("v=19", "v=99")).is_err());
        assert!(checked_phc(&good.replacen("$v=19", "", 1)).is_err());
        assert!(checked_phc(&good.replace("v=19", "v=16")).is_err());
        // Salt or hash output below the PHC minimums fail at parse.
        for bad in [
            "$argon2id$v=19$m=12288,t=3,p=1$AA$AA",
            "$argon2id$v=19$m=12288,t=3,p=1$AAAA$AAAA",
            "$argon2id$v=19$m=12288,t=3,p=1",
        ] {
            assert!(checked_phc(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checked_phc_m_cost_ceiling() {
        // Hand-built PHC strings (valid base64 salt and hash, t=1, p=1):
        // checked_phc only parses, so the 64 MiB ceiling itself is what
        // is under test — no Argon2 run happens.
        let phc = |m| {
            format!(
                "$argon2id$v=19$m={m},t=1,p=1$\
                 AAAAAAAAAAAAAAAAAAAAAA$\
                 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            )
        };
        assert!(checked_phc(&phc(65_536)).is_ok());
        assert!(matches!(
            checked_phc(&phc(65_537)),
            Err(password_hash::Error::ParamsInvalid)
        ));
    }

    #[test]
    fn lock_for_serve_excludes_a_second() {
        let dir = TempDir::new("srvlock");
        let db = dir.join("users.db");
        std::fs::write(&db, b"").unwrap();
        let guard = lock_for_serve(&db).unwrap();
        // flock is per open file description: a second open in this same
        // process conflicts too.
        let err = lock_for_serve(&db).unwrap_err();
        assert!(err.contains("in use"), "{err}");
        drop(guard);
        let _guard = lock_for_serve(&db).unwrap();
        // The lock file stays behind after the lock is released.
        assert!(dir.join("users.db.serve-lock").exists());
    }

    /// No database, no lock file: serve must not leave a .serve-lock
    /// behind for a db that was never there — and reports the standard
    /// "add users" message `open()` would give.
    #[test]
    fn lock_for_serve_missing_db_creates_nothing() {
        let dir = TempDir::new("srvlock-miss");
        let db = dir.join("users.db");
        let err = lock_for_serve(&db).unwrap_err();
        assert!(err.contains("no users database"), "{err}");
        assert!(err.contains("add-user"), "{err}");
        assert!(!dir.join("users.db.serve-lock").exists());
        // A missing parent directory reports the same, not a lock error.
        let deep = dir.join("nope/users.db");
        let err = lock_for_serve(&deep).unwrap_err();
        assert!(err.contains("no users database"), "{err}");
        assert!(!dir.join("nope").exists());
    }

    /// A dangling users.db symlink gets the open() refusal and no lock.
    #[test]
    fn lock_for_serve_dangling_symlink_creates_nothing() {
        let dir = TempDir::new("srvlock-dangle");
        let db = dir.join("users.db");
        std::os::unix::fs::symlink(dir.join("gone.db"), &db).unwrap();
        let err = lock_for_serve(&db).unwrap_err();
        assert!(err.contains("dangling symlink"), "{err}");
        assert!(!dir.join("users.db.serve-lock").exists());
    }

    /// Symlink aliases of the same db contend on the canonical path's
    /// lock file, which is the one left on disk.
    #[test]
    fn lock_for_serve_symlink_alias_contends() {
        let dir = TempDir::new("srvlock-alias");
        let real = dir.join("real.db");
        let alias = dir.join("alias.db");
        std::fs::write(&real, b"").unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let _guard = lock_for_serve(&alias).unwrap();
        assert!(dir.join("real.db.serve-lock").exists());
        assert!(!dir.join("alias.db.serve-lock").exists());
        let err = lock_for_serve(&alias).unwrap_err();
        assert!(err.contains("in use"), "{err}");
        // The real path contends on the same lock.
        let err = lock_for_serve(&real).unwrap_err();
        assert!(err.contains("in use"), "{err}");
    }

    /// A lock file left behind with group/other access is refused.
    #[test]
    fn lock_for_serve_rejects_permissive_lock_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("srvlock-mode");
        let db = dir.join("users.db");
        std::fs::write(&db, b"").unwrap();
        let lock = dir.join("users.db.serve-lock");
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = lock_for_serve(&db).unwrap_err();
        assert!(err.contains("accessible to other users"), "{err}");
        assert!(err.contains("chmod 600"), "{err}");
        // Fixing the mode makes it usable again.
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _guard = lock_for_serve(&db).unwrap();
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
                     zoe  Very  Long  Pass  Phrase 9!\n";
        let mut err = Vec::new();
        let (added, skipped) = add_users(&conn, input.as_bytes(), &mut err).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!((added, skipped), (3, 4), "{err}");
        assert!(err.contains("line 4: skipped: user 'alice' already exists"));
        assert!(err.contains("line 5: skipped: user 'ALICE' already exists"));
        assert!(err.contains("line 6: skipped: user 'carol' has no pass phrase"));
        assert!(err.contains("line 7: skipped: pass phrase for 'mallory' is too weak"));
        assert!(!err.to_lowercase().contains("staple"));

        let rows: Vec<(String, String)> = conn
            .prepare("SELECT user_name, pass_phrase FROM users ORDER BY rowid")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].0, "alice");
        assert!(
            rows[0].1.starts_with("$argon2id$v=19$m=12288,t=3,p=1$"),
            "{}",
            rows[0].1
        );
        assert!(verify_phrase("correct horse battery staple 42!", &rows[0].1).unwrap());
        // bob may share alice's phrase, but his salt and hash differ.
        assert_eq!(rows[1].0, "bob");
        assert!(verify_phrase("correct horse battery staple 42!", &rows[1].1).unwrap());
        assert_ne!(rows[0].1, rows[1].1);
        assert_eq!(rows[2].0, "zoe");
    }

    #[test]
    fn add_users_rejects_bad_names() {
        let conn = mem_db();
        let long = "x".repeat(65);
        let input = format!(
            "{long} Correct Horse Battery Staple 42!\n\
             bad\x07name Correct Horse Battery Staple 42!\n\
             naïf Correct Horse Battery Staple 42!\n\
             -flaggy Correct Horse Battery Staple 42!\n\
             good-name Correct Horse Battery Staple 42!\n"
        );
        let mut err = Vec::new();
        let (added, skipped) = add_users(&conn, input.as_bytes(), &mut err).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!((added, skipped), (1, 4), "{err}");
        assert!(err.contains("1-64 printable ASCII"), "{err}");
        assert!(err.contains("must not start with '-'"), "{err}");
    }

    /// Foreign keys must be enforced on a reopened database too, where
    /// `init` (and its schema creation) is skipped.
    #[test]
    fn reopened_db_enforces_foreign_keys() {
        let dir = TempDir::new("fk-reopen");
        let path = dir.join("users.db");
        drop(open_for_add(&path).unwrap());
        // The second open finds the schema current and skips `init`.
        let conn = open_for_add(&path).unwrap();
        let on: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(on, 1);
        let orphan = conn.execute(
            "INSERT INTO sessions (cookie_string, user_name, timestamp, created) \
             VALUES ('c', 'nobody', 0, 0)",
            [],
        );
        assert!(orphan.is_err(), "orphan session row was accepted");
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

    /// A final line without a trailing newline is still a line.
    #[test]
    fn add_users_final_line_without_newline() {
        let conn = mem_db();
        let input = "alice Correct Horse Battery Staple 42!";
        let mut err = Vec::new();
        let (added, skipped) = add_users(&conn, input.as_bytes(), &mut err).unwrap();
        assert_eq!(
            (added, skipped),
            (1, 0),
            "{}",
            String::from_utf8_lossy(&err)
        );
        assert!(user_exists(&conn, "alice").unwrap());
    }

    /// A tiny buffer splits every line across fill_buf boundaries; CRLF,
    /// exactly-1024-byte, 1025-byte and unterminated final lines all
    /// behave exactly as with one big slice.
    #[test]
    fn add_users_lines_split_across_buffer_boundaries() {
        let conn = mem_db();
        let edge = format!("e {}1!", "a".repeat(1020));
        assert_eq!(edge.len(), 1024);
        let over = format!("o {}1!", "a".repeat(1021));
        assert_eq!(over.len(), 1025);
        let input = format!(
            "alice Correct Horse Battery Staple 42!\r\n{edge}\n{over}\nbob Correct Horse Battery Staple 42!"
        );
        let input = std::io::BufReader::with_capacity(7, std::io::Cursor::new(input.into_bytes()));
        let mut err = Vec::new();
        let (added, skipped) = add_users(&conn, input, &mut err).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!((added, skipped), (3, 1), "{err}");
        assert!(
            err.contains("line 3: skipped: longer than 1024 bytes"),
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
                    "INSERT INTO users (user_name, pass_phrase) \
                     VALUES ('concurrent', 'h')",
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
        for v in [0, 1, 3] {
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

    /// A `sessions`-only db still gets the version check: table presence,
    /// not the users table, decides "this is our file".
    #[test]
    fn sessions_only_db_wrong_version_rejected() {
        let (_dir, path) = versioned_db(
            "CREATE TABLE sessions (
                user_name TEXT NOT NULL,
                cookie_string TEXT NOT NULL UNIQUE,
                timestamp INTEGER NOT NULL,
                created INTEGER NOT NULL
            )",
            99,
        );
        let err = open_for_add(&path).unwrap_err();
        assert!(err.contains("schema version 99"), "{err}");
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
        // A db at the current schema version opens read-only and read-write.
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
        pass_phrase TEXT    NOT NULL
    )";

    #[test]
    fn unexpected_schema_rejected() {
        let cases: &[(&str, &str)] = &[
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL UNIQUE COLLATE NOCASE
                )",
                "users is missing column pass_phrase",
            ),
            // The pre-PHC schema with its separate salt column is rejected
            // rather than migrated.
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    salt TEXT NOT NULL,
                    pass_phrase TEXT NOT NULL
                )",
                "users has unexpected column salt",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    pass_phrase TEXT NOT NULL,
                    extra TEXT NOT NULL
                )",
                "users has unexpected column extra",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL UNIQUE,
                    pass_phrase TEXT NOT NULL
                )",
                "users.user_name must be UNIQUE COLLATE NOCASE",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT NOT NULL,
                    pass_phrase TEXT NOT NULL
                )",
                "users.user_name must be UNIQUE COLLATE NOCASE",
            ),
            (
                "CREATE TABLE users (
                    user_name TEXT,
                    pass_phrase TEXT NOT NULL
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
                pass_phrase TEXT NOT NULL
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
                pass_phrase TEXT NOT NULL
            ); CREATE UNIQUE INDEX expr_idx
               ON users(user_name COLLATE NOCASE, lower(pass_phrase));",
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
            "bob Correct Horse Battery 42!\nalice Another Fine Phrase 77!\n".as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(list_users(&conn).unwrap(), ["alice", "bob"]);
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
            "bob1 Big Secret Phrase Number 99!\n".as_bytes(),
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
                .lookup("bob1", "  BIG secret phrase number 99! ")
                .unwrap(),
            Some("bob1".into())
        );
        // Name matching ignores case and surrounding whitespace.
        assert_eq!(
            store
                .lookup("  BOB1  ", "big secret phrase number 99!")
                .unwrap(),
            Some("bob1".into())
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
            store.lookup("bob1", "another good phrase 77!").unwrap(),
            None
        );
        // Alice's own phrase works for her.
        assert_eq!(
            store.lookup("alice", "another good phrase 77!").unwrap(),
            Some("Alice".into())
        );
        assert_eq!(store.lookup("bob1", "bigsecret!").unwrap(), None);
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
