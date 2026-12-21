# Code Review 14 — Full End-to-End Review

## Executive Summary

`web-safe-block` continues to be a thoughtfully engineered, security-conscious codebase. All five findings from review 13 are implemented, and the build/lint/doc/test checks pass cleanly: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, and all 278 tests pass (189 lib, 5 bin, 20 cli, 13 login, 9 monitor, 32 proxy, 10 sessions).

However, a fresh skeptical pass turned up **one high-severity correctness bug (an easily triggered panic in `add-user`)**, **two medium-severity operational/security-hardening issues**, and **four low-severity API, CLI, and documentation gaps**:

1. **[High] `add-user` panics with a slice-bounds out-of-range error on any input without a trailing newline, on chunked stdin, or on files larger than 8 KiB** (`src/users.rs:668-690`).
2. **[Medium] `lock_for_serve` creates `users.db.serve-lock` before verifying `users.db` exists, does not canonicalize symlinked DB paths, and does not check lock-file permissions/ownership** (`src/main.rs:600-612`, `src/users.rs:599-622`).
3. **[Medium] Plaintext passphrases escape zeroization in two paths that otherwise carefully scrub heap secrets**: cancelled requests in `login_body_deadline` (`src/app.rs:165-179`) and an unnecessary unzeroized `Vec<char>` allocation in `phrase_strength_problem` (`src/users.rs:126-129`).
4. **[Low] `web-safe-block monitor` exits with status `0` if the server closes the connection during or immediately after authentication before emitting any data** (`src/main.rs:334-343`).
5. **[Low] `Limits::validate()` and `settings::load()` still leave unvalidated bounds that can deadlock `serve()`, panic `Semaphore::new`, busy-loop SQLite, or write an empty edge secret via the public library API** (`src/state.rs:87-104`, `src/server.rs:52`, `src/settings.rs:195-197`, `src/app.rs:365`, `src/edge_auth.rs:207-210`).
6. **[Low] Minor correctness/consistency items**: `GlobalBudget::reserve` samples `Instant::now()` outside its mutex (`src/auth.rs:156-160`, `src/monitor_auth.rs:115-121`), and `users::open` skips the `PRAGMA user_version` check when only `sessions` exists (`src/users.rs:540`).
7. **[Low] Atlas filesystem tree omits `src/passphrase_file.rs`** (`Notes/atlas/data.mjs:36-57`).

---

## High-Severity Findings

### 1. `add-user` panics with index-out-of-bounds on lines without a trailing newline, chunked stdin, or files > 8 KiB

- **Location:** `src/users.rs:668-690` (`read_line_capped`)
- **Category:** Logic correctness / edge-case handling / crash bug

In `read_line_capped`, the byte count copied from `input.fill_buf()` is computed without clamping to `avail.len()`:

```rust
let room = MAX_LINE + 2 - buf.len();
let n = match avail.iter().position(|b| *b == b'\n') {
    Some(i) if i < room => i + 1,
    _ => room,
};
buf.extend_from_slice(&avail[..n]);
```

Whenever `avail` does not contain `b'\n'` and `avail.len() < room` (up to `1026` bytes), `n` equals `room > avail.len()`, and `&avail[..n]` panics immediately.

**Reproduction (verified against the compiled binary):**

```sh
printf 'alice Correct-Horse-Battery-42' | web-safe-block add-user
# thread 'main' panicked at src/users.rs:683:37:
# range end index 1026 out of range for slice of length 30
```

This triggers in three ordinary operational scenarios:

1. Any stdin or redirected file whose final line omits a trailing `\n`.
2. Any `users.txt` larger than `BufReader`'s 8 KiB buffer whenever a line straddles an 8 KiB refill boundary (the remaining bytes at the end of the buffer have no `\n` and are fewer than 1,026 bytes).
3. Any piped or interactive stdin where a partial line arrives before `\n` (e.g., `(printf 'alice '; sleep 1; printf '...\n') | web-safe-block add-user`).

Why the existing test suite missed it: every test in `src/users.rs` passes `input.as_bytes()` or `Cursor<Vec<u8>>` (whose `fill_buf()` returns the entire buffer at once) and terminates every test input with `\n`.

**Recommendation:** Clamp the fallback branch to `avail.len()`:

```rust
let n = match avail.iter().position(|b| *b == b'\n') {
    Some(i) if i < room => i + 1,
    _ => room.min(avail.len()),
};
```

Add unit tests using both EOF-without-newline inputs and a tiny `BufReader::with_capacity(7, ...)` (splitting lines across `\r\n`, `1024`-byte, and `1025`-byte boundaries), plus a CLI test for `add-user` with >8 KiB of input and a final line lacking `\n`.

---

## Medium-Severity Findings

### 2. `lock_for_serve` creates orphan lock files on missing DBs, can be bypassed via symlinks, and skips permission checks

- **Locations:** `src/main.rs:600-612`, `src/users.rs:599-622`
- **Category:** Operational correctness / security hardening / error handling

`serve` acquires the new `.serve-lock` sidecar before calling `UserStore::open`:

```rust
let _db_lock = match users::lock_for_serve(&settings.users_db) {
    Ok(f) => f,
    Err(e) => return serve_fail(e),
};
let config = match UserStore::open(&settings.users_db) {
    Ok(users) => web_safe_block::Config::new(&settings, users, edge),
    Err(e) => return serve_fail(e),
};
```

This creates three edge-case problems:

1. **Side effect and degraded errors when `users.db` is missing or broken:**
   - If `users.db` does not exist yet (e.g., running `write-config` then `serve`), `lock_for_serve` creates an empty `users.db.serve-lock` on disk before `UserStore::open` immediately fails with `no users database at ...`. The same happens if `users.db` is a dangling symlink.
   - If `users_db`'s parent directory does not exist (e.g., `users_db = "/nonexistent/users.db"`), `lock_for_serve` fails first with `cannot open /nonexistent/users.db.serve-lock: No such file or directory`, masking the documented `no users database ...; add users with: web-safe-block add-user < users.txt` guidance.
2. **Symlink alias bypasses single-`serve` exclusion:** `lock_for_serve` appends `.serve-lock` to the configured `db` path without canonicalizing it. If two configurations point at the same SQLite database via a symlink (e.g., `real.db` and `alias.db -> real.db`), each locks a distinct `.serve-lock` file and both `serve` instances start against the same database.
3. **No permission or ownership check on a pre-existing `.serve-lock`:** Unlike `users.db`, `-wal`, `-shm`, `config.toml`, `edge_secret`, `monitor-passphrase` (all checked by `warn_if_files_exposed`), and `.monitor.sock` (which strictly rejects non-`0700` or foreign-uid directories), `lock_for_serve` accepts any existing non-symlink file at `<db>.serve-lock`. On Linux and macOS, `flock(2)` requires only an open file descriptor — `O_RDONLY` is sufficient to take `LOCK_EX` — so a world-readable (`0644`) `.serve-lock` allows any local user to hold an exclusive lock and permanently block `serve` from starting.

**Recommendation:** Check `presence(db)` first (failing with the standard missing/dangling-symlink message without creating `.serve-lock`), canonicalize the existing `db` path before deriving `<canonical_db>.serve-lock` so symlink aliases contend on the same lock, and check mode/ownership on the opened lock file (at least `warn_if_files_exposed`, or fail closed on group/other access or non-`geteuid()` ownership like `src/monitor/unix.rs:272-294`).

---

### 3. Plaintext passphrases escape zeroization on cancelled logins and during strength checking

- **Locations:** `src/app.rs:165-179` (`login_body_deadline`), `src/users.rs:126-129` (`phrase_strength_problem`)
- **Category:** Security / defense-in-depth / memory hygiene

The crate takes notable care to avoid leaving unzeroized passphrase copies on the heap (`Zeroizing` with precomputed exact capacities in `normalize_phrase`, `add_users_inner`, `read_line_from`, and `read_auth_line`). Two paths undermine that guarantee:

1. **Cancelled login requests skip body zeroization (`src/app.rs:168-178`):**
   ```rust
   Ok(Ok(bytes)) => {
       let resp = next
           .run(Request::from_parts(parts, Body::from(bytes.clone())))
           .await;
       if let Ok(mut raw) = bytes.try_into_mut() {
           raw.zeroize();
       }
       resp
   }
   ```
   `bytes` contains the raw URL-encoded login form including the plaintext `phrase`. If the client disconnects (or shutdown aborts the connection) while `login` is awaiting `hash_slot`, `spawn_blocking`, `fail_delay`, or `session_writes`, the future is dropped at `.await`, lines 175–177 never execute, and `bytes` is freed unzeroized. Furthermore, holding `bytes` across `next.run(...).await` pins the raw passphrase in memory for the entire Argon2 + 1s delay window even though `Form<LoginForm>` finishes reading the body before `login` begins.

2. **`phrase_strength_problem` allocates an unzeroized `Vec<char>` of the plaintext phrase (`src/users.rs:102-129`):**
   ```rust
   pub(crate) fn phrase_strength_problem(phrase: &str, min_chars: usize) -> Option<String> {
       let chars: Vec<char> = phrase.chars().filter(|c| !c.is_whitespace()).collect();
       strength_problem(&chars, min_chars, "non-whitespace characters")
   }
   ```
   This runs on every `add-user` line and on `set-monitor-passphrase`, copying every non-whitespace character of the secret into a plain heap `Vec<char>` that is never zeroized. `strength_problem` only needs `count`, `has_digit`, and `has_punct`, so the allocation is completely unnecessary.

*(Note: `buf` in `add_users_inner` was also audited — `zeroize` 1.9's `impl Zeroize for Vec<Z>` explicitly zeroes `spare_capacity_mut()` as well as initialized elements, so `buf.clear()` before EOF does not leak the last line.)*

**Recommendation:**
- In `login_body_deadline`, wrap `bytes` in a small `Drop` guard declared *before* `next.run(...)` so its `Drop` runs after the inner future (and its body copy) drops, scrubbing the buffer on normal return, cancellation, and unwind alike.
- Replace `Vec<char>` in `phrase_strength_problem` / `strength_problem` with a single-pass iterator computation over `phrase.chars().filter(|c| !c.is_whitespace())` (zero allocations, zero secret copies).

---

## Low-Severity Findings

### 4. `web-safe-block monitor` exits 0 if the server closes mid-authentication before sending any data

- **Location:** `src/main.rs:306-359` (`stream_monitor`, specifically lines 334–343)
- **Category:** CLI correctness / error handling

Before handling `{"kind":"auth_required"}`, an EOF returns `fail("monitor closed the connection")` (exit 1, line 312). After sending the passphrase and clearing `line`, `stream_monitor` enters its main loop with `seen_data = false`:

```rust
if line.is_empty() {
    match r.read_line(&mut line) {
        Ok(0) => return ExitCode::SUCCESS,
        ...
```

If the server closes the connection before completing authentication and emitting `daily_counts` (for example, server crash or shutdown during the Argon2 check), `Ok(0)` returns `ExitCode::SUCCESS` silently with nothing on stdout or stderr. Scripts or supervisors invoking `web-safe-block monitor` cannot distinguish an aborted handshake from a clean post-session close.

**Recommendation:** Treat `Ok(0)` while `!seen_data` as `fail("monitor closed the connection")`, and return `ExitCode::SUCCESS` only once at least one non-error line has been received (`seen_data == true`).

---

### 5. Remaining unvalidated `Limits` / `settings` / public API bounds

- **Locations:** `src/state.rs:87-104`, `src/server.rs:52, 60-62`, `src/app.rs:365`, `src/settings.rs:195-197`, `src/edge_auth.rs:207-210`
- **Category:** Library API correctness / defensive validation

Review 13 added `Limits::validate()` for `max_sessions`, `max_sessions_per_user`, and `max_failure_keys`. Several other bounds remain unchecked:

1. **`max_connections == 0` deadlocks `serve()` silently** (`src/server.rs:52`): `Semaphore::new(0)` causes `acquire_owned().await` to wait forever without returning an error. `serve()` does not call `limits.validate()`.
2. **Oversized permit counts panic `tokio::sync::Semaphore::new`** (`src/settings.rs:195-197`, `src/server.rs:52`, `src/state.rs:265-266`): `tokio::sync::Semaphore::new(n)` panics when `n > Semaphore::MAX_PERMITS` (`usize::MAX >> 3`, ~2.3e18 on 64-bit). Because TOML integers up to `i64::MAX` (~9.2e18) deserialize into `usize` cleanly, a `config.toml` with e.g. `max_connections = 9000000000000000000` passes `settings::load` and panics at runtime inside `serve()`. The same applies to `Limits::max_upstream_requests` and `Limits::max_login_waiters` for library callers.
3. **`purge_interval == Duration::ZERO` busy-loops SQLite** (`src/app.rs:365`): `spawn_purger` spins continuously acquiring `session_writes` and calling `reload_sessions`.
4. **`max_header_size` bounds are not checked in `Limits::validate()`** (`src/state.rs:70-73`): validated in `settings::load` (`1024..=max_buf_size`), but not for library callers (`max_header_size = 0` rejects every request with 431).
5. **`edge_auth::write_secret_file(path, "")` accepts an empty secret** (`src/edge_auth.rs:207-210`): the CLI always calls `generate_secret()`, so it is unaffected, but a library caller passing an empty or whitespace-only string stores `sha256("")`, making an empty `X-WSB-Edge-Auth:` header pass verification.

**Recommendation:** Validate `max_connections` (`1..=Semaphore::MAX_PERMITS`), `max_upstream_requests <= Semaphore::MAX_PERMITS`, `max_login_waiters <= Semaphore::MAX_PERMITS`, `purge_interval > Duration::ZERO`, and `max_header_size` in `Limits::validate()`, call `limits.validate()` in `server::serve()` (or map its error to `io::Error::new(InvalidInput, ...)`), cap `max_connections` in `settings::load`, and reject empty canonical secrets in `edge_auth::write_secret_file`.

---

### 6. Minor correctness and consistency details

- **Locations:** `src/rate_limit.rs:110`, `src/auth.rs:156-160`, `src/monitor_auth.rs:115-121`; `src/users.rs:540`
- **Category:** Concurrency hygiene / schema validation

1. **`Instant::now()` sampled outside `GlobalBudget` mutex (`src/auth.rs:156-160`, `src/monitor_auth.rs:115-121`):** Both callers evaluate `Instant::now()` before locking `Mutex<GlobalBudget>` and pass it to `reserve(now, ...)`. Under contention, a thread that sampled earlier can acquire the lock after a thread that sampled later, inserting an earlier `Instant` behind a later one in `VecDeque<Instant>` (unlike `rate_limit::reserve_attempt`, which samples `Instant::now()` under the lock). Because `reserve` prunes only from `entries.front()`, an out-of-order front entry slightly skews expiry. Moving `Instant::now()` inside a `reserve_now(max, window)` method (keeping `reserve(now, ...)` for deterministic tests) guarantees monotonic order.
2. **`PRAGMA user_version` skipped if `sessions` exists without `users` (`src/users.rs:540`):** `if !users_info.is_empty() && version != SCHEMA_VERSION` lets `add-user` open a database that has a `sessions` table at an incompatible `user_version` (and no `users` table) and stamp `SCHEMA_VERSION` over it. Checking `(!users_info.is_empty() || !sessions_info.is_empty()) && version != SCHEMA_VERSION` is strictly more consistent with the reject-never-migrate contract.

---

### 7. Atlas filesystem listing omits `src/passphrase_file.rs`

- **Location:** `Notes/atlas/data.mjs:36-57`
- **Category:** Documentation accuracy

The `META.filesystem` tree lists 17 of the 18 top-level entries in `src/`, omitting `passphrase_file.rs` (which implements `parent_dir`, `presence`, `sync_dir`, `write_private_atomic`, `single_line`, `parse_phc`, and `write_monitor_file`). The LOC and test counts (`~13.4k src LOC · 278 tests` vs. 13,350 lines and 278 tests) are currently accurate.

**Recommendation:** Add `passphrase_file.rs` to `META.filesystem` in `Notes/atlas/data.mjs` and rebuild with `bun Notes/atlas/build.mjs` (or `node Notes/atlas/build.mjs`).

---

## Performance & Resource Usage Review

Resource bounds remain comprehensive and well-aligned with the ~64 MiB deployment target:

- **Argon2 memory:** Serialized via `hash_slot` (~12 MiB per active hash, `MAX_STORED_M_COST_KIB` capped at 64 MiB, `login_waiters` capped at 32). `UserStore::lookup` drops its SQLite connection mutex before running Argon2, avoiding DB lock contention during hashing.
- **Connection and buffer memory:** Client connections capped at `max_connections` (100), `max_header_size`/`max_buf_size` at 16 KiB, `upstream_max_buf_size` at 64 KiB, `max_upstream_requests` at 256, idle pool at 32/host (30s TTL). Both client and upstream sockets are wrapped in `StallTimeoutIo`, and `RequestBody`/`IdleTimeoutBody` arm idle timers only while pending so backpressure does not consume idle budgets.
- **Event queue & monitor:** Bounded by both `monitor_queue_len` and `MAX_QUEUE_BYTES` (4 MiB), with truncated event fields and a ~1,000 events/s drain rate due to the 100 ms `PROBE_WAIT` per batch.
- **One minor note:** `phrase_strength_problem` allocates an avoidable `Vec<char>` (Finding 3), and `EventQueue::pending_or_stop` still clones up to `MAX_BATCH` events when woken by `stop = true` even though `serve_monitor` immediately breaks without writing them (`src/monitor/queue.rs:134-139`). Returning `(Vec::new(), 0)` early when `stop.load(Ordering::SeqCst)` is true avoids that wasted work on shutdown.

---

## Error Handling & Logging Review

- Serve-time logs consistently flow through `log_out`/`log_err` with RFC 3339 UTC timestamps, and CLI commands call `set_plain_warnings(true)` so CLI errors/warnings stay untimestamped.
- Repeated operational failures (`ACCEPT_FAILED`, `UPSTREAM_FAILED`, `LOOKUP_FAILED`, `SESSION_SAVE_FAILED`, `SESSION_DELETE_FAILED`, `SESSION_RELOAD_FAILED`, `EXPIRED_DELETE_FAILED`, `CAP_DELETE_FAILED`, `ACCEPT_LOG`, `AUTH_FAIL_LOG`, `SPAWN_FAILED`, `CLIENT_PANICKED`, `VERIFY_FAILED`) are all rate-limited with `LogThrottle`, preventing disk-fill log floods.
- Mutex poisoning is handled uniformly via `LockExt::lock_or_recover` on state whose invariants hold between operations, and `PendingEvent::drop` recovers poisoned mutexes to avoid double-panic aborts.
- The two error-handling gaps found in this pass are Finding 2 (missing-DB directory masked by `.serve-lock` creation error) and Finding 4 (`monitor` CLI returning exit 0 on pre-data EOF).

---

## Test Coverage & Quality

The 278-test suite is strong and exercises real TCP/Unix sockets, real SQLite WAL locking, real PTYs/signals, proxy cancellation, upload/download timeouts, header smuggling, and monitor reconnect redelivery.

The concrete coverage gaps exposed by this review are:

1. **No chunked-`BufRead` or no-trailing-newline tests for `add_users`** — directly responsible for missing Finding 1 (`read_line_capped` panic).
2. **No tests for `serve` with missing DB / missing parent dir verifying `.serve-lock` is not created, or symlinked `users_db` locking** (Finding 2).
3. **No test for `stream_monitor` receiving EOF right after `auth_required` before `daily_counts`** (Finding 4).
4. **No boundary tests for `max_connections = 0`, `max_connections > Semaphore::MAX_PERMITS`, or `purge_interval = Duration::ZERO`** (Finding 5).

---

## Documentation Review

`README.md` is thorough, candid about the threat model, and accurately reflects the implementation, including the review-13 changes (64 MiB Argon2 read bound, per-write monitor probe wait, single-`serve` `.serve-lock`, and `Limits::validate`). The only documentation drift found is the missing `passphrase_file.rs` entry in `Notes/atlas/data.mjs` (Finding 7).

---

## Positive Observations

- Review-13 fixes were cleanly integrated: `MAX_STORED_M_COST_KIB` (64 MiB), unconditional `PROBE_WAIT` before monitor batch acks with a real-TCP regression test, and `Limits::validate()` on `build_router`.
- HTTP request/response hygiene is unusually disciplined: strict `Host` validation against absolute-form URIs, multi-round percent-decoding for `__wsb` namespace reservation (fail-closed past 4 rounds), raw-byte cookie parsing/stripping so obs-text sibling cookies cannot hide session tokens, `Cache-Control: private` rewriting with quoted-string awareness and fail-closed unclosed-quote handling, and complete forwarding-header scrubbing.
- Login cancellation and accounting are carefully engineered: `Reservation` drop guards refund both per-IP and global failure ledgers on non-failure paths, owned `hash_slot` and `session_writes` guards move into `spawn_blocking` closures so cancelled requests cannot release them early, and `PendingEvent` ensures cancelled requests are still reported to the monitor.
- Unix monitor socket creation (`src/monitor/unix.rs`) handles nearly every classic filesystem race (`O_NOFOLLOW | O_DIRECTORY`, inode re-check after `flock`, uid/mode verification, private temp bind + no-clobber `hard_link`, bounded liveness probe, and inode-checked cleanup on drop).
- Interactive TTY passphrase prompting (`src/main.rs`) properly isolates `termios` restoration inside async-signal-safe handlers with `pthread_sigmask` bracketing and `errno` preservation, backed by real-PTY integration tests.
