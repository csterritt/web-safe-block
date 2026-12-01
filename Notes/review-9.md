# Code Review 9

Reviewed the repository at `b060107` (`Cargo.toml`, all files under `src/` and `tests/`, `scripts/linux-build.sh`, `README.md`, `Notes/atlas/SYSTEM.md`, ADRs, and `Notes/review-8-notes.md`). Review 8's fixes significantly hardened the codebase (`config.toml` mode `0600` + exposure warnings, `PendingEvent` / `Reservation` cancellation guards, `MonitorAuth` failure budget, rate-limit ordering, `in_flight_evicted` accounting, module/test splits, and `test_support::TempDir`). This review scrutinizes the updated code — especially the new mechanisms — for bypasses, race conditions, subtle logic bugs, resource issues, test flakes, and documentation drift.

*Verification note:* this environment has no installed Rust toolchain (`rustup toolchain list` reports no toolchains) and no `jj` binary, so `cargo fmt`, `cargo clippy`, and `cargo test` were not executed. Read-only `git log` was used to record the reviewed revision, and `docs.rs` was consulted to verify `hyper 1.12.0`'s `header_read_timeout` behavior on keep-alive connections. All findings below are verified directly against the current source files.

Part 1 lists prioritized findings ordered by severity. Part 2 evaluates the codebase across each of the ten requested review dimensions.

---

## Part 1: Prioritized Findings

### 1. [High] Unauthenticated `POST /__wsb/logout` with any 64-char hex cookie bypasses the Review 8 short-circuit and still contends on `session_writes` / spawns blocking tasks

**Locations:** `src/auth.rs:412-452`, `src/sessions.rs:44-50`.

Review 8 (item 7.3) added `sessions::minted_token_hashes(&headers)` to `logout()` so unauthenticated clients could not serialize behind `session_writes` or churn blocking-pool tasks:

```rust
let hashes = minted_token_hashes(&headers);
if hashes.is_empty() {
    return done(None);
}
let writes = state.session_writes.clone().lock_owned().await;
let st = state.clone();
let gone = tokio::task::spawn_blocking(move || { ... })
```

However, `minted_token_hashes` only checks token *syntax* (64 lowercase hex characters), not membership in `state.sessions`. Any unauthenticated client sending `POST /__wsb/logout` with `Sec-Fetch-Site: same-origin` and `Cookie: wsb_session=0000000000000000000000000000000000000000000000000000000000000000` (or up to ~200 such cookies per 16 KiB request) passes `hashes.is_empty()`, acquires `state.session_writes`, and spawns a blocking task — only to discover inside the closure that `present.is_empty()`.

Because `session_writes` is a single global mutex that serializes every real login (`save_session`), real logout, and the 60s `reload_sessions` (each potentially waiting up to SQLite's 5s busy timeout), an unauthenticated flood of syntactically valid dummy cookies can still stall real logins/reloads and churn blocking-pool threads.

**Recommendation:**

- Before locking `state.session_writes` or calling `spawn_blocking`, check `state.sessions.lock().unwrap()` for whether any hash in `hashes` is currently present. If none match, return `done(None)` immediately.
- This is race-free: every valid session is inserted into `state.sessions` before `Set-Cookie` is ever sent (and loaded at startup before serving), so a legitimate session cookie cannot exist in `users.db` without being in `state.sessions`. Keep the existing re-check inside the `spawn_blocking` closure under `session_writes` to handle concurrent logouts/reloads cleanly.
- Extend `logout_without_token_does_not_block` (`src/auth.rs:788-811`) to test a syntactically valid 64-lowercase-hex non-existent token (e.g., `"0".repeat(64)`) while `session_writes` is held.

---

### 2. [High] `login()` sets provisional `LoginSucceeded` *before* saving the session (false-positive audit events on cancel), and `logout()` has no `EventSlot` guard at all

**Locations:** `src/auth.rs:222-343`, `src/auth.rs:398-475`, `src/app.rs:137-189`.

Review 8 introduced `PendingEvent` / `EventSlot` so cancelled requests still produce accurate audit telemetry. Two gaps remain in `src/auth.rs`:

1. **False-positive `login_succeeded` on cancellation before `save_session` (`src/auth.rs:271-284`):**
   ```rust
   slot.provisional(
       EventKind::LoginSucceeded,
       StatusCode::SEE_OTHER.as_u16(),
       Some(user.name.clone()),
   );
   let writes = state.session_writes.clone().lock_owned().await;
   ...
   let saved = tokio::task::spawn_blocking(move || { ... })
   ```
   `slot.provisional(LoginSucceeded, 303, Some(user.name))` is called *before* `state.session_writes.clone().lock_owned().await`. If the client disconnects while waiting for `session_writes` (e.g., behind a 60s session reload or another login's DB write), the future is cancelled before `save_session` ever runs: no session is written to SQLite or inserted into `state.sessions`, no stdout `"logged in"` line is printed, and no cookie is issued — yet `PendingEvent::drop` emits `kind: "login_succeeded", status: 303, user: "alice"` to the monitor and increments `daily_counts.login_succeeded`.
   - Contrast with `LoginFailed` (`src/auth.rs:228-237`), which is correctly decided *inside* the `lookup` blocking closure right when the outcome is finalized.
   - Similarly, if `lookup` or `save_session` returns `Err(e)` after the client has disconnected, `LOOKUP_FAILED.log(...)` (`src/auth.rs:248`) and `SESSION_SAVE_FAILED.log(...)` (`src/auth.rs:336`) are skipped because logging lives after `.await`, and a cancelled `lookup` error reports `Other / 499` instead of `LoginError / 500`.
2. **`logout()` does not use `EventSlot` (`src/auth.rs:398-475`):**
   `logout()` does not accept `slot: Option<Extension<EventSlot>>` or move `hold` into its `spawn_blocking` closure. If a client disconnects while `delete_sessions` is running on the blocking pool:
   - On DB success: the session is durably revoked in `users.db` and removed from `state.sessions`, but the monitor records `kind: "other", status: 499, user: None` instead of `logout` with the user name.
   - On DB failure: the session remains live, but `SESSION_DELETE_FAILED.log(...)` never runs and the monitor records `Other / 499` instead of `LogoutError / 500` (suppressing `daily_counts.logout_error`).

**Recommendation:**

- Remove the premature `slot.provisional(LoginSucceeded, ...)` at `src/auth.rs:271-275`; instead, set `p.set(EventKind::LoginSucceeded, StatusCode::SEE_OTHER.as_u16(), Some(user_name.clone()))` inside the `Ok(())` arm of `save_session`'s blocking closure (right alongside the `sessions.insert`, `writeln!`, and `drop(reservation)`).
- Log `LOOKUP_FAILED` / `SESSION_SAVE_FAILED` and set `p.set(EventKind::LoginError, 500, None)` inside the `Err(e)` arms of the `lookup` and `save_session` blocking closures (leaving `JoinError` handling after `.await`).
- Pass `slot: Option<Extension<EventSlot>>` into `logout()`, move `hold` into `logout`'s blocking closure, and set `Logout / 303` or `LogoutError / 500` (plus `SESSION_DELETE_FAILED.log`) inside the closure once `delete_sessions` resolves.
- Add unit tests for (a) cancelling `login()` while parked on `session_writes.lock_owned().await` (must report `Other / 499`, not `LoginSucceeded`), and (b) cancelling `logout()` mid-delete (must report `Logout` / `LogoutError` accurately).

---

### 3. [Medium] `RequestBody` and `IdleTimeoutBody` run their idle timers during backpressure instead of only while pending, and `RequestBody` fails to set `done = true` on inner errors

**Locations:** `src/proxy.rs:220-289`, `src/proxy.rs:320-395` (compare `src/server.rs:147-171`).

Two bugs in the HTTP body wrappers in `src/proxy.rs`:

1. **Backpressure triggers false idle timeouts:** Both `RequestBody` (`src/proxy.rs:225, 273-274`) and `IdleTimeoutBody` (`src/proxy.rs:332, 380-381`) maintain an always-armed `Pin<Box<tokio::time::Sleep>>` that is reset to `now + self.idle` on each `Poll::Ready` frame. Consequently, the timer ticks even when hyper is *not* polling `poll_frame` due to backpressure from the opposite side:
   - In `RequestBody`: suppose a client is uploading smoothly, hyper reads chunk 1 at `t = 0` (`sleep` set to `t = 60s`), and then the upstream reads slowly / stalls its receive buffer for 61s (e.g., after sending early response headers or with a longer response timeout). At `t = 61s`, hyper resumes polling `RequestBody`. If `inner.poll_frame` returns `Poll::Pending` for even 1 millisecond while the next TCP segment is in flight, `self.sleep.poll(cx)` is already expired and immediately kills the upload with `TimedOut("client upload idle timeout")`. This directly contradicts `Notes/review-8-notes.md` ("The timer runs only while the client has nothing to send, so a slow upstream does not trip it").
   - In `IdleTimeoutBody`: if a slow client takes 55s to drain a chunk (within `client_write_stall_timeout = 60s`), the upstream then gets only 5s — not 60s — to yield the next chunk before `IdleTimeoutBody` aborts the stream with `"upstream body idle timeout"`.
   - Compare `StallTimeoutIo::poll_write_op` (`src/server.rs:147-171`), which handles this properly with `sleep: Option<Pin<Box<Sleep>>>`: clearing `sleep = None` on `Poll::Ready` and arming `Some(Box::pin(sleep(idle)))` only on the first `Poll::Pending`.
2. **`RequestBody` omits `self.done = true` on inner error (`src/proxy.rs:277`):**
   ```rust
   Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(io::Error::other(e)))),
   ```
   Review 8 (item 9.5b) fixed `IdleTimeoutBody` (`src/proxy.rs:375-378`) to set `self.done = true` on `Poll::Ready(Some(Err(e)))`, but missed `RequestBody`. If a caller polls `RequestBody` again after an error frame, it re-polls the already-errored inner body rather than returning `Poll::Ready(None)`.

**Recommendation:**

- Change `sleep` in both `RequestBody` and `IdleTimeoutBody` to `Option<Pin<Box<tokio::time::Sleep>>>`, disarming it (`self.sleep = None`) on every `Poll::Ready` and arming it (`get_or_insert_with`) only on `Poll::Pending` (matching `StallTimeoutIo`).
- Set `self.done = true` in `RequestBody::poll_frame`'s `Poll::Ready(Some(Err(e)))` arm.
- Add unit tests verifying (a) a pause longer than `idle` *between* polls followed by a brief `Pending` does not immediately time out, and (b) `RequestBody` returns `None` forever after an inner error frame.

---

### 4. [Medium] `bind_unix_monitor` retry loop aborts with `ENOENT` when racing a concurrent teardown of `lockdir`

**Locations:** `src/monitor/unix.rs:33-45`, `src/monitor/unix.rs:63-111`, `src/monitor/unix.rs:203-207`.

`bind_unix_monitor` wraps its `lockdir` creation and `flock` in a retry loop (`tries` up to 3) specifically to recover if another process removes `lockdir` right before we acquire `flock`:

```rust
let f = std::fs::File::open(&lockdir)?;
match f.try_lock() {
    Ok(()) => {
        if f.metadata()?.ino() == std::fs::symlink_metadata(&lockdir)?.ino() {
            ...
            break f;
        }
        tries += 1;
```

However, line 86 uses `?` on `std::fs::symlink_metadata(&lockdir)?`. Consider a restart or concurrent failing bind:

1. Process A holds `flock` on `lockdir`, then unlinks `lockdir` (`UnixMonitorGuard::drop` at line 42, or the error path at line 205) and closes `_lock` (releasing `flock`).
2. Process B opened `lockdir` at line 79 just before Process A unlinked it, then calls `try_lock()` at line 80 right after Process A releases `flock` — succeeding on the now-unlinked directory.
3. Process B reaches line 86: `std::fs::symlink_metadata(&lockdir)?` returns `Err(NotFound)` because `lockdir` was unlinked, immediately aborting `bind_unix_monitor` with `No such file or directory` instead of retrying the loop to recreate `lockdir`.

Additionally, line 86 compares only `.ino()` rather than `(dev, ino)` (compare `UnixMonitorGuard::drop` at lines 37-38, which checks both).

**Recommendation:**

- Match on `std::fs::symlink_metadata(&lockdir)`: treat `Ok(md)` with `(f_md.dev(), f_md.ino()) == (md.dev(), md.ino())` as success, treat `Ok(_)` mismatch or `Err(e) if e.kind() == ErrorKind::NotFound` as a race and continue the retry loop (up to `tries`), and propagate other I/O errors.
- Also treat `ErrorKind::NotFound` on `symlink_metadata(&lockdir)` at line 70 and `File::open(&lockdir)` at line 79 as retryable within the same bounded loop, since `lockdir` can vanish between `AlreadyExists` (line 68) and `open` (line 79) during a fast restart.

---

### 5. [Medium] Root causes of both flaky tests: `refuse()` writes before counting `monitor_auth_failed`, and CLI test helpers panic on `BrokenPipe`

**Locations:** `src/monitor/conn.rs:193-205, 557, 696-714`, `src/monitor/unix.rs:517-555`, `tests/common/mod.rs:440-479`, `tests/cli.rs:298-308`.

`Notes/review-8-notes.md` noted that `non_utf8_phrase_fails_and_counts` and `cli_dangling_symlink_users_db` each failed once during development. Both have concrete, deterministic race bugs:

1. **Production and test ordering bug in `refuse()` (`src/monitor/conn.rs:193-205`):**
   ```rust
   fn refuse(...) -> io::Result<bool> {
       thread::sleep(auth.fail_delay);
       let _ = stream.set_nonblocking(true);
       let _ = stream.write_all(msg);
       events.monitor_auth_failed();
       AUTH_FAIL_LOG.log("web-safe-block: monitor authentication failed");
       Ok(false)
   }
   ```
   `write_all(msg)` sends `{"error":"authentication failed"}\n` *before* `events.monitor_auth_failed()` increments the counter. As soon as the client reads the error line, it can observe stale `daily_counts` (`monitor_auth_failed == 0`) before the server thread executes line 202. That is why `non_utf8_phrase_fails_and_counts` (`src/monitor/conn.rs:706-713`) and `unix_monitor_enforces_passphrase` (`src/monitor/unix.rs:545-552`) race (and why `wrong_phrase_is_counted_and_closed` at line 557 needed a `sleep(100ms)` workaround). In production, an operator or monitor reconnecting immediately after a failed attempt can also miss the increment in its opening `daily_counts`.
2. **`BrokenPipe` race in `run_add_user` and `run_set_monitor_passphrase` (`tests/common/mod.rs:449-454, 472-477`):**
   Both helpers do `child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();`. When the child exits before reading stdin — such as `cli_dangling_symlink_users_db`, where `users::open_for_add` fails immediately before `add_users` touches stdin — the child closes its stdin pipe first, causing `write_all` in the test process to fail with `ErrorKind::BrokenPipe` and panic at `.unwrap()`.

**Recommendation:**

- Move `events.monitor_auth_failed();` (and `AUTH_FAIL_LOG.log(...)`) *before* `stream.write_all(msg)` in `refuse()`. Then remove the `sleep(100ms)` workaround in `wrong_phrase_is_counted_and_closed`.
- In `run_add_user` and `run_set_monitor_passphrase`, allow `ErrorKind::BrokenPipe` from `write_all` (propagating any other I/O error) so early child exits never panic the test harness.

---

### 6. [Medium] `sanitize_next` runs `is_reserved_path` on the entire `path?query#fragment`, allowing `/__wsb?x=1` through and rejecting valid deeply-encoded queries

**Locations:** `src/util.rs:126-138`, `src/proxy.rs:51-60`, `src/auth.rs:106`.

`sanitize_next` validates `next` with:

```rust
let ok = next.len() <= 2048
    && next.starts_with('/')
    && !next.starts_with("//")
    && !next.starts_with("/\\")
    && !is_reserved_path(next)
    && next.bytes().all(|b| b.is_ascii_graphic());
```

`is_reserved_path` splits only on `/` and `\` and checks `seg.eq_ignore_ascii_case(b"__wsb")`. Passing the whole `next` string (including `?query` and `#fragment`) causes two bugs:

1. **Reserved-path bypass in redirects:** `/__wsb?x=1`, `/a/__wsb?x=1`, `/%5f%5fwsb?x=1`, and `/__wsb#frag` split into segments like `["", "__wsb?x=1"]`. Because `"__wsb?x=1"` does not equal `"__wsb"`, `is_reserved_path` returns `false` and `sanitize_next` accepts the URL — redirecting a logged-in user straight to a reserved 404 path.
2. **False rejections on legitimate query strings:** A normal app URL such as `/search?ref=/__wsb` or `/callback?return=https%2525253A%2525252F%2525252F...` (4+ `%25` encoding layers inside a query parameter) trips `is_reserved_path` and silently discards the user's `next` target to `/`.

**Recommendation:**

- Strip any query and fragment before calling `is_reserved_path`:
  ```rust
  let path = next.split(['?', '#']).next().unwrap_or(next);
  ```
  and check `!is_reserved_path(path)`.
- Add unit tests in `src/util.rs` for `sanitize_next("/__wsb?x=1") == "/"`, `sanitize_next("/a/__wsb#frag") == "/"`, `sanitize_next("/%5f%5fwsb?a=1") == "/"`, and `sanitize_next("/page?q=%25252525") == "/page?q=%25252525"`.

---

### 7. [Medium] `commit_users` increments `*added` *before* `tx.commit()`, misreporting rolled-back users as added on a DB error

**Locations:** `src/users.rs:594-610`, `src/users.rs:723-752`.

In `commit_users`:

```rust
let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
for p in pending {
    let changed = tx.execute(...)?;
    if changed == 0 {
        let _ = writeln!(err, "line {}: skipped: user '{}' already exists", p.line_no, p.name);
        *skipped += 1;
    } else {
        *added += 1;
    }
}
tx.commit()
```

If an `INSERT` fails partway through a 64-user batch or `tx.commit()` fails (e.g., `SQLITE_FULL`, `SQLITE_IOERR`, or `SQLITE_BUSY`), `tx` drops and rolls back the entire batch. Because `*added` was already incremented during the loop, `add_users_chunked` (`src/users.rs:604-606`) prints `"added {added} user(s) before the error"` with an inflated count that includes users who were never committed (and already printed conflict messages for rows whose transaction rolled back).

**Recommendation:**

- Accumulate `batch_added` and conflict messages locally during the `for p in pending` loop, call `tx.commit()?`, and only after commit succeeds flush the messages and update `*added` and `*skipped`.
- Add a unit test simulating a failure mid-batch (e.g., via a SQLite trigger `RAISE(ABORT, ...)` on a specific user name) verifying the reported `"added N user(s) before the error"` matches the actual committed row count.

---

### 8. [Low] Assorted hardening, memory-hygiene, and edge-case issues

1. **`login_waiters` check runs after `global_failures` and `failures` mutations (`src/auth.rs:131-211`):** When >32 logins arrive concurrently and attempts 33+ are rejected with `503 LoginBusy`, each rejected request first reserves a `global_failures` slot (potentially flipping `NewlyExhausted` and logging a false exhaustion warning) and inserts into `state.failures` (running O(N) pruning and permanently evicting a victim if `failures` is at `max_failure_keys`), only to refund its own entry immediately on 503. Acquiring `login_waiters.try_acquire_owned()` right after `attempt_allowed` — before mutating `global_failures` or `failures` — keeps 503 floods from touching either failure ledger.
2. **Buffer reallocation of secret bytes in `read_auth_line` (`src/monitor/conn.rs:159, 178-183`):** `read_auth_line` pre-allocates `Zeroizing::new(Vec::with_capacity(MONITOR_MAX_AUTH_LINE + 1))` (1025 bytes) specifically to avoid reallocating secret bytes into unzeroized heap memory, but pushes the 1026th byte *before* checking `if line.len() > MONITOR_MAX_AUTH_LINE + 1`. An over-long line triggers a reallocation that leaves a 1025-byte unzeroized copy on the heap. Check `if line.len() > MONITOR_MAX_AUTH_LINE` (or allocate `MONITOR_MAX_AUTH_LINE + 2` and check before `push`) before pushing. (Note also that `users.rs:664` `words.collect::<String>()` and `users.rs:68-73` `normalize_phrase` grow plain `String`s before wrapping in `Zeroizing`, though those are short-lived CLI/hashing paths.)
3. **Expression columns dropped in `unique_indexes` (`src/users.rs:210-224`):** `PRAGMA index_xinfo` returns `NULL` in column 2 for expression index keys (e.g. `CREATE UNIQUE INDEX i ON users(user_name COLLATE NOCASE, lower(salt))`). `.filter_map(|(name, coll, _)| name.map(|n| (n, coll)))` silently strips `None` entries, collapsing a 2-column composite unique index into a 1-element `Vec` that falsely passes `cols.len() == 1`. Keep `Vec<(Option<String>, String)>` so `cols.len()` reflects all key columns.
4. **`unwrap()` inside `PendingEvent::drop` (`src/app.rs:152-156`):** `self.ev.get_mut().unwrap()` will abort the process if a mutex is ever poisoned during stack unwinding. Prefer `self.ev.get_mut().unwrap_or_else(|e| e.into_inner())` inside `Drop` implementations.
5. **`EINTR` not retried in `add-user` line reading (`src/users.rs:552-592`):** Unlike `read_stdin_line` (`src/main.rs:167`) and `read_auth_line` (`src/monitor/conn.rs:185`), `read_line_capped` and `discard_line` call `input.fill_buf()?` without retrying `ErrorKind::Interrupted`. On Unix, a signal delivered during `add-user` can terminate reading early with `unreadable: interrupted`.
6. **Monitor thread spawn failures silently dropped and per-byte `setsockopt` in `read_auth_line` (`src/monitor/conn.rs:77-79, 103-105, 165-169`):** If `thread::Builder::spawn` fails under low memory (the target box has ~67 MiB free), the connection is dropped without any throttled stderr log. Also, `read_auth_line` calls `stream.set_read_timeout(Some(remain))` before every single 1-byte `read()` (~2,048 syscalls for a 1024-byte phrase); minor given `MONITOR_MAX_PENDING_AUTH = 4`, but avoidable by only updating the timeout when `remain` changes meaningfully (e.g., per 100ms) or buffering reads (since `serve_monitor` discards all client input anyway).
7. **Non-canonical loopback check in `MonitorAddr` and `serve` warnings (`src/monitor/mod.rs:105, 222`, `src/main.rs:228, 234`):** Unlike `edge_trusted` (`src/util.rs:355`), these check `ip().is_loopback()` without `.to_canonical()`, so `[::ffff:127.0.0.1]:port` is treated as non-loopback (fails closed for `monitor_addr` and emits an extra warning for `listen_addr` — harmless, just mildly inconsistent).

---

### 9. [Low] Test hygiene regressions and targeted coverage gaps

**Locations:** `src/users.rs:1726-1744`, `src/monitor/unix.rs:276-286`, `tests/cli.rs`, `tests/monitor.rs`, `tests/sessions.rs`, `tests/common/mod.rs:337-357`.

1. **Temp-directory leaks still present in unit and CLI tests:**
   - `src/users.rs:1727` (`lookup_reports_db_errors`) creates `/tmp/wsb-users-err-<pid>` directly and never removes it, leaking a directory on every `cargo test` run.
   - `src/monitor/unix.rs:276-286` (`sock()`) builds raw temp paths instead of using `crate::test_support::TempDir`, leaking `/tmp/wsb-mon-*` whenever a test fails.
   - `tests/cli.rs` (lines 38, 68, 356) still uses bare `temp_dir()` in three tests (leaks on assertion failure), while nine tests across `tests/cli.rs`, `tests/monitor.rs`, and `tests/sessions.rs` call redundant `std::fs::remove_dir_all(&dir).unwrap()` on `config_dir()` even though `config_dir()` already returns a self-cleaning `TempDir`.
2. **500 ms idle penalty per `MonitorClient::connect` (`tests/common/mod.rs:337-357`):** When no events are queued, `MonitorClient::connect` always waits out its 500 ms read timeout probing for a second `daily_counts` line (even when the server just started and can only ever emit one day). Minor, but adds noticeable wall time across the monitor test suite.
3. **Specific coverage gaps:**
   - No unit test verifying `Settings`'s hand-written `Debug` implementation (`src/settings.rs:114-140`) actually redacts `edge_secret` (`assert!(!format!("{s:?}").contains(&secret))`).
   - No unit tests for `main.rs::read_stdin_line` (`src/main.rs:154-183`) covering the 1024-byte LF/CRLF boundary, 1025-byte rejection, empty input, and non-UTF-8 input.
   - No tests covering Findings 1, 2, 3, 6, or 7 (fake-hex logout under held `session_writes`, cancelled login before `session_writes`, cancelled logout mid-delete, body idle timers under backpressure / `RequestBody` post-error polling, `sanitize_next` with query/fragment on `/__wsb`, or mid-batch rollback count in `commit_users`).

---

### 10. [Low] Documentation, comment, and error-message drift

1. **Misplaced doc comments attached to `static LogThrottle` instead of functions:**
   - `src/app.rs:191-194`: `/// Push one event per request, using the Outcome the handler attached.` is attached to `static SESSION_RELOAD_FAILED` instead of `async fn record_event`.
   - `src/sessions.rs:148-155`: the multi-line doc comment for `reload_sessions` is attached to `static EXPIRED_DELETE_FAILED` instead of `pub(crate) fn reload_sessions`.
2. **Stale inline comments:**
   - `src/rate_limit.rs:135-136`: says `unlike refund_attempt, this is not "the newest entry"`, which is false since Review 8 updated `refund_attempt` to match by exact `Instant`.
   - `src/util.rs:141-142`: references `tests/proxy.rs sha256_hex`, which moved to `tests/common/mod.rs`.
   - `src/monitor/mod.rs:67-76`: doc comments on `EventKind::Forbidden`, `EventKind::Upgrade`, and `EventKind::Reserved` are narrower than current behavior (omitting `edge_secret` 403, `CONNECT` 501, and multi-round/any-position `__wsb` segments).
3. **Misleading error messages on dangling symlinks:**
   - `src/monitor_auth.rs:176`: still says `"refusing to write through it"`, contradicting the Review 8 comment directly above (lines 170-173) noting `rename(2)` replaces the symlink rather than writing through it.
   - `src/users.rs:428`: says `"refusing to create the database through it"` even for read-only `list-users` or `remove-user` / `serve`.
4. **README / Atlas minor glitches:**
   - `README.md:130-131`: list indentation nests `login_failed`..`forbidden` as a sub-bullet of `login_page` rather than sibling `kind` entries.
   - `README.md:77` vs `84`: the 64-user batching / partial-commit note is repeated verbatim in two adjacent paragraphs.
   - `README.md:116`: states throttled monitor refusals skip checking, but omits that they still wait the 1s `fail_delay` and increment `monitor_auth_failed` (and that EOF/non-UTF-8 also spend a failure slot).
   - `Notes/atlas/SYSTEM.md:266`: Q · Event queue prose lists all daily counters except `login_throttled`.
5. **Redundant PRAGMA calls in `users::open` (`src/users.rs:156-163, 255-284, 463-473`):** `stale_schema` and `schema_problem` query `PRAGMA table_info` up to 5 times per open (`table_columns` + `table_info` inside the loop + `table_info` again for both tables). Merging `stale_schema` into `schema_problem` (or reusing the fetched `table_info` slices) removes the duplicate work and keeps schema checks in one place.

---

## Part 2: Evaluation Across Review Dimensions

1. **Code quality problems:** Overall code quality is high — the Review 8 split of `src/monitor/` (`mod`, `queue`, `daily`, `unix`, `conn`) and `tests/` (`cli`, `login`, `monitor`, `proxy`, `sessions`, `common`) made the codebase noticeably easier to navigate and reason about. Remaining quality issues are localized: redundant `PRAGMA table_info` queries in `src/users.rs`, misplaced doc comments in `src/app.rs` and `src/sessions.rs`, and minor duplication between `read_stdin_line` (`src/main.rs`), `read_auth_line` (`src/monitor/conn.rs`), and `read_line_capped` (`src/users.rs`), which led to subtle boundary/reallocation/EINTR divergences (Finding 8.2, 8.5).
2. **Best practice violations:** `PendingEvent::drop` unwrapping a `Mutex` inside `Drop` risks process abort on double-panic (Finding 8.4). `read_auth_line` reallocating a `Zeroizing<Vec<u8>>` defeats its own pre-allocation intent (Finding 8.2). `StallTimeoutIo` demonstrates the right pattern for idle timers in Tokio, whereas `RequestBody` and `IdleTimeoutBody` use an always-ticking `Sleep` that conflates opposite-side backpressure with local idleness (Finding 3).
3. **General mistakes:** Setting `slot.provisional(LoginSucceeded, ...)` before `session_writes.lock_owned().await` (Finding 2), mutating `*added` before `tx.commit()` (Finding 7), writing the monitor auth failure line before incrementing `monitor_auth_failed` (Finding 5), omitting `self.done = true` on `RequestBody` inner errors (Finding 3), and letting `?` break out of `bind_unix_monitor`'s `NotFound` retry loop (Finding 4).
4. **Logic correctness and edge case handling:** Core HTTP framing, cookie parsing (including `obs-text` bytes), `Host` validation, `Cache-Control` unclosed-quote rejection, `EventQueue` `in_flight_evicted` accounting, and `DailyCounts` clock-jump handling are well thought out. The main edge-case bugs are `sanitize_next` failing to strip `?query`/`#fragment` before `is_reserved_path` (Finding 6), `unique_indexes` dropping expression columns (Finding 8.3), `bind_unix_monitor` aborting on `NotFound` mid-retry (Finding 4), and `RequestBody`/`IdleTimeoutBody` timer semantics under backpressure (Finding 3).
5. **Security vulnerabilities and data validation:** No authentication bypass or remote code execution vulnerabilities were found; the primary security invariants (`edge_secret` constant-time check before `validate_host`, fail-closed CSRF check, Argon2id per-user salting + dummy-salt lookup, `GlobalBudget` anti-spray cap, `0600` config/db/passphrase/socket creation, header scrubbing, trailer stripping) are solid. The two highest-impact security/DoS findings are the trivial fake-64-hex bypass of the unauthenticated `logout` `session_writes` short-circuit (Finding 1) and the false-positive `login_succeeded` / missing `logout`/`logout_error` audit telemetry on mid-flight cancellation (Finding 2), plus `LoginBusy` floods churning `failures` / `global_failures` (Finding 8.1).
6. **Performance implications and resource usage:** Memory bounds are well-designed for a ~67 MiB RAM server (single Argon2 slot, 10k session/failure caps, 4 MiB queue cap, `max_connections` / `max_buf_size` / `upstream_max_buf_size` / `header_read_timeout`, which in Hyper 1.12.0 also reaps idle keep-alive connections). Minor resource notes: unauthenticated fake-hex `logout` requests still allocate blocking-pool tasks and contend on `session_writes` (Finding 1); 503 `LoginBusy` bursts can still trigger O(10,000) scans on `state.failures` when full (Finding 8.1); `read_auth_line` issues `setsockopt` per byte (Finding 8.6).
7. **Code style and maintainability standards:** Clean, idiomatic Rust 2024 with clear module boundaries, minimal dependencies, and restrained error handling. The `Reservation` drop guard in `src/auth.rs` is much cleaner than the manual refund calls it replaced. Cleaning up the misplaced doc comments, stale comments, and redundant `PRAGMA` calls (Finding 10) will keep maintainability high.
8. **Error handling and logging:** Good use of `LogThrottle` across DB, accept, upstream, and auth-error paths, and `writeln!(stdout, ...)` avoids broken-pipe panics on login. Gaps: DB error logs in `login` and `logout` are bypassed when the client disconnects before `.await` returns (Finding 2), `spawn_monitor` silently swallows worker thread spawn failures (Finding 8.6), and `commit_users` misreports added counts on transaction rollback (Finding 7).
9. **Test coverage and quality:** Strong suite (~209 tests) covering real TCP/Unix sockets, raw HTTP framing, trailers, timeouts, permissions, and CLI flows. Finding 5 explains both flaky tests observed in Review 8 (`refuse()` write/counter ordering and `BrokenPipe` on early CLI exit). Remaining test gaps are listed in Finding 9 (`lookup_reports_db_errors` temp-dir leak, `unix.rs` `sock()` non-RAII cleanup, missing `Settings::Debug` and `read_stdin_line` tests, and regression tests for Findings 1–7).
10. **Documentation and comments:** `README.md`, `Notes/atlas/SYSTEM.md`, and ADRs are unusually thorough and closely aligned with the implementation. Only small drifts remain (Finding 10: two misplaced doc comments, a few stale comments in `rate_limit.rs`/`util.rs`/`monitor/mod.rs`, two dangling-symlink messages, and minor `README.md`/`SYSTEM.md` formatting/omission nits).
