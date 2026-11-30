# Code Review 8

Reviewed the repository at `395a178` (`Cargo.toml`, `src/`, `tests/proxy.rs`, `scripts/`, `README.md`, `Notes/atlas/SYSTEM.md`, ADRs, and `Notes/review-7-notes.md`). Review 7 landed major improvements — `edge_secret`, `GlobalBudget`, `MonitorAuth`, `upstream_max_buf_size`, trailer stripping, early-reply upload cancellation, multi-round reserved-path decoding, structural SQLite schema validation, and chunked `add-user`. This review evaluates the resulting codebase skeptically for bugs introduced by those changes, remaining security/logic gaps, and engineering quality.

*Verification note:* this environment has no installed Rust toolchain (`rustup toolchain list` reports no toolchains) and no `jj` binary, so `cargo fmt`, `cargo clippy`, and `cargo test` were not executed. Read-only `git log` was used only to record the reviewed revision. All findings below are verified directly against the current source files.

Part 1 lists prioritized findings ordered by severity. Part 2 evaluates the codebase across each of the ten requested review dimensions.

---

## Part 1: Prioritized Findings

### 1. [High] `config.toml` now holds `edge_secret`, but `write-config` creates it with the default umask (typically `0644`) and `settings::load` never warns on exposed permissions

**Locations:** `src/settings.rs:73-97, 123-221`, `src/state.rs:129`, `README.md:171-174`.

Review 7 introduced `edge_secret` specifically so the untrusted local application — running as a separate OS user — cannot connect to loopback and forge `CF-Connecting-IP`. Unlike `users.db` (`src/users.rs:307-319, 354-372`) and `monitor-passphrase` (`src/monitor_auth.rs:52, 144`), `config.toml` has neither private creation nor exposure checks:

1. `settings::write_default` (`src/settings.rs:208-221`) opens the file with plain `OpenOptions::new().write(true).create_new(true)` and sets no Unix mode (`0600`). Under a standard `022` umask, `config.toml` is created `0644` (world-readable).
2. `settings::load` (`src/settings.rs:123-205`) never checks the mode of `config.toml`, even when `edge_secret` is non-empty. An operator who follows `README.md` (`write-config`, edit `edge_secret`, run `serve`) gets zero warning that `config.toml` is readable by the `app` user.
3. If the untrusted `app` user reads `0644` `config.toml`, it learns `edge_secret` and can forge `X-WSB-Edge-Auth` and arbitrary `CF-Connecting-IP` values, completely defeating the `edge_secret` boundary.
4. Additionally, both `RawSettings` (`src/settings.rs:73`) and `Settings` (`src/settings.rs:91`) derive `Debug` directly, which prints `edge_secret` in plaintext if ever formatted with `{:?}` (contrast with `MonitorAuth`'s custom `Debug` redaction at `src/monitor_auth.rs:88-97`), and `edge_secret` is stored as plain `String` rather than `Zeroizing<String>`.

**Recommendation:**

- Create `config.toml` with mode `0600` on Unix in `settings::write_default`.
- Check `config.toml`'s permissions in `settings::load` (at minimum whenever `!raw.edge_secret.is_empty()`, and preferably always since the README advises `0600` for it) and emit the same `accessible to other users; run: chmod 600 ...` warning used for `users.db` and `monitor-passphrase`.
- Implement custom `Debug` for `Settings` (and remove `Debug` or redact `edge_secret` on `RawSettings`) so `edge_secret` cannot leak into logs or panic messages, and consider wrapping `edge_secret` in `Zeroizing<String>`.
- Add a Unix integration test verifying `write-config` creates `0600` under a permissive umask and `serve` warns when `config.toml` is `0644` with `edge_secret` set.

---

### 2. [High] Cancelling a request mid-flight suppresses monitor events and `daily_counts`, and leaves login side effects inconsistent

**Locations:** `src/app.rs:135-190`, `src/auth.rs:147-259`.

`record_event` pushes to `EventQueue` (which also updates `DailyCounts`) only *after* `next.run(req).await` returns (`src/app.rs:163-189`). In Hyper HTTP/1, when a client drops the TCP connection while the server is still working on the response future, Hyper cancels (drops) the request future.

This creates two concrete problems on `POST /__wsb/login`:

1. **Silent online guessing (observability bypass):** On a wrong phrase, `login()` finishes Argon2 (~16 ms) and then awaits `tokio::time::sleep(state.config.fail_delay)` for 1 full second (`src/auth.rs:171`). On a correct phrase, `login()` responds immediately (~16–20 ms) with `303`. An attacker who sets a ~200 ms client read timeout sees every success immediately and disconnects during the 1 s `fail_delay` on every failure. Because the future is cancelled inside `sleep()`, `record_event` never runs:
   - Zero `login_failed` events reach the monitor stream.
   - `daily_counts.login_failed` stays `0`.
   - Staying just under the per-IP and global caps (e.g., 99 failures per 15 min across rotating IPs, ~9,500 guesses/day), the attacker's brute-force campaign produces no `login_failed`, `rate_limited`, or `login_throttled` telemetry at all.
2. **Inconsistent state on disconnect during `save_session` or `hash_slot` wait:**
   - During `save_session` (`src/auth.rs:196-225`), the blocking closure owns `session_writes` and still commits the new session (and evicts an older one) even if the request future is cancelled. When the future drops at `.await`, `println!("web-safe-block: user '...' logged in")`, `refund_attempt`, `global_failures.refund`, and `record_event` (`login_succeeded`) are all skipped — a live session was created (and another evicted) with no stdout log, no monitor event, and a permanently burned failure-budget slot.
   - If a valid login disconnects while queued on `hash_slot.lock_owned().await` (`src/auth.rs:148`), neither `refund_attempt` nor `global_failures.refund` runs, and `form.phrase` (not yet wrapped in `Zeroizing` until line 150!) is dropped unzeroized.

The same drop-on-cancel behavior also makes aborted proxied requests (client disconnects before upstream response headers arrive) invisible to the monitor.

**Recommendation:**

- Use a `Drop` guard in `record_event` (recording a default or handler-updated `Outcome` if the future is dropped before completion), or record security-critical outcomes (`login_failed`, `login_succeeded`) before `fail_delay` / inside the `save_session` completion path so a client disconnect cannot erase audit telemetry.
- Even better, push the `login_failed` event (or mark a shared outcome cell) *before* sleeping `fail_delay`.
- Inside `save_session`'s blocking closure, also run the `println!` and budget refunds (or attach a cleanup guard) so committed sessions are always logged and refunded even if the client dropped the socket right as SQLite committed.
- Wrap `form.phrase` in `Zeroizing::new(form.phrase)` at the very start of `login()` so early returns (403, 429, 503) and cancellations always wipe it.

---

### 3. [Medium] TCP monitor authentication has no rate limit and shares `Config::hash_slot`, enabling ~345k guesses/day and public-login Argon2 contention

**Locations:** `src/monitor.rs:44, 880-899, 969-1011`, `src/monitor_auth.rs:29-38, 82-85`.

Review 7 rightly added a global login failure budget (`100` failures / 15 min ≈ `9,600`/day) and required a pass phrase for TCP monitors. However, the TCP monitor auth path has **no rate limit or global failure budget** — only `MONITOR_MAX_PENDING_AUTH = 4` and a 1-second `fail_delay`:

- An untrusted local process (e.g., the protected app) can keep 4 connections continuously guessing against `127.0.0.1:8081`: ~4 guesses/sec ≈ **~345,600 guesses/day** (36× the login global budget), indefinitely, with zero throttling or backoff.
- Worse, `MonitorAuth::verify` (`src/monitor_auth.rs:82-85`) acquires the **same `Config::hash_slot`** via `blocking_lock()`. Continuous failed guesses from 4 monitor threads compete directly with public user logins for the single Argon2 slot (and on a small VPS where each Argon2id hash takes 100–250 ms, 4 monitor threads can keep `hash_slot` saturated and burn CPU indefinitely).
- Two smaller protocol issues in `authenticate()` (`src/monitor.rs:974-1004`):
  - `stream.write_all(AUTH_REQUIRED_MESSAGE)?` runs before any write timeout is set on `stream` (a peer with a stalled/zero receive window on a non-TCP or constrained socket could hold a pending-auth slot indefinitely).
  - After `authenticate()` succeeds, `stream`'s `read_timeout` is left set to whatever small `remain` duration was left from the 15 s deadline rather than being reset to `None`.

**Recommendation:**

- Add a dedicated failure budget (e.g., reusing `GlobalBudget`, such as 10–20 failures per 15 minutes) to `MonitorAuth` / `authenticate()`, refusing further attempts immediately without touching `hash_slot` once exhausted.
- Set a short write timeout on `stream` before writing `AUTH_REQUIRED_MESSAGE`, and reset `stream.set_read_timeout(None)` once authentication succeeds.
- Re-emphasize in the startup message (not just README) that a `unix:` monitor socket eliminates local TCP exposure entirely.

---

### 4. [Medium] Per-IP `reserve_attempt` runs before `global_failures.reserve`, allowing globally-throttled IP sprays to evict real rate-limited keys and trigger O(N) scans

**Locations:** `src/auth.rs:70-123`, `src/rate_limit.rs:15-50`.

In `login()`:

```rust
if !reserve_attempt(&mut state.failures.lock().unwrap(), max_failure_keys, &key) { ... }
let global_t = match state.global_failures.lock().unwrap().reserve(...) {
    ...
    refused => {
        refund_attempt(&mut state.failures.lock().unwrap(), &key);
        return ...;
    }
};
```

When `global_failures` is already exhausted (100/100 failures in the 15-minute window) and an attacker sprays requests with rotating IPs:

1. Every request calls `reserve_attempt` **first**.
2. Once `state.failures` reaches `max_failure_keys` (10,000), every single request performs **two full O(10,000) passes** (`retain` + `min_by`) while holding `state.failures.lock()`.
3. `reserve_attempt` **evicts an existing key** from `state.failures` to make room for the new IP.
4. `global_failures.reserve` then refuses the request with `429 LoginThrottled`.
5. `refund_attempt` removes the newly inserted IP, **leaving the evicted victim permanently erased** even though the request was rejected globally!

An attacker can therefore churn and evict legitimate rate-limited entries while globally throttled, and amplify CPU/mutex contention on `state.failures` with cheap 429s.

**Recommendation:**

- Do not insert into or evict from `state.failures` until `global_failures` has accepted the attempt:
  1. Check (read-only/prune) if `key` is already at `RATE_LIMIT_MAX_FAILURES` — if so, return `429 RateLimited` without touching `global_failures`.
  2. Otherwise call `global_failures.reserve(...)` — if refused, return `429 LoginThrottled` without mutating `state.failures` at all.
  3. Only then insert/evict in `state.failures` (if the key raced to 10 in between, refund `global_t` and return `429 RateLimited`).
- Also note (carried over from Review 6): `refund_attempt` still pops the newest timestamp (`v.pop()`) instead of matching the exact `Instant` like `GlobalBudget::refund` does. Passing back the reserved `Instant` makes both ledgers consistent and race-free.

---

### 5. [Medium] Off-by-one in monitor auth line cap (`1023` vs `1024`) and permissive `monitor-passphrase` parsing that silently locks out the monitor

**Locations:** `src/monitor.rs:46, 978-995`, `src/main.rs:153-168`, `src/monitor_auth.rs:82-85, 100-117, 198-207`.

Two distinct bugs in the new monitor-passphrase stack:

1. **Off-by-one line cap (`src/monitor.rs:981`):**
   ```rust
   /// Longest a pass-phrase line may be, newline excluded.
   const MONITOR_MAX_AUTH_LINE: usize = 1024;
   ...
   let got_line = loop {
       let remain = deadline.saturating_duration_since(Instant::now());
       if remain.is_zero() || line.len() >= MONITOR_MAX_AUTH_LINE {
           break false;
       }
       ...
       match stream.read(&mut byte) {
           Ok(0) => break false,
           Ok(_) if byte[0] == b'\n' => break true,
           Ok(_) => line.push(byte[0]),
   ```
   Checking `line.len() >= MONITOR_MAX_AUTH_LINE` *before* reading the next byte means that after 1024 phrase bytes are pushed, the loop immediately exits `false` without reading the terminating `\n`. Thus `authenticate` only accepts **1023 bytes** (1022 bytes with `\r\n`), whereas `set-monitor-passphrase` (`src/main.rs:161-164`) checks `byte[0] == b'\n'` *before* `buf.len() >= 1024` and accepts a 1024-byte LF phrase. (Separately, both `main.rs:162` and `users.rs:606` count `\r` toward the 1024-byte cap before stripping it, so a 1024-byte CRLF line is rejected in both CLI commands.)
2. **`MonitorAuth::load` accepts hashes that can never verify (`src/monitor_auth.rs:100-117, 82-85`):**
   `parse()` only verifies `fields[1]` and `fields[2]` are non-empty `is_ascii_hexdigit()`.
   - Argon2 requires salts of at least 8 bytes (`SALT_MIN_LEN = 8`); any shorter salt (e.g., 6 hex chars) passes `MonitorAuth::load()` at startup and then fails `argon2::Argon2::hash_password_into()` with `Err(SaltTooShort)` on every connect.
   - `verify()` (`src/monitor_auth.rs:84`) swallows errors via `.unwrap_or(false)`, and `hex_eq` compares case-sensitively against 64 lowercase hex chars (`to_hex(&out)`). A file with a short salt, wrong-length hash, or uppercase hex passes startup with no error and silently rejects every passphrase forever.
   - Even the unit test `load_parses_good_file` (`src/monitor_auth.rs:201`) uses `"argon2id:aabbcc:0011ff\n"` — a value that always fails verification at runtime.

**Recommendation:**

- In `monitor.rs:authenticate`, read the next byte first and check `byte[0] == b'\n'` before rejecting `line.len() >= MONITOR_MAX_AUTH_LINE` (matching `main.rs:161-164`), and allow `\r` before `\n` cleanly at the 1024-byte boundary.
- In `monitor_auth::parse`, require `salt` to be at least 8 bytes (or exactly 32 lowercase hex chars, matching `new_salt()`), and `hash` to be exactly 64 lowercase hex chars (matching `ARGON2_OUT_LEN * 2`). Log an error if `users::verify_phrase` ever returns `Err` instead of silently folding it into `false`.
- Update `load_parses_good_file` to use valid-length salt/hash and add tests rejecting short salts, wrong-length hashes, and uppercase hex, plus boundary tests for 1024-byte and 1025-byte monitor auth lines.

---

### 6. [Medium] Unacknowledged monitor events evicted during write / `PROBE_WAIT` vanish unaccounted, and unconditional 100 ms `PROBE_WAIT` caps monitor drain throughput

**Locations:** `src/monitor.rs:37, 54, 747-794, 1061-1067`.

Two interacting issues in `EventQueue` and `serve_monitor`:

1. **Silent event loss on write failure during overflow:** `EventQueue::pending()` advances `inner.sent_up_to = last.seq` (`src/monitor.rs:778`) *before* `serve_monitor` writes the batch to the socket and calls `ack()`. Suppose a connected monitor calls `pending()` (getting seqs `1..=100`, setting `sent_up_to = 100`), and then the socket write stalls (up to 30 s `WRITE_TIMEOUT`) or fails during `PROBE_WAIT` (100 ms). While that write/sleep is in progress, incoming requests overflow the queue and evict seqs `1..=100`:
   ```rust
   if inner.monitor_connected {
       if old.seq > inner.sent_up_to {
           inner.dropped += 1;
       }
   }
   ```
   Because `old.seq <= inner.sent_up_to`, those evicted events are **not** counted in `inner.dropped`. Then the write fails, `ack()` is never called, and `disconnect()` runs — moving only `inner.dropped` to `dropped_unseen`. Seqs `1..=100` were never delivered to the monitor *and* were counted in neither `dropped` nor `dropped_unseen`.
2. **Unconditional 100 ms sleep per batch caps throughput:** `serve_monitor` sleeps `PROBE_WAIT` (100 ms) after *every* batch write (`src/monitor.rs:1064`) with `MAX_BATCH = 100`. That caps a healthy monitor at 10 batches/s (1,000 events/s), and with the default `monitor_queue_len = 100`, any burst of >100 requests within 100 ms (e.g., loading a page with many assets or a brief scraper spike) overflows the queue while the monitor thread is intentionally sleeping, producing spurious `{"kind":"dropped"}` notices even though the client can keep up.

**Recommendation:**

- Only advance `sent_up_to` when `ack()` runs (or track `acked_up_to` separately from `in_flight_up_to`, counting evicted `in_flight` events on disconnect if never acked) so failed/unacked writes cannot silently drop evicted events without accounting.
- Avoid sleeping `PROBE_WAIT` unconditionally on every batch when more events are already queued, or only apply the post-write reset check when the queue is drained / on half-closed clients (at minimum, skip the sleep when `pending` is immediately non-empty so bursts drain without artificial lag).

---

### 7. [Medium] Security hardening gaps in request/response handling and unix monitor parent checks

**Locations:** `src/app.rs:60-66`, `src/util.rs:164-231`, `src/auth.rs:297-350`, `src/monitor.rs:417-425`.

Four smaller but real security/hardening bugs:

1. **`validate_host` runs outside `require_edge_secret` (`src/app.rs:61-66`):** In Axum, outer layers execute first, so `validate_host` runs *before* `require_edge_secret`. When `edge_secret` is configured, a direct request lacking `X-WSB-Edge-Auth` that also omits or mangles `Host` returns `400 Bad Request` (`EventKind::Other`) instead of `403 Forbidden` (`EventKind::Forbidden`), contradicting the documented invariant ("every request — any path — must carry one matching `x-wsb-edge-auth`; anything else is refused flat"). Swapping the two layers ensures unauthenticated direct requests are always refused `403 Forbidden` before further request parsing.
2. **Unclosed quote bypasses `rewrite_cache_control` directive stripping (`src/util.rs:164-181, 198-227`):** `split_http_list` tracks `quoted` state across commas, but never checks whether `quoted` is still `true` at end-of-string. If an untrusted upstream emits a malformed header such as `Cache-Control: x="a, public, s-maxage=3600`, `split_http_list` returns it as a single directive named `x`, so `rewrite_cache_control` forwards `Cache-Control: private, x="a, public, s-maxage=3600` verbatim. A naive downstream cache that splits `Cache-Control` on `,` without quote parsing will see `public` and `s-maxage=3600`. Failing closed (dropping any `Cache-Control` header value with an unclosed quote, emitting only `private`) eliminates the parser differential.
3. **Unauthenticated `POST /__wsb/logout` contends on `session_writes` and spawns blocking tasks (`src/auth.rs:303-350`):** Unlike `valid_session()` (`src/sessions.rs:48-52`), `logout()` does not filter `wsb_session` cookies to 64 lowercase hex characters before SHA-256 hashing, and it acquires `state.session_writes.lock_owned().await` and calls `spawn_blocking` even when `hashes` is empty. Any unauthenticated client sending `POST /__wsb/logout` with `Sec-Fetch-Site: same-origin` (and no cookie, or oversized garbage cookies) can serialize behind/contend with `session_writes` (delaying real logins and session reloads) and churn blocking-pool tasks. Filtering `hashes` to 64 lowercase hex chars and returning `done(None)` immediately when `hashes.is_empty()` closes this completely.
4. **Sticky-bit exception suppresses unix monitor parent-directory warning (`src/monitor.rs:420`):**
   ```rust
   if pmode & 0o022 != 0 && pmode & 0o1000 == 0 {
   ```
   Skipping the warning when the sticky bit (`0o1000`) is set means `/tmp/monitor.sock` (parent mode `1777`) emits **no warning** at all — contradicting `README.md:145` ("A parent directory writable by other users earns a startup warning"). Even with the sticky bit, another local user in `/tmp` can pre-create the socket or `.name` lock directory before `serve` starts or across a restart (denying startup, or squatting the socket path to capture the operator's monitor pass phrase). Warn whenever `pmode & 0o022 != 0` regardless of the sticky bit.

---

### 8. [Low] SQLite schema-check edge cases and unbounded `seen` set in chunked `add-user`

**Locations:** `src/users.rs:184-213, 591-679`.

Three defects in the new Review 7 database code:

1. **Unquoted index identifier in `PRAGMA index_xinfo` (`src/users.rs:196`):**
   ```rust
   let mut stmt = conn.prepare(&format!("PRAGMA index_xinfo({idx})"))?;
   ```
   `idx` comes from `PRAGMA index_list(table)` and is interpolated unquoted. Any valid SQLite index name containing punctuation, spaces, or reserved words (e.g., `"users-name"`) causes a SQL syntax error during `open()`. Always quote the identifier (`PRAGMA index_xinfo("{}")` with `"` escaped as `""`).
2. **Partial unique indexes satisfy `unique_indexes` (`src/users.rs:186-192`):** `PRAGMA index_list` returns `(seq, name, unique, origin, partial)`. The code checks `unique != 0` (col 2) but ignores `partial` (col 4). A partial unique index (`WHERE ...`) passes `schema_problem`, even though `ON CONFLICT(user_name)` in `commit_users` requires a non-partial unique constraint and fails at runtime. Filter on `unique != 0 && partial == 0`.
3. **`add_users_inner` never clears `seen`, defeating the O(chunk) memory bound (`src/users.rs:592, 642, 673-676`):** Review 7 changed `add-user` to commit in chunks of 64 to bound memory. `pending.clear()` runs after each `commit_users`, but `seen: HashSet<String>` is never cleared — even though `user_exists(conn, name)?` on line 642 already checks committed rows in SQLite! Clearing `seen` alongside `pending` makes memory truly O(64). Additionally, `buf` (raw stdin line) and `phrase` (`src/users.rs:593, 633`) are never wrapped in `Zeroizing`, unlike the other passphrase paths.

---

### 9. [Low] Assorted correctness, robustness, and operational defects

**Locations:** `src/auth.rs:238`, `src/server.rs:58`, `src/monitor_auth.rs:52, 137, 155-157`, `src/main.rs:156-169`, `src/proxy.rs:138-183, 226-232, 330-334`, `src/util.rs:436-449`, `scripts/`.

1. **`println!` panics on broken stdout mid-login (`src/auth.rs:238`):** `println!("web-safe-block: user '{}' logged in", user.name)` panics if stdout is a closed pipe (`EPIPE`) — *after* `save_session` has committed and *before* `refund_attempt`, `global_failures.refund`, and returning the `303 Set-Cookie` response. Use `let _ = writeln!(std::io::stdout(), ...);` so a broken stdout pipe can never crash login handlers.
2. **Missing `max_buf_size.max(8192)` clamp for library callers (`src/server.rs:58`):** `src/state.rs:205` explicitly clamps `upstream_max_buf_size.max(8192)` because Hyper panics below `8192` and `Limits` is `pub`. `src/server.rs:58` passes `limits.max_buf_size` directly to Hyper's `http1::Builder::max_buf_size`, which has the same `>= 8192` panic invariant.
3. **`write_passphrase_file` temp-file collision and cleanup (`src/monitor_auth.rs:137, 155-157`):** Uses a predictable `.monitor-passphrase.<pid>.tmp` name and unlinks `&tmp` on *any* `Err` — even if `create_new(true)` failed with `AlreadyExists` (deleting a file it did not create, e.g. under concurrent in-process calls). Use a random suffix and only remove `&tmp` after `open` succeeds. Also `MonitorAuth::load` calls `users::warn_if_exposed(path)` (`src/monitor_auth.rs:52`), which unnecessarily stats `monitor-passphrase-wal` and `monitor-passphrase-shm`.
4. **Passphrase zeroization gaps and missing `EINTR` retry (`src/main.rs:156-169`, `src/monitor.rs:978-994`):**
   - `read_stdin_line` (`src/main.rs:156-169`) wraps `buf` in `Zeroizing` only *after* the loop — an early error (>1024 bytes or I/O error) drops `buf` unzeroized — and does not retry on `ErrorKind::Interrupted` (unlike `monitor.rs:992`).
   - Both `read_stdin_line` and `monitor.rs:authenticate` start with `Vec::new()` (capacity 0) and push 1 byte at a time, so `Vec` reallocations leave unzeroized copies of phrase prefixes on the heap. Pre-allocating `Zeroizing::new(Vec::with_capacity(1024))` avoids reallocation copies.
5. **Proxy body edge cases (`src/proxy.rs:138-183, 226-232, 330-334`):**
   - `RequestBody::poll_frame` polls `self.stop` before checking `self.inner.is_end_stream()`. If an upstream replies early and its response body drops concurrently with an already-finished upload, `RequestBody` can spuriously return `Err("upstream response finished")` and tear down a reusable upstream connection.
   - `IdleTimeoutBody::poll_frame` does not set `self.done = true` (and needlessly resets `self.sleep`) on `Poll::Ready(Some(Err(_)))`.
   - When an upstream replies with streaming response headers immediately and keeps the response open (with default `upstream_exchange_max: None`), `RequestBody` has no idle timeout of its own, so a stalled upload + open response still pins a connection and upstream permit indefinitely.
   - Authenticated `CONNECT` requests pass `validate_host` (when `Host` matches the authority-form URI) and reach `forward()`, failing with `502` logged as `EventKind::Proxied` instead of `405`/`501`.
6. **`Origin` validation in `cross_site` ignores path/query (`src/util.rs:436-449`):** `origin.parse::<Uri>()` checks only `scheme_str` and `authority()`, accepting malformed `Origin` headers like `https://example.com/path` or `https://example.com?q`. Requiring `u.path_and_query().is_none()` matches RFC 6454 strictly.
7. **Scripts (`scripts/linux-build.sh`, `scripts/tar-new.sh`, `scripts/pull-up-new.sh`):** `linux-build.sh` uses the unpinned floating image `rust:bookworm` and writes root-owned artifacts into `target/linux-amd64` on Linux hosts; `tar-new.sh:78` uses `tar -cf "$archive" -T /dev/null`, which fails on some BSD `tar` implementations; `pull-up-new.sh` hardcodes `chris@utmbox`.

---

### 10. [Low] Documentation contradictions, code maintainability, and test hygiene

**Locations:** `README.md:77, 84, 145`, `Notes/atlas/adr/0003-trusted-edge-header.md:3`, `Notes/atlas/SYSTEM.md:33-42, 162`, `src/monitor.rs:7-11`, `src/monitor_auth.rs:125-126`, `src/server.rs:61, 81-84`, `tests/proxy.rs`.

1. **Contradictory and stale documentation:**
   - `README.md:77` says `add-user` commits in batches of 64, while `README.md:84` (7 lines later) still claims *"All lines are read and every phrase hashed before anything is written"*.
   - `Notes/atlas/adr/0003-trusted-edge-header.md:3` duplicates the amendment text verbatim (`amended 2026-11-29 (review-7 item 1: shared-secret edge header); amended 2026-11-29 (review-7 item 1: shared-secret edge header)`).
   - `Notes/atlas/SYSTEM.md:162` states `UserStore` opens `users.db` read-write for `list-users`, whereas `list-users` actually uses `users::open_read_only` (`SQLITE_OPEN_READ_ONLY`).
   - `Notes/atlas/SYSTEM.md:33-42` cost model table omits `GlobalBudget` (100/15m), `MONITOR_MAX_PENDING_AUTH` (4), and `upstream_max_buf_size` (64 KiB).
   - `src/monitor.rs:7-11` module doc still describes only a single TCP loopback thread without unix sockets, per-client threads, or pass-phrase auth.
   - `src/monitor_auth.rs:125-126` comment incorrectly states that POSIX `rename()` follows a dangling symlink at the destination path (POSIX `rename(2)` replaces the symlink itself without dereferencing it).
2. **Duplication and file growth:**
   - `tests/proxy.rs` is now 3,719 lines; `src/monitor.rs` is 2,045 lines (mixing unix socket lifecycle/flock/liveness probe, RFC 3339 formatting, daily counters, ring queue, auth exchange, and stream loop); `src/users.rs` is 1,713 lines.
   - `src/server.rs:61, 81-84` hand-rolls accept-error throttling instead of reusing `crate::util::LogThrottle`.
   - `state_with_alice()` is duplicated nearly verbatim across `src/auth.rs:385-415` and `src/sessions.rs:264-301`.
3. **Test resource leaks and coverage gaps:**
   - Many unit and integration tests create temp directories in `/tmp/wsb-*` without removing them (`src/auth.rs:385`, `src/sessions.rs:264`, `src/state.rs:243`, `src/monitor_auth.rs:166`, and most async tests in `tests/proxy.rs`).
   - `spawn_monitor` has no shutdown mechanism, leaking one detached OS thread per test invocation; several monitor unit tests call `q.disconnect()` directly from the test thread while `serve_monitor` is still running.
   - Missing tests for: 1024-byte/1025-byte/CRLF/non-UTF-8 monitor auth lines; second authenticated monitor getting `already connected` after `authenticate()`; unix monitor with a `monitor-passphrase` file; `config.toml` `0600` creation and exposure warning; globally-throttled IP spray not evicting `failures`; `require_edge_secret` with invalid `Host`; `rewrite_cache_control` with unclosed quotes; partial unique indexes and quoted index names in `users.rs`; `max_login_waiters` 503 saturation.

---

## Part 2: Evaluation Across All Ten Review Dimensions

1. **Code quality problems:** The core proxy and auth code is clean, concise, and idiomatic Rust with zero `unsafe`. The main quality issues are growing monoliths (`src/monitor.rs` at 2,045 LOC, `tests/proxy.rs` at 3,719 LOC, `src/users.rs` at 1,713 LOC), minor duplication (`LogThrottle` vs hand-rolled throttle in `src/server.rs`, duplicated `state_with_alice` helpers), and a few subtle mismatches between sibling implementations (`monitor.rs:authenticate` vs `main.rs:read_stdin_line`, `logout` vs `valid_session` cookie filtering, `server.rs` vs `state.rs` `max_buf_size` clamping).
2. **Best practice violations:** Creating `config.toml` with default umask and never warning when it holds `edge_secret`; deriving `Debug` on `Settings` (exposing `edge_secret`); unquoted SQLite identifier interpolation in `PRAGMA index_xinfo`; `println!` panicking on broken stdout inside a request handler; predictable PID-only temp filename with unconditional unlink on error in `write_passphrase_file`; floating Docker tag in `scripts/linux-build.sh`.
3. **General mistakes:** Off-by-one length check in `monitor.rs:authenticate` (rejects valid 1024-byte phrases); `monitor_auth::parse` accepting salts too short for Argon2 and hashes that can never match; never clearing `seen` in chunked `add_users_inner`; `validate_host` ordered outside `require_edge_secret`; `reserve_attempt` mutating/evicting before `global_failures` checks; stale `README.md` sentence contradicting the new batching behavior 7 lines above it.
4. **Logic correctness and edge case handling:** Most tricky invariants (cookie byte parsing with obs-text, multi-round reserved-path decoding, Host validation, SQLite WAL + FK cascade, `created` stamp monotonicity, `DailyCounts` clock jumps) are thoughtfully handled. Gaps remain around request-future cancellation (dropping audit events and leaving committed sessions unlogged/unrefunded), unacked monitor event eviction accounting (`sent_up_to`), `RequestBody` early-reply vs complete-upload poll order, `Cache-Control` unclosed quotes, partial unique indexes, and `CONNECT` requests.
5. **Security vulnerabilities and data validation:** The highest-impact security issues are: (a) `config.toml` lacking `0600` creation and exposure warnings now that it stores `edge_secret` (enabling local app theft of the edge secret); (b) silent brute-force visibility bypass by disconnecting during `fail_delay`; (c) unthrottled TCP monitor authentication sharing `hash_slot` with public logins; (d) globally-throttled IP sprays evicting real entries from `state.failures`; and (e) sticky-bit suppression hiding `/tmp` monitor socket exposure. Data validation is otherwise strong (`edge_secret` character set, strict TOML `deny_unknown_fields`, `valid_host`, `sanitize_next`, `is_reserved_path`).
6. **Performance implications and resource usage:** Memory bounds are generally well-engineered for a ~67 MiB target (serialized 12 MiB Argon2, 16 KiB client buffers, 64 KiB upstream buffers, bounded queues/maps). Regressions/gaps: `reserve_attempt` O(10,000) scans on globally-throttled sprays, unconditional 100 ms `PROBE_WAIT` capping monitor drain at 1,000 events/s, unauthenticated `POST /__wsb/logout` acquiring `session_writes` and spawning blocking tasks, `add_users_inner`'s unbounded `seen` set, and `spawn_purger` / `spawn_monitor` tasks/threads living forever in library/test usage.
7. **Code style and maintainability standards:** Formatting, naming, module visibility, and Rust 2024 idioms are consistently applied and very readable. Splitting `src/monitor.rs` (e.g., `unix_bind`, `daily`, `queue`, `server`) and `tests/proxy.rs` (by feature area) would substantially reduce maintenance friction as the test suite continues to grow.
8. **Error handling and logging:** Good use of `LogThrottle` on most request-path errors and clear operator-facing CLI error messages. Weaknesses: `MonitorAuth::verify` silently swallowing Argon2 errors as `false`; `auth.rs:238` using panicking `println!` on stdout; `record_event` losing events on cancelled futures; `Mutex::lock().unwrap()` throughout (still accepted/deferred, though any panic under a lock poisons the server permanently); and `serve()` using a separate non-counting throttle for accept errors.
9. **Test coverage and quality:** Overall test coverage is impressive (~3,700+ lines of integration tests plus extensive unit tests covering raw TCP edge cases, permissions, restarts, and concurrency). However, key new Review 7 paths have blind spots (monitor auth line boundaries, `MonitorAuth::load` + `verify` end-to-end with short/bad hex, global-throttle vs per-IP eviction, `config.toml` permissions, unclosed `Cache-Control` quotes, cancelled logins), and test helpers leak temp directories and monitor threads.
10. **Documentation and comments:** `README.md`, `Notes/atlas/SYSTEM.md`, ADRs, and inline comments are unusually thorough and clear about trade-offs. Several spots drifted during Review 7 (`README.md:84` contradicting line 77, duplicated ADR 0003 status, `SYSTEM.md` claiming `list-users` opens read-write via `UserStore` and omitting new limits from the cost model, stale `monitor.rs` module doc, inaccurate `rename()` symlink comment in `monitor_auth.rs`).
