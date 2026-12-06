# Code Review 11 — Full End-to-End Review

## Executive Summary

Overall, `web-safe-block` is an unusually well-crafted, disciplined Rust codebase. The security architecture is coherent and pragmatic: Argon2id PHC storage with serialized hashing, SHA-256 hashed session tokens with `__Host-` cookie prefixing, dual per-IP and global login failure budgets with atomic reservation/refund semantics, fail-closed CSRF (`Sec-Fetch-Site` / `Origin`) and `Host` validation, strict TOML config validation, WAL-mode SQLite with structural schema checks, and a carefully engineered unix-socket monitor lockdir protocol. `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and all 228 tests pass cleanly.

That said, a skeptical end-to-end audit surfaced several concrete bugs, edge-case failures, operational pitfalls, hot-path performance issues, broken rustdoc links, and test gaps. The most important issues are:

1. **Unbounded request/permit hang during uploads when upstream stops reading** (`src/proxy.rs`).
2. **`serve` exits with status `0` (`ExitCode::SUCCESS`) when the monitor accept thread dies fatally** (`src/main.rs`), preventing `Restart=on-failure` supervisors from restarting it.
3. **`EventKind::EdgeAuthFailed` is silently dropped from `daily_counts`** (`src/monitor/daily.rs`).
4. **The default relative unix monitor socket (`monitor.sock`) silently skips the writable-parent-directory security warning** (`src/monitor/unix.rs`).
5. **`valid_host` and `http_upstream` accept malformed authorities** such as `:80`, `[]`, and `http://127.0.0.1:abc` (`src/util.rs`, `src/upstream.rs`).
6. **`EdgeAuth::check` holds a global `Mutex` while computing SHA-256 and allocating on every HTTP request**, and lazy-loading `edge_secret` causes misleading startup warnings and delayed failure on bad/unreadable files (`src/edge_auth.rs`, `src/main.rs`).

---

## High-Severity Findings

### 1. Unbounded hang in `forward()` Phase 1 when upstream stalls reading an upload

- **Locations:** `src/proxy.rs:161-204`, `src/proxy.rs:350-382`, `src/state.rs:89, 207-218`, `src/upstream.rs:133-155`
- **Category:** Logic correctness, resource usage / DoS

`forward()` splits upstream proxying into two phases:
- **Phase 1 (`src/proxy.rs:185-193`)**: while the client request body is still uploading (`!empty_body`), it races `fut` (`state.client.request(req)`), `body_done_rx`, and `wait_exchange(&mut deadline)`. `upstream_response_timeout` does **not** run in Phase 1.
- **Phase 2 (`src/proxy.rs:198-204`)**: starts `upstream_response_timeout` once `body_done_rx` fires.

In production `serve`, `Limits::default().upstream_exchange_max` is `None` (`src/state.rs:89`) and is not exposed in `config.toml` (`src/settings.rs:76-89`), so `wait_exchange(&mut deadline)` pends forever. Meanwhile:
- `RequestBody` (`src/proxy.rs:350-381`) disarms its `upstream_body_idle_timeout` (`self.sleep = None`) on every `Poll::Ready` frame and only arms it when `self.inner.poll_frame` returns `Poll::Pending`.
- Neither `HttpConnector` (`src/state.rs:209`) nor `UnixConnector` (`src/upstream.rs:133-155`) wraps the upstream socket in a write-stall timeout (`StallTimeoutIo` is applied only to client sockets in `src/server.rs:96`).

**Failure mode:** If an authenticated client sends a `POST`/`PUT` whose body exceeds the kernel TCP/Unix socket send+receive buffers (e.g. a few MiB) and the protected upstream stops reading without responding (a deadlocked or buggy app — the exact untrusted workload the gate isolates):
1. `RequestBody` delivers frames (`Poll::Ready`, disarming its idle timer) until the kernel socket buffers fill.
2. Hyper's client blocks in `poll_write` to upstream and stops polling `RequestBody`.
3. Because `RequestBody` is not polled, its idle timer is never armed; `body_done_rx` never fires; Phase 2's `upstream_response_timeout` never starts; `wait_exchange` pends forever; and the upstream socket has no write-stall timeout.
4. **Result:** The request hangs indefinitely, permanently pinning one `max_connections` slot and one `max_upstream_requests` permit until the client disconnects or `serve` restarts.

**Secondary bug in the same block (`src/proxy.rs:191, 198-204`):** When `upstream_exchange_max` *is* configured and fires during Phase 1, `got` is `None`, so execution still falls into `if got.is_none()` (Phase 2), needlessly creating `tokio::time::sleep(upstream_response_timeout)` and giving `fut` a chance to win `select!` against the already-elapsed `deadline`.

**Recommendation:**
- Generalize `StallTimeoutIo` (`src/server.rs:130`) over `AsyncRead + AsyncWrite + Unpin` and apply it to upstream TCP and Unix connections (with `upstream_body_idle_timeout`), so an upstream that stops draining a request body fails cleanly with a timeout error.
- In `forward()`, track whether Phase 1 ended due to `deadline` firing and skip Phase 2 directly to `504 Gateway Timeout`.

---

### 2. `serve` exits with `ExitCode::SUCCESS` (0) when the monitor accept thread dies

- **Locations:** `src/main.rs:466-493`
- **Category:** Error handling, operational correctness

`serve` correctly runs a `watchdog` so that if the monitor accept thread dies fatally or panics, the server shuts down instead of running blind without access reporting. However:

```rust
let shutdown = async move {
    tokio::select! {
        () = shutdown_signal() => {}
        msg = watchdog => {
            web_safe_block::log_err(&format!("web-safe-block: {msg}; shutting down"));
        }
    }
};
let rc = match web_safe_block::serve(listener, router, limits, shutdown).await {
    Ok(()) => ExitCode::SUCCESS,
    Err(e) => serve_fail(format!("server error: {e}")),
};
```

When `watchdog` triggers shutdown, `web_safe_block::serve(...)` drains and returns `Ok(())`, so `main()` returns `ExitCode::SUCCESS` (`0`). Under `systemd` with `Restart=on-failure` (or any process supervisor checking exit codes), a fatal monitor crash looks like a clean shutdown and the service stays down indefinitely.

**Recommendation:** Record whether shutdown was triggered by `watchdog` (e.g. an `AtomicBool` or `oneshot` flag shared between the `shutdown` future and `serve()`) and return `ExitCode::FAILURE` when the monitor died unexpectedly.

---

## Medium-Severity Findings

### 3. `EventKind::EdgeAuthFailed` is omitted from `DailyCounts`

- **Locations:** `src/monitor/daily.rs:18-36, 97-123`, `src/monitor/mod.rs:71-75`, `README.md:140, 151`
- **Category:** Logic correctness, security observability

`EventKind::EdgeAuthFailed` was added so a misconfigured CDN edge or a header-guessing scan against a directly reachable origin is visible (`src/monitor/mod.rs:73-75`, `README.md:140`). However, `DailyCounts::record` (`src/monitor/daily.rs:102-122`) has a catch-all `_ => {}` arm and `Counts` has no `edge_auth_failed` field.

When no monitor is attached and more than `monitor_queue_len` (default 100) requests arrive, `edge_auth_failed` events are overwritten into `dropped_unseen` and leave **no trace** in `daily_counts` — unlike `forbidden`, `login_failed`, `monitor_auth_failed`, `reserved`, and `other`.

**Recommendation:**
- Add `edge_auth_failed: u64` to `Counts` (and update `README.md:151` and tests).
- Replace `_ => {}` in `DailyCounts::record` with an explicit exhaustive match (`EventKind::Proxied | EventKind::Logout | EventKind::LogoutPage | EventKind::Upgrade | EventKind::Robots => {}`) so adding any new `EventKind` causes a compile error unless explicitly categorized.

---

### 4. Writable parent-directory warning is silently skipped for the default relative unix monitor socket

- **Locations:** `src/monitor/unix.rs:46, 153-161`, `src/settings.rs:165-173`
- **Category:** Security check bug, edge-case handling

With the default config (`config.toml` in the current directory and `monitor_addr = "unix:monitor.sock"`):
1. `settings::load` (`src/settings.rs:168-171`) resolves `Path::new("config.toml").parent()` -> `Some(Path::new(""))`, and joins `"monitor.sock"` -> `PathBuf::from("monitor.sock")`.
2. `bind_unix_monitor` (`src/monitor/unix.rs:46`) computes `let parent = path.parent().unwrap_or(Path::new("/"));`. Because `Path::new("monitor.sock").parent()` is `Some(Path::new(""))` (not `None`), `parent` is the empty path `""`.
3. At `src/monitor/unix.rs:153`:
   ```rust
   let pmode = std::fs::metadata(parent)
       .map(|m| m.permissions().mode())
       .unwrap_or(0);
   if pmode & 0o022 != 0 { ... }
   ```
   `std::fs::metadata(Path::new(""))` fails with `ENOENT`, `.unwrap_or(0)` returns `0`, and the security warning is **silently suppressed** even when running in a group- or world-writable directory (such as `/tmp` or a `0775` directory).

`crate::passphrase_file::parent_dir(path)` (`src/passphrase_file.rs:20-25`) already handles empty parents by mapping them to `Path::new(".")`, but `unix.rs` does not use it.

**Recommendation:** Use `crate::passphrase_file::parent_dir(path)` in `bind_unix_monitor` (or resolve `parent` to `Path::new(".")` when empty) and add a unit test covering a bare relative socket path in a `0777` directory.

---

### 5. `valid_host` and `http_upstream` accept malformed authorities (`:80`, `[]`, `http://127.0.0.1:abc`)

- **Locations:** `src/util.rs:565-606`, `src/upstream.rs:96-114`
- **Category:** Data validation, config validation

In `http` 1.5 (`http::uri::Authority`), `validate_authority_bytes` only checks character classes, `@` placement, bracket balance, and `colon_cnt <= 1`. It does **not** enforce a non-empty host, valid bracketed IPv6 syntax, or a numeric port.

Consequences:
1. **`valid_host` (`src/util.rs:565-606`)**:
   - `Host: :80` passes all checks (`":80".parse::<Authority>()` succeeds with `authority.host() == ""` and `raw_port == Some("80")`).
   - `Host: []`, `Host: []:80`, `Host: a[b]c`, and `Host: [::1]foo` all parse as `Authority` and pass `valid_host`.
   - These malformed values are accepted as `Host` and stamped into `X-Forwarded-Host` sent upstream.
2. **`http_upstream` (`src/upstream.rs:96-114`)**:
   - `upstream = "http://:3000"`, `upstream = "http://127.0.0.1:abc"`, `upstream = "http://127.0.0.1:99999"`, and `upstream = "http://127.0.0.1:"` all pass `settings::load` without error (contradicting strict config validation and failing only at request time with 502s), even though `src/util.rs:585` explicitly notes that `Authority` accepts `"host:abc"`.

**Recommendation:**
- Extract a shared authority validator used by both `valid_host` and `http_upstream`: require `!authority.host().is_empty()`, require that `[` only appears at index 0 with `]` either at the end or immediately before `:port` (and validate bracketed hosts with `Ipv6Addr::from_str`), and require any port after `:` to be bare ASCII digits parsing as `u16` (and `!= 0` for `http_upstream`).

---

### 6. `EdgeAuth` hot-path mutex + allocations and lazy-load operational hazards

- **Locations:** `src/edge_auth.rs:93-187`, `src/main.rs:379-396`
- **Category:** Performance, error handling, operational reliability

1. **Hot-path contention and heap allocations (`src/edge_auth.rs:133-150`):**
   - `EdgeAuth::check` acquires `self.inner.state: Mutex<State>` on **every single HTTP request** even after initialization.
   - Inside the mutex guard, it runs `digest_hex(c)` — computing SHA-256 and heap-allocating a 64-byte hex `String` via `to_hex` — after `canonical_token` already heap-allocated another `String` before the lock.
   - Using `std::sync::OnceLock<State>` (or eager load at startup) and storing `digest: [u8; 32]` (decoded from hex once at load) eliminates both the hot-path mutex and both heap allocations (hashing `header_value.split_ascii_whitespace()` chunks directly into `Sha256::new()`).
2. **Lazy load vs startup validation (`src/main.rs:379-396`, `src/edge_auth.rs:137-187`):**
   - Unlike `settings::load`, `UserStore::open`, and `MonitorAuth::load`, `edge_secret` is not loaded at startup. A corrupted or unreadable `edge_secret` lets `serve` start cleanly and fails only when the first visitor gets a 403.
   - Worse, `src/main.rs:379` checks `!settings.edge_secret_path.exists()`. On `EACCES` (unreadable parent/file) or a dangling symlink, `Path::exists()` returns `false`, so `serve` logs the **wrong** startup warning (*"no edge secret file... CF-Connecting-IP is trusted from any loopback peer"*). On the first request, an `EACCES` file actually enters `State::Invalid` (failing closed with 403s), while a dangling symlink returns `ErrorKind::NotFound` and silently disables edge auth (`State::Disabled`).
   - On the first request, `load_state` performs synchronous disk I/O (`read_to_string` + `stat`) on a Tokio async worker thread while blocking all concurrent requests behind `self.inner.state`.

**Recommendation:** Load `EdgeAuth` eagerly at `serve` startup (matching `MonitorAuth::load`), failing fast on malformed/unreadable files and dangling symlinks; replace `Mutex<State>` with an immutable `State` (or `OnceLock<State>` if lazy loading is kept for library callers) storing raw `[u8; 32]` digests.

---

### 7. `POST /__wsb/logout` treats expired in-memory sessions as live

- **Locations:** `src/auth.rs:444-505` (compare `src/sessions.rs:57-75`, `README.md:146`)
- **Category:** Logic correctness, spec inconsistency

`logout` checks whether any presented cookie hash is in `state.sessions` using `sessions.contains_key(h)` (`src/auth.rs:446, 463`) without checking `s.expires > now`.

If a client presents an expired session cookie before the 60-second purger runs:
- `GET /__wsb/logout` (`logout_page` -> `valid_session`) checks `s.expires > now`, lazily removes the entry, and reports `user: None`.
- `POST /__wsb/logout` (`logout`) acquires `session_writes`, runs a SQLite `BEGIN IMMEDIATE` delete transaction, and reports `EventKind::Logout` (or `LogoutError` if the DB is locked) with `user: Some(...)` — contradicting `README.md:146` (*"`user` is set ... for `logout_page`, `logout` and `logout_error` when a live session cookie was presented"*).

**Recommendation:** Check `s.expires > now` when deciding `user` (and whether a live session is being revoked), or lazily drop expired entries from the map before deciding whether a durable DB delete is needed (expired rows are already rejected by `load_sessions` on restart and purged periodically).

---

### 8. `warn_if_files_exposed` emits timestamped serve-style logs during CLI commands

- **Locations:** `src/users.rs:439-457`, `src/settings.rs:159`, `README.md:114`
- **Category:** Logging consistency / contract violation

Both `README.md:114` and `AGENTS.md` state that serve-time logs carry RFC 3339 UTC timestamps while CLI command output stays untimestamped. However, `warn_if_files_exposed` unconditionally calls `crate::util::log_err(...)`, which timestamps every line. Because `settings::load` (`src/settings.rs:159`) and `users::open` (`src/users.rs:494`) call it on every command, `add-user`, `remove-user`, `list-users`, `set-monitor-passphrase`, `generate-edge-secret`, and `monitor` all emit timestamped stderr warnings whenever `config.toml` or `users.db` has group/other permissions.

**Recommendation:** Either pass a `timestamped: bool` / warning sink into `settings::load` and `users::open`, or return warnings to `main.rs` so `serve` prints them via `log_err` and CLI commands print them via `eprintln!`.

---

### 9. `DayReport::day` slices `rfc3339` at `[..10]` and `UNIX_EPOCH + Duration` can panic on extreme clocks

- **Locations:** `src/monitor/daily.rs:140-154`, `src/util.rs:609-628`
- **Category:** Logic correctness, edge-case handling

In `DailyCounts::report_for` (`src/monitor/daily.rs:140-154`):
```rust
let day_start = day.saturating_mul(86_400);
...
day: rfc3339(UNIX_EPOCH + Duration::from_secs(day_start))[..10].to_string(),
since: rfc3339(UNIX_EPOCH + Duration::from_secs(since)),
```
1. `[..10]` assumes a 4-digit year. On a huge forward clock jump (such as `10_000_000_000 * DAY` in `monitor_survives_huge_clock_jump`, `src/monitor/conn.rs:653`, year ~27,381,000), `rfc3339` produces `"27379089-XX-XXT00:00:00Z"` and `[..10]` silently corrupts `"day"` to `"27379089-X"`. (The test missed this because it only asserted `v["kind"] == "daily_counts"`.)
2. `UNIX_EPOCH + Duration::from_secs(day_start)` panics on Unix if `day_start` exceeds `SystemTime`'s `i64` range (e.g., `day_start = u64::MAX` from `saturating_mul`).

**Recommendation:** Derive `day` by splitting `rfc3339` on `'T'` (or formatting `YYYY-MM-DD` directly from civil components), and format directly from `u64` seconds (or clamp via `UNIX_EPOCH.checked_add`) so extreme timestamps can never panic.

---

### 10. `read_monitor_phrase` leaves a permanent `ctrlc` handler active for `monitor`'s entire lifetime

- **Locations:** `src/main.rs:335-341`, `Cargo.toml:10`
- **Category:** Signal handling, CLI correctness

In `web-safe-block monitor`, `read_monitor_phrase` installs a `ctrlc::set_handler` closure that restores `original` termios and calls `std::process::exit(130)`. Because `Cargo.toml:10` enables `ctrlc` with `features = ["termination"]`, this handler intercepts `SIGINT`, `SIGTERM`, **and** `SIGHUP` for the rest of the process lifetime — even hours after the prompt ended and `EchoOff` dropped:
- A later `SIGTERM` or `SIGHUP` exits with code `130` (SIGINT) instead of default signal termination (`143` / `129`).
- It re-applies hours-old `original` termios on exit.

**Recommendation:** Gate the `tcsetattr` call on an `Arc<AtomicBool>` (`echo_disabled`) that `EchoOff::drop` clears, and either avoid `features = ["termination"]` or handle `SIGINT`/`SIGTERM` appropriately once the prompt finishes.

---

### 11. `checked_phc` omits version and salt/hash length validation, letting malformed `monitor-passphrase` files pass startup

- **Locations:** `src/users.rs:185-203`, `src/passphrase_file.rs:97-104`
- **Category:** Data validation, fail-fast startup

`src/passphrase_file.rs:98-99` states that `parse_phc` strictly validates the monitor PHC string *"so a malformed file fails closed rather than at first use."* However, `checked_phc` (`src/users.rs:185-203`) only checks `PasswordHash::new`, `algorithm == "argon2id"`, `salt.is_some()`, `hash.is_some()`, and `m/t/p` upper bounds:
- An invalid version (e.g., `v=99`) passes `MonitorAuth::load` at startup and only fails inside `Argon2::verify_password` when a client tries to connect.
- Too-short salt or hash outputs (e.g., `$argon2id$v=19$m=12288,t=3,p=1$AA$AA`) similarly pass `MonitorAuth::load` and then fail with `SaltTooShort`/`OutputTooShort` at runtime, locking out every monitor connection.

**Recommendation:** In `checked_phc`, also validate `parsed.version` (accepting only supported Argon2 versions via `Version::try_from`, or specifically `Some(19)`) and verify decoded salt/hash byte lengths meet Argon2 minimums (e.g., `salt.len() >= 8`, `hash.len() >= 4`).

---

## Low-Severity & Polish Findings

### 12. Monitor accept loop busy-polls 20 times/sec forever, and `monitor.shutdown()` can stall 30s

- **Locations:** `src/monitor/conn.rs:33, 35, 210-220, 492`
- **Category:** Performance / resource usage, shutdown responsiveness

1. `accept_loop` sleeps `ACCEPT_POLL = 50ms` in an infinite loop and locks `shared.clients` in `reap_clients` 20 times per second forever even when idle. On a small VPS or battery-powered dev machine, `poll(2)` on the listener fd plus a self-pipe (or `eventfd`) wakes up zero times while idle and reacts instantaneously on shutdown.
2. `serve_monitor` sets `WRITE_TIMEOUT = 30s` (`src/monitor/conn.rs:492`). On shutdown, `main.rs` drains HTTP connections (up to 15s) and *then* calls `monitor.shutdown()`. If a connected monitor client stopped reading right before shutdown, `stream.write_all` blocks for up to 30 additional seconds before `monitor.shutdown()` finishes and `drop(monitor_guard)` unlinks the unix socket.

### 13. `stream_monitor` does not retry `EINTR` on its initial `read_line`

- **Location:** `src/main.rs:260-264`
- **Category:** Error handling

The streaming loop at `src/main.rs:287` retries on `ErrorKind::Interrupted`, but the initial `r.read_line(&mut line)` at line 260 returns an error immediately on `EINTR`.

### 14. CLI ergonomics & edge cases (`set-monitor-passphrase` echo, `-c`/`-h`/`--help` usernames)

- **Locations:** `src/main.rs:31, 58-81, 195-213`, `src/users.rs:740`
- **Category:** Security usability, CLI edge cases

1. `set-monitor-passphrase` calls `read_stdin_line()` instead of `read_monitor_phrase()`, so running it interactively in a terminal echoes the pass phrase in plaintext on screen (even though `read_monitor_phrase` with TTY echo-off is already in `src/main.rs`).
2. `add-user` allows any 1–64 printable ASCII user name, including `-c`, `-h`, and `--help`. Because `main()` intercepts `-h`/`--help` globally and `parse_args()` intercepts `-c` everywhere with no `--` end-of-options support, a user named `-c`, `-h`, or `--help` can be added but can never be removed via `remove-user`.

### 15. Unix monitor lockdir open lacks `O_NOFOLLOW | O_DIRECTORY`, and error cleanup can strand `path`

- **Locations:** `src/monitor/unix.rs:53, 136-148, 178-183, 222`
- **Category:** Security hardening, error cleanup

1. `lock_attempt` checks `symlink_metadata(lockdir)` (line 208) and then calls `File::open(lockdir)` (line 222). While the subsequent `(dev, ino)` comparison catches a symlink swap to a regular file/dir, in a shared writable directory an attacker swapping `lockdir` for a symlink to a FIFO between lines 208 and 222 would block `File::open` indefinitely. Opening with `OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)` closes that window completely.
2. At `src/monitor/unix.rs:53`, `format!(".{}", name.to_string_lossy())` is lossy for non-UTF-8 `OsStr` library inputs; building an `OsString` avoids lossy replacement.
3. If `std::fs::hard_link(&sock, path)` succeeds (`src/monitor/unix.rs:136`) and `remove_file(&sock)` or `symlink_metadata(path)` then fails, the `Err(e)` cleanup (`lines 178-182`) removes `lockdir/s` and `lockdir` but leaves the newly published `path` behind.

### 16. Code quality, minor HTTP edge cases, and maintainability nits

- **Detached purger task leaks `AppState` for library callers (`src/app.rs:310-342`):** `spawn_purger` holds a strong `AppState` (SQLite connection, upstream client pool, `EventQueue`) forever until the Tokio runtime drops. Documented on `build_router`, but holding a `Weak` or accepting a shutdown signal would avoid resource leaks in multi-router library/test usage.
- **Redundant work in `record_event` and `is_reserved_path` (`src/app.rs:216-265`, `src/util.rs:126-146`):**
  - `edge_trust` is now synchronous (zero `.await`s), so computing `client_key(..., false)` provisionally and then locking `pending.ev` to overwrite `ip` is unnecessary — computing `edge_trust` before constructing `pending` saves an allocation and a mutex lock on every trusted request.
  - `is_reserved_path` allocates a `Vec<u8>` on every request even when the path contains no `%`, and is called twice per proxied request (`record_event` and `proxy_or_login`, plus a third time in `DailyCounts::record` for `LoginPage`).
- **Unnecessary write lock on every DB open (`src/users.rs:40-60, 552-553`):** `open()` runs `PRAGMA journal_mode = WAL` and `PRAGMA user_version = 2` unconditionally on every read-write open (`serve`, `remove-user`, `add-user`), acquiring a SQLite write lock even when WAL mode, schema tables, and `user_version` are already set.
- **`DUMMY_PHC` double-hashes on first unknown user (`src/users.rs:229-230, 980`):** Lazy-initializing `DUMMY_PHC` via `hash_normalized_phrase` causes the very first unknown-user login to run two Argon2 hashes instead of one. Using a precomputed constant PHC string (or initializing at startup) avoids this.
- **Additional forwarding headers (`src/util.rs:527-558`):** `strip_forwarding_headers` strips a strong denylist, but does not strip `cf-visitor` (often checked by apps for `{"scheme":"https"}`), `x-original-url`, or `x-rewrite-url` (honored by several frameworks for path rewriting).
- **`strip_hop_by_hop` ignores `Connection` headers with obs-text (`src/util.rs:490`):** Uses `hv.to_str()`, whereas `strip_session_cookie` operates on raw bytes so an obs-text byte in one token cannot hide other tokens.
- **`rewrite_cache_control` fallback (`src/util.rs:265-267`):** `if let Ok(v) = HeaderValue::from_str(&out)` currently always succeeds because `to_str()` only accepts ASCII, but using `.unwrap_or_else(|_| HeaderValue::from_static("private"))` guarantees `Cache-Control: private` can never be silently dropped if the parsing logic changes.
- **`cross_site` default-port `Origin` vs `Host` (`src/util.rs:458-481`):** Comparing `u.authority().as_str()` directly against `host` rejects valid default-port equivalents (e.g., `Origin: https://example.com` with `Host: example.com:443`) when `Sec-Fetch-Site` is absent.
- **`Expect: 100-continue` forwarding (`src/proxy.rs:118-135`):** Hyper's server answers `100 Continue` locally as soon as hyper's client polls `RequestBody`, while `Expect: 100-continue` is still forwarded verbatim to upstream alongside the body. Stripping `expect` (or rejecting unknown `Expect` values with 417) avoids confusing upstreams.
- **Client upload idle timeout reports 502 and logs `UPSTREAM_FAILED` (`src/proxy.rs:207-209, 374-377`):** A client stalling mid-upload surfaces as `502 Bad Gateway` and logs `upstream request failed`, blaming upstream for a client timeout (`408 Request Timeout` would be more accurate and avoid polluting upstream error logs).
- **Authenticated `OPTIONS *` (`src/proxy.rs:99-105`):** Returns `502 Bad Gateway` because `Uri::from_parts` rejects combining scheme+authority with `"*"`. Failing closed is safe, though `400`/`501` would be clearer.
- **`write_default` partial file on write error (`src/settings.rs:246-255`):** If `write_all` or `sync_all` fails (e.g., `ENOSPC`), the partially written `config.toml` is left on disk, causing a subsequent `write-config` to refuse with `"already exists"`.
- **Unused parameterization / redundancy:**
  - `src/passphrase_file.rs:109`: `write_monitor_file(path, phrase, label)` always receives `"monitor"`.
  - `src/app.rs:55`: `DefaultBodyLimit::max(LOGIN_BODY_LIMIT)` is redundant for `POST` because `login_body_deadline` already caps via `to_bytes(body, LOGIN_BODY_LIMIT)`.
  - `src/app.rs:269`: `POST /robots.txt` returns `405 Method Not Allowed` with no `Cache-Control` header (`wsb_path` is false).
  - `src/auth.rs:106`: `form.phrase` is wrapped in `Zeroizing`, but the raw URL-encoded POST body in `login_body_deadline`'s `Bytes` buffer (`src/app.rs:129-131`) is not zeroized (worth noting given the codebase's care elsewhere around avoiding unzeroized heap copies).
  - `src/monitor/conn.rs:1050`: `assert!(!TcpStream::connect(addr).is_err())` -> `assert!(TcpStream::connect(addr).is_ok())`.
  - `tests/cli.rs:70`: duplicates `sha256_hex` already defined in `tests/common/mod.rs:483`.

---

## Documentation & Comments

1. **`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` fails with 3 broken/private intra-doc links:**
   - `src/monitor/mod.rs:10`: unresolved link `[`MonitorAuth`]` (should be `[`crate::monitor_auth::MonitorAuth`]`).
   - `src/monitor/mod.rs:28`: unresolved link `[`DailyCounts`]` (private item in `daily`).
   - `src/monitor/conn.rs:140`: public doc on `spawn_monitor` links to private `MONITOR_MAX_PENDING_AUTH`.
2. **Stale comments and terminology:**
   - `src/users.rs:1485`: `// A version-1 db opens read-only and read-write.` — `SCHEMA_VERSION` is `2`.
   - `src/util.rs:372`, `src/settings.rs:157`, `tests/login.rs:9`, `tests/proxy.rs:869`, `tests/common/mod.rs:222, 511`: refer to `edge_secret` as an "edge pass phrase" / "pass-phrase hash files" (`edge_phrase`, `EDGE_PHRASE`).
   - `src/app.rs:216-218`: comment justifies provisional `ip` assignment by claiming the client could be cancelled during the edge check, which is no longer async.
   - `src/monitor/mod.rs:226` (*"and off Unix"*), `src/upstream.rs:5, 157`, `src/main.rs:497`, `src/monitor/unix.rs:308`: leftover cross-platform comments and `#[cfg(all(test, unix))]` attributes in a Unix-only crate (`src/lib.rs:5-6`).
   - `tests/proxy.rs:183`: comment says `~100 KiB header` while `spawn_raw_upstream` sends 1 MiB (`"x".repeat(1024 * 1024)`).
   - `tests/proxy.rs:1048`: assertion message says `"post-504 bytes reached upstream"` in `stalled_upload_502_closes_both_sides` (a 502 test).
   - `src/proxy.rs:669, 682, 744, 817` and `tests/common/mod.rs:744`: comments cite transient review/item numbers (`(9.5a)`, `(9.5b)`, `(review 9, finding 3)`, `Item 3/5`) rather than self-contained invariant descriptions.

---

## Test Coverage & Quality

The test suite (167 unit tests + 61 integration tests, running in ~15s) is strong, especially around request cancellation, rate-limit atomicity, session durability, cookie/header scrubbing, and unix monitor socket locking. Key coverage gaps and quality improvements:

1. **Upstream stalls reading request body (Phase 1 hang):** Add an integration test where a raw upstream accepts a large `POST` and stops reading without replying, verifying the request terminates cleanly and frees the upstream permit.
2. **Watchdog exit code on monitor failure:** Add a test verifying `serve` shuts down with a non-zero exit status when the monitor accept thread fails/panics.
3. **Relative unix monitor socket in writable dir:** Add a unit test calling `bind_unix_monitor(Path::new("monitor.sock"))` (or changing to a `0777` dir / testing `parent_dir`) so the default-config warning path is actually exercised.
4. **Malformed authority validation:** Add tests for `Host: :80`, `Host: []`, `Host: [::1]foo`, and config validation of `upstream = "http://:3000"`, `http://127.0.0.1:abc`, `http://127.0.0.1:99999`, `http://127.0.0.1:`.
5. **End-to-end `cookie_secure = true` integration test:** Currently `spawn_proxy_serve` hardcodes `cookie_secure: false` (`tests/common/mod.rs:248`). Add an integration test exercising `__Host-wsb_session`, `Secure`, `X-Forwarded-Proto: https`, and rejection of `Origin: http://...` through the full router.
6. **`web-safe-block monitor` CLI over TCP and error paths:** Test `monitor` against a TCP `monitor_addr`, busy-monitor refusal (`{"error":"another monitor is already connected"}`), throttled refusal, and clean server close (exit 0).
7. **Expired session on `POST /__wsb/logout`:** Test logging out with an expired session still in memory before the purge interval runs.
8. **`EdgeAuth` unreadable / malformed / dangling symlink in `serve`:** Test `serve` startup behavior when `edge_secret` is malformed, mode `0000`, or a dangling symlink.
9. **Timing-based synchronization in tests:** Several tests rely on fixed sleeps to assume a spawned task reached a lock or completed work (`src/auth.rs:772, 938, 994, 1012`, `src/monitor/conn.rs:831, 850`, `tests/sessions.rs:130`, `tests/proxy.rs:380`). Replacing fixed sleeps with explicit readiness signals/polling where feasible will reduce flakiness under load.
