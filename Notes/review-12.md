# Code Review 12 — Full End-to-End Review

## Executive Summary

After eleven rounds of hardening, `web-safe-block` is remarkably clean, disciplined, and well-tested: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, and all 257 tests (175 lib, 4 bin, 15 cli, 12 login, 9 monitor, 32 proxy, 10 sessions) pass cleanly.

A skeptical, line-by-line review nonetheless uncovered **two high-severity concurrency/UB bugs** (both introduced by recent fixes), **six medium-severity correctness, security-consistency, and robustness bugs**, plus several performance, maintainability, documentation, and test-quality issues. The most important findings are:

1. **Monitor client-reaper race leaves finished/rejected client sockets open indefinitely**, and panicking client threads never wake the reaper (`src/monitor/conn.rs`).
2. **Data race / Undefined Behavior in `prompt_signals::install`**: the signal handler is installed *before* `PREV[i]` is written (`src/main.rs`).
3. **`MonitorAuth::load` silently disables monitor authentication on a dangling symlink**, unlike `EdgeAuth::load` and `UserStore::open` (`src/monitor_auth.rs`).
4. **`EventQueue::push` still panics on extreme clock values** via `UNIX_EPOCH + Duration::from_secs(now)` (`src/monitor/queue.rs`).
5. **Cross-site POST checks on `/__wsb/login` run *after* buffering and parsing the form body**, allowing cross-site POSTs to hold connections for 15s and misclassify as `415`/`422`/`408` (`other`) instead of `403` (`forbidden`) (`src/app.rs`, `src/auth.rs`).
6. **`cross_site` `Origin` parsing accepts signed ports such as `https://example.com:+443`**, inconsistent with `valid_authority` (`src/util.rs`).

---

## High-Severity Findings

### 1. Monitor client-reaper race leaves client sockets open indefinitely (and panics never wake the reaper)

- **Locations:** `src/monitor/conn.rs:211-224, 249-286, 319-330, 349-368`
- **Category:** Concurrency / logic correctness, resource leak

When a monitor client is accepted, `accept_loop` clones the socket (`registered = stream.try_clone().ok()`) and stores it in `shared.clients: Mutex<Vec<ClientEntry>>` so `Monitor::shutdown()` can call `shutdown(Both)` on blocked streams. The spawned client thread then does:

```rust
let spawned = thread::Builder::new()
    .name("wsb-monitor-conn".into())
    .spawn(move || {
        serve_authenticated(stream, auth, &conn_events, &pending, &conn_shared);
        wake_reaper(&conn_shared);
    });
```

And `accept_loop` blocks in `libc::poll(..., -1)` (infinite timeout) and reaps finished threads via `reap_clients`:

```rust
fn reap_clients(shared: &Shared) {
    let mut clients = shared.clients.lock_or_recover();
    let mut i = 0;
    while i < clients.len() {
        if clients[i].handle.is_finished() {
            let h = clients.swap_remove(i);
            if h.handle.join().is_err() { ... }
        } else {
            i += 1;
        }
    }
}
```

**Three compounding bugs:**

1. **Lost wakeup / stuck socket EOF:** `wake_reaper(&conn_shared)` runs *inside* the client thread before the thread returns, tears down TLS, and sets its `JoinHandle` finished state. When the wake byte unblocks `accept_loop` on another core, `accept_loop` drains the wake socket, loops back to `reap_clients`, and observes `clients[i].handle.is_finished() == false`. It then re-enters `libc::poll(..., -1)` and sleeps indefinitely — until another monitor client connects or `serve` shuts down. Because `ClientEntry.stream` still holds a `dup()`ed file descriptor for that client socket, **the kernel never sends TCP FIN / Unix EOF to the peer** even after the handler wrote `{"error":"authentication failed"}` or `{"error":"another monitor is already connected"}` and dropped its own `stream`. Any client waiting for EOF (scripts, `nc`, or test readers) hangs until its timeout expires or forever.
2. **Panics never wake the reaper:** `wake_reaper(&conn_shared)` is called sequentially after `serve_authenticated` / `serve_monitor` rather than inside a `Drop` guard. If either panics, the reaper is never woken, leaking the `JoinHandle` and cloned socket fd until the next connection.
3. **Joining under the `clients` lock:** `reap_clients` calls `h.handle.join()` while holding `shared.clients.lock_or_recover()` (`src/monitor/conn.rs:212-219`).

**Recommendation:**
- Store the shutdown stream handle in an `Arc<Mutex<Option<Box<dyn MonitorStream>>>>` shared with the client thread alongside an `Arc<AtomicBool>` (`done`).
- Put a `Drop` guard at the top of each client thread that: (1) clears and drops the shared stream clone immediately (so peer EOF never depends on reaper scheduling), (2) sets `done.store(true, Ordering::Release)`, and (3) calls `wake_reaper(&conn_shared)`.
- In `reap_clients`, pop/remove entries where `done.load(Ordering::Acquire) || handle.is_finished()` into a local `Vec`, drop the `shared.clients` mutex guard, and then `join()` the collected handles.

---

### 2. Data race / Undefined Behavior in `prompt_signals::install`

- **Locations:** `src/main.rs:373-463` (specifically lines `401-422`, `428-447`, `451-462`)
- **Category:** Memory safety (`unsafe`), signal handling

`prompt_signals::install` documents that *"both slots are fully written before any handler can run"*, but installs the signal handler **before** writing `PREV[i]`:

```rust
if libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) == 0 {
    *PREV[i].0.get() = Some(prev);
}
```

If `sig` arrives in the window between `sigaction` (line 442) and the write to `PREV[i]` (line 443), `handle(sig)` reads `*PREV[i].0.get()` while `install()` is writing it — an unsynchronized read/write through `UnsafeCell` (Rust UB and a real race).

Additional signal-handling hazards in the same module:
- `sa.sa_mask` is left empty (`libc::sigemptyset`, line 433). If `SIGTERM` arrives while `handle(SIGINT)` is executing, `handle` is re-entered concurrently.
- `handle` invokes `tcsetattr`, `sigaction`, `signal`, and `raise` without saving and restoring `errno`, which can clobber `errno` if a previous custom disposition returns.
- Line 439 checks `prev.sa_sigaction == libc::SIG_IGN` without checking `(prev.sa_flags & libc::SA_SIGINFO) == 0`.
- `ORIG_TERMIOS` is never cleared in `restore()` (benign while no handler is installed, but leaves stale state between prompts).

**Recommendation:**
- Block all four `SIGNALS` with `sigprocmask(SIG_BLOCK, ...)` for the duration of `install()` and `restore()` (restoring the previous mask on exit), write `*PREV[i].0.get() = Some(prev)` *before* installing `sa` (clearing it on `sigaction` failure), add all four `SIGNALS` to `sa.sa_mask`, and save/restore `errno` inside `handle`.

---

## Medium-Severity Findings

### 3. `MonitorAuth::load` silently disables authentication on a dangling symlink

- **Locations:** `src/monitor_auth.rs:56-69` (compare `src/edge_auth.rs:121-135`, `src/passphrase_file.rs:42-47`, `src/users.rs:488-499`)
- **Category:** Security, fail-closed startup validation

`EdgeAuth::load`, `users::open`, and `passphrase_file::write_private_atomic` all explicitly detect dangling symlinks and fail closed. `MonitorAuth::load` does not:

```rust
let text = match std::fs::read_to_string(path) {
    Ok(t) => t,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
};
```

If `monitor-passphrase` is a dangling symlink:
- On a **unix-socket monitor**, `MonitorAuth::load` returns `Ok(None)` and `serve` silently starts with monitor passphrase authentication **disabled** — no error and no warning.
- On a **TCP monitor**, `serve` fails with the misleading message *"is a TCP port, which needs a monitor pass phrase; create one with..."* instead of reporting the dangling symlink.

**Recommendation:** On `ErrorKind::NotFound` in `MonitorAuth::load`, check `if std::fs::symlink_metadata(path).is_ok()` and return an error naming the dangling symlink, matching `EdgeAuth::load`.

---

### 4. `EventQueue::push` panics on extreme clock values

- **Locations:** `src/monitor/queue.rs:81-87` (compare `src/monitor/daily.rs:159-160`, `src/util.rs:707-723`)
- **Category:** Logic correctness, panic safety

`DailyCounts::report_for` was updated to format timestamps with `rfc3339_secs(u64)` and `ymd(u64)` so extreme clocks never panic on `SystemTime`'s `i64` range. However, `EventQueue::push` was missed:

```rust
let now = (self.clock)();
ev.time = rfc3339(UNIX_EPOCH + Duration::from_secs(now));
```

If `now` exceeds `i64::MAX` seconds, `UNIX_EPOCH + Duration::from_secs(now)` panics inside `EventQueue::push`. Worse, because `PendingEvent::drop` calls `self.events.push(...)` (`src/app.rs:190`), a panic here during unwinding aborts the process.

Related minor edge case: `util::ymd(days: u64)` casts `days as i64` (`src/util.rs:721`), silently wrapping values `>= 2^63` to negative dates (e.g., `ymd(u64::MAX) == "1969-12-31"`). While `now / 86_400` in `DailyCounts` always fits in `i64`, `ymd`'s signature accepts `u64` without clamping or taking `i64`.

**Recommendation:** Replace `rfc3339(UNIX_EPOCH + Duration::from_secs(now))` with `rfc3339_secs(now)` in `src/monitor/queue.rs:84` (and remove the unused `UNIX_EPOCH` / `rfc3339` imports in `queue.rs` if no longer needed).

---

### 5. Cross-site POST checks run *after* buffering and parsing the login body

- **Locations:** `src/app.rs:49-55, 139-167`, `src/auth.rs:97-111`
- **Category:** Security observability, resource usage

For `POST /__wsb/login`, the middleware and extractor order is:
1. `login_body_deadline` buffers up to `LOGIN_BODY_LIMIT` (4 KiB), waiting up to `request_body_timeout` (15s).
2. Axum's `Form<LoginForm>` extractor validates `Content-Type: application/x-www-form-urlencoded` and deserializes the fields.
3. `login()` finally runs `if cross_site(&headers, state.config.cookie_secure) { return forbidden(); }`.

Consequences:
- A cross-site `POST /__wsb/login` with a non-form `Content-Type` (e.g., `text/plain` from a cross-origin `<form enctype="text/plain">` or `fetch`, or `application/json`) or missing `phrase` field returns `415` or `422` and is recorded as `EventKind::Other` rather than `403` (`EventKind::Forbidden`), skewing `daily_counts.forbidden`.
- A cross-site `POST /__wsb/login` that stalls sending its body ties up a connection slot for up to `request_body_timeout` (15s) and returns `408` instead of failing immediately with `403` on the headers alone.

**Recommendation:** Check `cross_site` in a small route middleware layered *outside* `login_body_deadline` (or shared between `POST /__wsb/login` and `POST /__wsb/logout`), rejecting cross-site POSTs with `403` (`EventKind::Forbidden`) before reading any request body.

---

### 6. `cross_site` `Origin` validation accepts malformed signed ports (`+443`)

- **Locations:** `src/util.rs:469-531` (compare `src/util.rs:648-689`)
- **Category:** Data validation consistency

`valid_authority` (`src/util.rs:685-689`) explicitly rejects signed ports (`example.com:+80`, `[::1]:+80`) because `http::uri::Authority` accepts `+` in authority strings and Rust's `u16::from_str` accepts a leading `+`.

However, `cross_site` validates `Origin` via `origin.parse::<Uri>()` and passes `u.authority().as_str()` directly to `authority_parts()`, which calls `p.parse::<u16>()` without `valid_port` or `valid_authority`:

```rust
match s.split_once(':') {
    Some((h, p)) => Some((h, Some(p.parse::<u16>().ok()?))),
    None => Some((s, None)),
}
```

As a result, `Origin: https://example.com:+443` with `Host: example.com` parses as `Some(("example.com", Some(443)))` and is accepted as same-origin despite failing `valid_authority`. (Similarly, `authority_parts` compares IPv6 literal text literally rather than via `Ipv6Addr`, so non-canonical equivalent IPv6 origins fail closed.)

**Recommendation:** Gate `Origin`'s authority through `valid_authority(a.as_str())` (or use `valid_port` inside `authority_parts`), and optionally compare bracketed IPv6 literals via `Ipv6Addr` equality.

---

### 7. `passphrase_file` edge cases: trailing blank lines and misclassified `EACCES` symlinks

- **Locations:** `src/passphrase_file.rs:42-47, 84-95`
- **Category:** Data validation, error handling

1. **`single_line` contradicts its documented contract (`src/passphrase_file.rs:84-95`):**
   Its doc states *"no leading/trailing blank lines, nothing after the first line terminator"*, but line 87 uses `text.trim_end_matches(['\r', '\n'])`, which strips arbitrarily many trailing blank lines (`"sha256:...\n\n\n"` is accepted). Stripping at most one trailing `\n` (and an optional preceding `\r`) matches the documented contract.
2. **`write_private_atomic` misclassifies unreadable symlink targets as dangling (`src/passphrase_file.rs:42-47`):**
   ```rust
   if !path.exists() && std::fs::symlink_metadata(path).is_ok() {
       return Err(format!("{} is a dangling symlink; refusing to replace it", path.display()));
   }
   ```
   `Path::exists()` returns `false` on *any* `stat` error — including `EACCES` (symlink pointing into an unreadable directory) or `ELOOP` (symlink cycle) — producing a misleading *"dangling symlink"* message. Checking `matches!(std::fs::metadata(path), Err(e) if e.kind() == ErrorKind::NotFound)` is exact. (Same pattern appears in `src/users.rs:488-499`.)

---

### 8. Library-API robustness (`session_ttl` overflow panic) and missing `TCP_NODELAY` on upstream client

- **Locations:** `src/auth.rs:285`, `src/state.rs:215-217`
- **Category:** Error handling, performance

1. **Unchecked `SystemTime::now() + state.config.session_ttl` (`src/auth.rs:285`):**
   `Config` is public, and elsewhere the crate carefully defends against library callers bypassing `settings::load` (`max_buf_size.max(8192)`, `upstream_max_buf_size.max(8192)`, loopback re-check in `bind_monitor`, `Option` in `Upstream::request_base`). Yet `SystemTime::now() + state.config.session_ttl` panics if a library caller passes a huge `Duration` (e.g., `Duration::MAX`). Using `SystemTime::now().checked_add(state.config.session_ttl)` and returning `login_error` on `None` prevents panics.
2. **Upstream `HttpConnector` leaves `TCP_NODELAY` disabled (`src/state.rs:215-217`):**
   `src/server.rs:87` explicitly sets `stream.set_nodelay(true)` on accepted client sockets, but `AppState::new` uses `HttpConnector::new()` whose default is `nodelay: false` (`hyper-util` 0.1.21). On Linux TCP upstreams, Nagle's algorithm combined with delayed ACK can add 40ms stalls whenever request headers and a small body are sent in separate writes. Calling `connector.set_nodelay(true)` matches the server side and removes this latency hazard.

---

## Low-Severity, Performance & Maintainability Findings

### 9. Idle monitor shutdown still waits up to 1s and writes a spurious heartbeat

- **Locations:** `src/monitor/conn.rs:123-136, 587-610`, `src/monitor/queue.rs:114-126`
- **Category:** Shutdown responsiveness, cleanliness

- `close_client_streams` cuts blocked socket reads/writes immediately, but an idle connected monitor sits in `events.pending(IDLE_CHECK)` (1-second `Condvar::wait_timeout_while`). Because `Monitor::signal()` does not notify `events.ready`, orderly shutdown waits up to 1s when an idle monitor is attached.
- Once `events.pending` returns empty after `close_client_streams` ran `shutdown(Both)`, `serve_monitor` does not check `shared.shutdown` before calling `read_eof()`, which sees EOF, flips `half_closed = true`, and calls `probe()` — needlessly serializing and trying to write a JSON `heartbeat` line to a shut-down socket.

**Recommendation:** Add `EventQueue::wake(&self)` (`self.ready.notify_all()`) invoked from `Monitor::signal()` (store `Arc<EventQueue>` in `Shared` or pass a wake hook), and check `if shared.shutdown.load(Ordering::SeqCst) { break; }` immediately after `events.pending(IDLE_CHECK)`.

---

### 10. Avoidable hot-path heap allocations

- **Locations:** `src/app.rs:172-193`, `src/sessions.rs:188-199`, `src/main.rs:192-197`
- **Category:** Performance, memory hygiene

- **`PendingEvent::drop` clones `Event` on every HTTP request (`src/app.rs:187-193`):** Right as `PendingEvent` is being destroyed, `drop` calls `.clone()` on `Event` — heap-cloning `ip`, `method`, `path`, `user`, `user_agent` on every single request. Storing `Mutex<Option<Event>>` and calling `.take()` inside `Drop` eliminates all of those allocations.
- **`reload_sessions` clones every per-user key vector (`src/sessions.rs:192-199`):** `for keys in by_user.values() { let mut keys = keys.clone(); ... }` can iterate `for mut keys in by_user.into_values()` (and use `sort_unstable_by`), avoiding unnecessary vector clones on every 60s reload.
- **`read_line_from` copies the passphrase twice (`src/main.rs:192-197`):** `buf` is already `Zeroizing<Vec<u8>>`; converting via `String::from_utf8(std::mem::take(&mut *buf))` avoids allocating a second heap buffer for the secret.

---

### 11. Code quality, minor CLI, and maintainability nits

- **Double `open_lockdir()` on `AlreadyExists` (`src/monitor/unix.rs:244-258`):** When `DirBuilder::create(lockdir)` returns `AlreadyExists`, line 249 opens `lockdir` with `O_NOFOLLOW | O_DIRECTORY`, immediately drops the `File`, and line 255 opens it a second time. Removing the redundant open eliminates a syscall and narrows the TOCTOU window.
- **Byte-count message inaccuracy for bare relative unix monitor socket (`src/monitor/unix.rs:67`):** When `path` is `"monitor.sock"`, `parent_dir` returns `"."`, making `tmp` `"./.monitor.sock/s"` (5 bytes longer than `path`, not 3). The `>= SUN_PATH_MAX` check itself is exact; only the error text hardcodes `"3 bytes longer"` / `SUN_PATH_MAX - 4`.
- **Implicit `Cache-Control: no-store` on `Set-Cookie` redirects (`src/auth.rs:361-376, 424-433`):** `login_redirect` sets `Cache-Control: no-store` explicitly (`src/auth.rs:51`), while `login` and `logout` 303 redirects — which carry `Set-Cookie` — rely implicitly on `record_event`'s `if wsb_path` fallback (`src/app.rs:287`). Setting `Cache-Control: no-store` directly in `login` and `logout` makes this security invariant local and self-enforcing.
- **`-h`/`--help` intercepted as `-c` value (`src/main.rs:32`):** Checking `args.iter().any(|a| a == "-h" || a == "--help")` before `parse_args` treats `-c -h` as `--help` rather than a config path named `-h`.
- **Broken-pipe panic in `list-users` and `generate-edge-secret` (`src/main.rs:154, 240`):** `println!` panics when piped to a consumer that closes early (e.g., `web-safe-block list-users | head -n 1`), whereas `stream_monitor` handles write errors cleanly.
- **Unused test constant (`tests/common/mod.rs:516`):** `pub(crate) const EDGE_SECRET` is never referenced anywhere (`tests/login.rs:69` defines its own local `secret`).

---

## Documentation & Comments

1. **Stale atlas descriptions (`Notes/atlas/data.mjs`, `Notes/atlas/SYSTEM.md`):**
   - `Notes/atlas/data.mjs:67` (`SYSTEM.md:20`) still says `"The file is read lazily once"` for `edge_secret`, contradicting `data.mjs:109` (`SYSTEM.md:92`) and `src/edge_auth.rs` (eagerly loaded at startup).
   - `Notes/atlas/data.mjs:204` (`Operator` node) lists 7 commands and omits `generate-edge-secret`.
   - `Notes/atlas/data.mjs:12` stats still say `230 tests` (now 257 tests).
   *(Remember to edit `Notes/atlas/data.mjs` and regenerate via `bun`/`node Notes/atlas/build.mjs`.)*
2. **Remaining stale comments in source/tests:**
   - `src/util.rs:383`: `client_ip` doc still says `"without a passphrase file"` instead of `"without an edge secret file"`.
   - `src/proxy.rs:869`: cites transient `"the 9.5b fix"`.
   - `tests/common/mod.rs:514-515`: doc on unused `EDGE_SECRET` still describes the removed edge-passphrase strength rule.
   - `tests/common/mod.rs:774`: cites transient `"item-3/5 tests"`.

---

## Test Coverage & Quality

The test suite (257 tests, ~14s total) has very strong coverage of proxy timeouts, request cancellation, session persistence, rate limiting, and CLI flows. Remaining reliability and coverage gaps:

1. **Port 8080 collision hazard in `cli_unix_monitor_warns_on_writable_dir` (`tests/cli.rs:475-491`):** Unlike every other `serve` CLI test, this test leaves `listen_addr` at the default `127.0.0.1:8080`. It will fail with `EADDRINUSE` whenever port 8080 is occupied on the host. Set `listen_addr = "127.0.0.1:0"`.
2. **Monitor client-reaper EOF regression test:** Add a test that sends a wrong passphrase (or times out auth) against an authenticated monitor and verifies the client receives immediate EOF without any second client connecting, repeated in a loop to catch the `wake_reaper`/`is_finished()` race (Finding 1).
3. **`MonitorAuth::load` dangling symlink test:** Add unit and `serve` CLI tests confirming a dangling `monitor-passphrase` symlink fails startup rather than silently disabling auth on a unix socket (Finding 3).
4. **`EventQueue::push` extreme clock test:** Test `EventQueue::with_clock` with `u64::MAX` (current `monitor_survives_huge_clock_jump` only uses `10_000_000_000 * DAY`, which stayed below `SystemTime`'s `i64` panic ceiling and missed Finding 4).
5. **Cross-site POST with non-form `Content-Type` / malformed body:** Verify `POST /__wsb/login` with `Sec-Fetch-Site: cross-site` and `Content-Type: text/plain` returns `403` and records `EventKind::Forbidden` (Finding 5).
6. **`Origin` signed-port rejection in `cross_site_cases`:** Add a case for `Origin: https://example.com:+443` with `Host: example.com` (Finding 6).
7. **Interactive TTY prompt & `prompt_signals` coverage:** `read_monitor_phrase`, `prompt_signals`, and `set-monitor-passphrase`'s double-entry confirmation (`src/main.rs:208-214, 329-463`) currently have zero automated tests. On Unix, a small PTY-backed test (using `openpty`) can verify echo-off, mismatch refusal, and `SIGINT` termios restoration end to end.
8. **Fixed sleeps in cancellation tests (`src/auth.rs:793, 959, 1015, 1033`):** The four remaining `200ms` settle sleeps are documented, but remain the main latency/timing-sensitivity risk in the unit suite.
