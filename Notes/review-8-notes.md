## Notes from the eighth review code implementation

This covers every item in `Notes/review-8.md`. Items 1–9 were done first, then item 10 (docs, deduplication, file splits, test hygiene).

Decisions:

- **Item 1 — `config.toml` secrecy.**
  - `write-config` now creates the file with mode 0600 on Unix.
  - `settings::load` warns whenever `config.toml` is readable or writable by group or other users. It warns even when `edge_secret` is empty, because the README already advises 0600 and a writable config is dangerous on its own. The message format matches users.db. It never chmods.
  - `users::warn_if_files_exposed(&[PathBuf])` is the single-file form of the check. `warn_if_exposed(db)` still covers the db and its `-wal`/`-shm` files. `MonitorAuth::load` now uses the single-file form, so it no longer stats `monitor-passphrase-wal`/`-shm` (item 9.3).
  - `Settings` has a hand-written `Debug` that prints `edge_secret` as `<redacted>` or `<empty>`. `RawSettings` no longer derives `Debug`.
  - Not done on purpose: wrapping `edge_secret` in `Zeroizing`. The secret has to stay in `Config` for the whole life of the process, and the TOML text and parser copies hold it too, so zeroizing one copy protects nothing.
- **Item 2 — cancelled requests.**
  - `record_event` now builds the event up front inside an `Arc<PendingEvent>`, and the event is pushed when the last `Arc` drops. Until the handler finishes, the event reads `kind: other`, `status: 499` (client closed request).
  - Handlers receive an `EventSlot`, which holds a `Weak` reference so it keeps nothing alive. This matters because proxied requests hand their extensions on to the hyper client. Two calls:
    - `provisional(kind, status, user)` sets the outcome to report if the request is cancelled.
    - `hold()` keeps the event from being pushed while a blocking closure finishes.
  - Normal requests are recorded exactly as before.
  - Login:
    - The phrase goes into `Zeroizing` on the first line of the handler, so every early return and every cancellation wipes it.
    - A `Reservation` drop guard holds the per-IP and global reservations. Dropping it refunds both, unless `keep()` marked the attempt as a real failure. This replaces all the hand-written refund calls.
    - The `Reservation` and the event hold move into the lookup closure. If the phrase is wrong, the closure itself keeps the failure and sets `login_failed`/401. A client that disconnects during the hash or the 1 s `fail_delay` is therefore still counted and reported.
    - A login cancelled while it waits for the hash slot made no guess, so it is refunded.
    - On success, the session write, the login line on stdout, and the refund all happen inside the save closure. A committed session is therefore always logged and refunded. If the save fails there, the event becomes `login_error`/500.
  - A proxied request aborted before the upstream answers is reported as `proxied` with status 499.
- **Item 3 — monitor auth throttle.**
  - `MonitorAuth` now has a shared failure budget: `GlobalBudget`, 20 failures per 15 minutes. The limit is set by the `max_failures` field, which tests can change.
  - A slot is reserved before hashing. When the budget is spent, the attempt gets `{"error":"too many failed monitor logins; try again later"}` without touching the Argon2 slot. A success refunds its slot.
  - Read failures (timeout, EOF, over-long line, bad UTF-8) also use up a slot, so sending slow junk cannot get around the budget.
  - The trade-off: any local process can lock out the real monitor for up to 15 minutes. The README says so and recommends the unix socket. The startup line for a TCP monitor now adds `(a unix:/path monitor socket avoids local TCP exposure)`.
  - A write timeout is set before `auth_required` is sent, and the read timeout is cleared after a successful login.
  - Argon2 errors in `verify` are logged (throttled) and fail closed instead of being silently treated as `false`.
- **Item 4 — rate-limit ordering.**
  - Login now checks in this order:
    1. `attempt_allowed`: prune the key's old entries and check its count. Nothing is inserted or evicted.
    2. The global reserve.
    3. `reserve_attempt`, which inserts or evicts and returns the `Instant` it recorded. If the key reached its cap in the meantime (`None`), the global slot is refunded and the answer is a 429.
  - A spray of new IPs while the global budget is spent never reaches `failures`, so it cannot evict real entries or trigger O(N) scans.
  - `refund_attempt` removes the exact `Instant`, like `GlobalBudget::refund`. This closes the "pops the newest entry" item carried over from review 6.
- **Item 5 — line caps and the pass-phrase file.**
  - One rule everywhere: a line is at most 1024 bytes, not counting its LF or CRLF terminator. It applies to the monitor auth line (`read_auth_line`, which can now be unit-tested), `set-monitor-passphrase`, and `add-user`.
  - `read_stdin_line` wraps its buffer in `Zeroizing` from the start and allocates it up front. So does `read_auth_line`. `read_stdin_line` also retries on `Interrupted`.
  - `monitor_auth::parse` accepts only a 32-character lowercase hex salt and a 64-character lowercase hex hash, which is exactly what `new_salt`/`hash_phrase` write. Any other file is rejected at startup instead of silently refusing every phrase.
- **Item 6 — monitor queue.**
  - A new counter, `in_flight_evicted`, counts events evicted after `pending()` handed them out but before the `ack()`. An ack clears it, and a disconnect adds it to `dropped_unseen`. Every overwritten event is now counted somewhere.
  - `PROBE_WAIT` is skipped when the batch was full (`MAX_BATCH`), so bursts drain without the 100 ms pause.
  - Remaining risk, noted in a comment: a client that closes in the middle of a burst may have one full batch acked that it never read.
- **Item 7 — hardening.**
  - `require_edge_secret` now runs before `validate_host`. A direct request without the edge header always gets a 403 `forbidden`, however broken its Host is.
  - `split_http_list` now detects an unclosed quote. `rewrite_cache_control` then drops that whole header value; other `Cache-Control` values are still kept.
  - `logout` uses the same token filter as `valid_session`, through the new shared helper `sessions::minted_token_hashes`. Only 64-character lowercase hex tokens are considered. With no such cookie, it returns right away without taking `session_writes` or spawning a blocking task.
  - The unix monitor's parent-directory warning now fires for any directory writable by group or other users, sticky bit or not.
- **Item 8 — users.rs.**
  - PRAGMA identifiers are now double-quoted (`quoted()`).
  - Partial unique indexes no longer count as the required UNIQUE constraint.
  - `seen` is cleared together with `pending` after each batch commit. Users already committed are still caught by `user_exists`.
  - The `add-user` line buffer and the joined phrase are now wrapped in `Zeroizing`.
- **Item 9 — assorted.**
  - 9.1: the login line now uses `writeln!` on stdout and ignores errors (see item 2).
  - 9.2: `server.rs` clamps `max_buf_size` to at least 8192. The hand-written accept-error throttle is replaced by a `LogThrottle` with a 60 s interval.
  - 9.3: the temp file name in `write_passphrase_file` now includes the pid and a random hex suffix. It is deleted on error only if this call created it. The rename comment is corrected: `rename(2)` replaces a symlink at the destination; it does not follow it. The dangling-symlink refusal stays, as a guard against misconfiguration.
  - 9.4: done under item 5.
  - 9.5:
    - `RequestBody` checks `is_end_stream()` before the stop signal, so a finished upload never turns into an error.
    - `IdleTimeoutBody` now ends for good after an error frame.
    - `RequestBody` has an idle timeout equal to `upstream_body_idle_timeout` (60 s). It reuses that limit instead of adding a new `Limits` field. The timer runs only while the client has nothing to send, so a slow upstream does not trip it.
    - An authenticated CONNECT gets 501 and is recorded as `upgrade`, like an `Upgrade` header.
  - 9.6: `cross_site` rejects an Origin with anything after the authority (path, `/`, query or fragment). The check is done on the raw text, because `http::Uri` turns a bare authority into path `/`.
  - 9.7: `scripts/linux-build.sh` now uses `rust:1.100.1-bookworm` and runs as the calling user (`--user`, with `CARGO_HOME` under `target/`). `scripts/tar-new.sh` and `pull-up-new.sh` don't exist in this tree.
- **Item 10 — docs, structure, tests.**
  - Docs:
    - README: the `add-user` paragraph no longer contradicts the batches of 64.
    - ADR 0003: the duplicated amendment line is removed.
    - The `monitor` module doc now describes the current design.
    - Atlas: `data.mjs` was updated and rebuilt with `node Notes/atlas/build.mjs` (bun isn't installed). It now says `list-users` opens the db read-only, and the cost table includes the global failure budget, monitor pending-auth and failure limits, `upstream_max_buf_size` and the upload idle timeout. All behaviour changes above are reflected.
  - `src/monitor.rs` is split into `src/monitor/{mod,queue,daily,unix,conn}.rs`. Nothing moved changed behaviour, and the `crate::monitor::*` paths are kept through re-exports.
  - `tests/proxy.rs` is split into `tests/{cli,login,monitor,proxy,sessions}.rs`, with shared helpers in `tests/common/mod.rs`. The tests were moved unchanged.
  - New `src/test_support.rs` (test builds only) holds a `TempDir` guard and the one shared `state_with_alice`. Unit tests no longer leave `/tmp/wsb-*` directories behind, and neither do the CLI integration tests (`config_dir()` returns the guard).
  - `server.rs` now uses `LogThrottle` (9.2).
  - New tests: a second monitor rejected after it has authenticated, a unix monitor enforcing a pass-phrase file, a non-UTF-8 auth line, and `max_login_waiters` saturation returning a 503 `login_busy`. They are in addition to the per-item tests above (config mode and warning, cancelled logins, rate-limit ordering, monitor throttle, line caps, queue accounting, layer order, Cache-Control quotes, logout without a cookie, quoted and partial indexes, body wrappers, CONNECT, Origin tails).

Left alone on purpose:

- No shutdown mechanism for `spawn_monitor` threads; the listener thread still lives for the whole process (and the whole test binary).
- Mutex poisoning and `lock().unwrap()` are unchanged.
- Integration test helpers whose dirs hold a users.db that an in-process server keeps using (`temp_dir()`/`user_db()` in `tests/common`) still leave their directories behind.
- No `Zeroizing` for `edge_secret` (see item 1).
- Still deferred from review 7: `reload_sessions` cap re-checks, structured logging, and macOS hard-link and non-Unix build checks.

Checks: `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` all pass on Linux with rustc 1.100.1: 141 unit tests (138 before), and 66 integration tests across the new files (65 before) plus 2 others. Two tests (`non_utf8_phrase_fails_and_counts`, `cli_dangling_symlink_users_db`) each failed once during development and passed on the next run; neither failed in the final full runs.
