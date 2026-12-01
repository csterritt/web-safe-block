## Notes from the ninth review code implementation

This covers every finding in `Notes/review-9.md`. Each claim was checked against the source before fixing; all of them held.

### Order

The review lists findings by severity. The work order follows severity except where a dependency says otherwise:

1. **Finding 5 (flaky-test root causes) first.** It is only Medium, but every later fix is verified by `cargo test`. A suite with two known races would make each later run harder to trust. The fix is small and touches nothing else.
2. **Finding 1, then Finding 2 (both High, both in `src/auth.rs`).** Finding 1 adds a short-circuit at the top of `logout()`. Finding 2 then restructures the rest of `logout()` (the `EventSlot`/`hold`) and `login()`'s success path. Doing 1 first keeps 2's change layered on top of it, and 2's logout-cancel test has to account for 1's pre-check.
3. **Findings 6, 3, 4, 7 (Medium).**
   - 6 first: it is the security-relevant one (a redirect into a reserved path) and the smallest.
   - 3: false body-idle timeouts in production.
   - 4: a race in the unix monitor bind.
   - 7: misreported counts in the CLI.
4. **Finding 8 (Low hardening).** It comes after 2 because 8.1 reorders `login()` again and must build on 2's version.
5. **Finding 9 (test hygiene and coverage).** The regression tests for Findings 1–7 were written with each fix, so only the other items were left.
6. **Finding 10 (docs and comments) last**, so the README, the atlas and the comments describe the final code. Within it, 10.5 (the PRAGMA dedup in `users::open`) comes after 8.3, which changed `unique_indexes` in the same area.

### What was done

- **Finding 5 — flaky tests.**
  - `refuse()` (`src/monitor/conn.rs`) now increments `monitor_auth_failed` and logs before it writes the `authentication failed` line. A client that reads the error and reconnects always sees the count.
  - The `sleep(100ms)` workaround in `wrong_phrase_is_counted_and_closed` is removed.
  - The sleeps in `pending_client_does_not_hold_the_slot` and `too_many_pending_connections_rejected` stay. They wait for parked clients to register in `pending_auth`, which is a different thing.
  - `run_add_user` and `run_set_monitor_passphrase` (`tests/common`) now accept `BrokenPipe` when the child exits before reading stdin. Any other write error still panics.
- **Finding 1 — logout with a fake token.**
  - After `minted_token_hashes`, `logout()` checks `state.sessions`. If none of the hashes is present, it returns the 303 right away, without taking `session_writes` or spawning a blocking task.
  - This is safe because every live session is in the map before its cookie is sent.
  - The re-check inside the closure is kept for concurrent logouts and reloads.
  - `logout_without_token_does_not_block` now also covers a `"0".repeat(64)` cookie while `session_writes` is held.
- **Finding 2 — audit events on cancellation.**
  - `login()`:
    - The early `slot.provisional(LoginSucceeded)` is gone. `LoginSucceeded`/303 is now set through `hold` inside `save_session`'s `Ok` arm, once the session is durable.
    - In both the lookup and the save closures, the `Err` arms log (`LOOKUP_FAILED` / `SESSION_SAVE_FAILED`) and set `LoginError`/500 inside the closure.
    - After `.await`, only a `JoinError` is logged.
  - `logout()`:
    - It now takes `slot: Option<Extension<EventSlot>>` and moves `hold` into its closure.
    - On success it sets `Logout`/303 with the user. On failure it logs `SESSION_DELETE_FAILED` and sets `LogoutError`/500 with the user.
  - Tests:
    - `cancelled_before_save_reports_no_success`: the login is parked on `session_writes`, so the event is `other`/499, no session exists, and `login_succeeded` is 0.
    - `cancelled_during_delete_still_reports_logout`: deterministic, because it pins the delete closure on the sessions lock. The event is `logout`/303/alice.
- **Finding 6 — `sanitize_next`.**
  - `is_reserved_path` now sees only the part before the first `?` or `#`.
  - New cases: `/__wsb?x=1`, `/a/__wsb#frag` and `/%5f%5fwsb?a=1` all become `/`. `/page?q=%25252525` and `/search?ref=/__wsb` are kept.
- **Finding 3 — body idle timers.**
  - `RequestBody` and `IdleTimeoutBody` now hold `sleep: Option<Pin<Box<Sleep>>>`, like `StallTimeoutIo`. Any `Ready` from the inner body disarms the timer, and it is armed only on `Pending`. Backpressure from the other side no longer uses up the idle budget.
  - `RequestBody` sets `done = true` on an inner error frame.
  - The test `FakeBody` can now script `Pending` polls.
  - New tests: `request_body_backpressure_is_not_idle`, `idle_body_backpressure_is_not_idle`, `request_body_error_ends_stream`.
- **Finding 4 — `bind_unix_monitor` race.**
  - One attempt is now `lock_attempt()`, which returns `Result<File, LockRace>` (`Gone` / `Mismatch` / `Fatal`).
  - A `NotFound` is retried, within the existing limit of 3 tries, when it comes from:
    - `symlink_metadata` after `AlreadyExists`;
    - `File::open`;
    - the `symlink_metadata` after locking.
  - The identity check after locking compares `(dev, ino)` instead of `ino` alone.
  - A `NotFound` from `DirBuilder::create` itself means the parent directory is missing, so it still fails at once.
  - When the retries run out, a `NotFound` race returns that error, and a mismatch returns the old `AddrInUse`.
  - No new test: the race can't be reproduced deterministically. The existing unix tests pass.
- **Finding 7 — `commit_users` counts.**
  - Counts and "already exists" messages are buffered per batch. They are flushed and added to `added`/`skipped` only after `tx.commit()` succeeds.
  - Test `add_users_failed_chunk_reports_committed_count`: a `RAISE(ABORT)` trigger fires on the second chunk, and the output says "added 2" with exactly 2 rows in the table.
- **Finding 8 — hardening.**
  - 8.1: `login()` takes the `login_waiters` permit right after the per-IP `attempt_allowed` check, before the global reserve and `reserve_attempt`. A 503 `login_busy` touches neither ledger. Test `login_busy_never_touches_failures`.
  - 8.2:
    - `read_auth_line` checks the cap before pushing, so the buffer never grows past the space it allocated up front. Growing it would leave an unzeroized copy of the secret on the heap.
    - The `add-user` phrase is built into a `Zeroizing<String>` sized to the line. `normalize_phrase` (public, returns `String`) is unchanged.
  - 8.3: `unique_indexes` keeps expression keys as `None` instead of dropping them, so a composite index with an expression no longer looks like a one-column index. Test `expression_key_index_not_single_column`.
  - 8.4: `PendingEvent::drop` uses `unwrap_or_else(|e| e.into_inner())`.
  - 8.5: `read_line_capped` and `discard_line` retry `Interrupted`. Test `add_users_retries_interrupted_reads`.
  - 8.6:
    - A failed monitor thread spawn is now logged through a 60 s `SPAWN_FAILED` throttle.
    - `read_auth_line` refreshes its socket timeout only when about 100 ms or more have passed since the last refresh, so a read can run up to ~100 ms past the deadline.
    - The first version of this saved the new value on every byte, so the timeout was never refreshed and a slow-drip client could hold a read open well past the deadline. This was caught in review and fixed.
  - 8.7: the `MonitorAddr` parse, `bind_monitor` and the `listen_addr` warnings use `to_canonical().is_loopback()`. Test `monitor_addr_requires_canonical_loopback`.
- **Finding 9 — tests.**
  - 9.1:
    - `lookup_reports_db_errors` and the unix monitor `sock()` helper use `TempDir`.
    - `tests/cli.rs` no longer uses bare `temp_dir()`; those tests only start the binary as a child process.
    - The redundant `remove_dir_all` calls on `config_dir()` guards are removed.
  - 9.2: `MonitorClient::connect` first reads the complete lines already buffered, then waits at most 50 ms for more (was 500 ms).
  - 9.3:
    - `debug_redacts_edge_secret` (settings).
    - `read_stdin_line` is split into `read_line_from(&mut impl Read)` plus a stdin wrapper. `read_line_cases` covers 1024 bytes with LF and with CRLF, 1025 bytes rejected (with and without CR), empty input, non-UTF-8 input, and EOF without a newline.
  - Extra fix: while reproducing a hang seen during the checks, `tests/login.rs::login_waiters_saturated_is_busy` turned out to have a race that was already there. It assumed its first login won the single waiter permit. When a probe won it instead, the test awaited a request that could never finish, and it hung (3 of 6 runs once 8.1 changed the timing). Probes are now spawned. A probe that parks is kept alive, so it keeps the permit, and the next probe gets the 503 deterministically. There is a 30 s safety deadline. After the fix: 25 of 25 runs of `--test login` passed, and 5 of 5 full runs.
- **Finding 10 — docs and comments.**
  - 10.1: the doc comments now sit on `record_event` and `reload_sessions` instead of on the `LogThrottle` statics.
  - 10.2: stale comments fixed:
    - `GlobalBudget::refund` (`refund_attempt` also matches the exact `Instant` now);
    - the location of `to_hex`'s oracle (`tests/common/mod.rs`);
    - the `EventKind` docs for `Forbidden` (edge-secret 403), `Upgrade` (CONNECT 501) and `Reserved` (any `__wsb` segment, up to 4 decode rounds).
  - 10.3:
    - The dangling-symlink message in `monitor_auth.rs` now says "refusing to replace it".
    - The `users.rs` message depends on the operation: `add-user` keeps "refusing to create the database through it", and the other commands get "is a dangling symlink" plus the missing-database hint.
  - 10.4:
    - README: the `kind` list indentation is fixed, the repeated 64-user batching sentence is dropped, and the monitor refusal paragraph is corrected. Every refused line uses up a failure slot, and throttled refusals still wait `fail_delay` and still count.
    - Atlas: `data.mjs` now lists `login_throttled` among the daily counters. It also reflects these changes:
      - the login-queue check runs before the failure ledgers;
      - login and logout outcomes are decided inside the blocking closures;
      - logout skips the database when no offered cookie is a live session;
      - idle timers run only while a frame is pending;
      - the unix bind retries when the lock directory vanishes mid-bind;
      - the loopback check is canonical.
    - The atlas was rebuilt with `bun Notes/atlas/build.mjs`.
  - 10.5: `users::open` reads `table_info` for `users` and `sessions` once and passes it to both `stale_schema` (now infallible) and `schema_problem`. `table_columns` is removed. Error messages are unchanged.

### Left alone on purpose

- `normalize_phrase` and `phrase_problem` still build plain `String`/`Vec` copies. They are short-lived, and changing them would change a public API (review 9 also calls them minor).
- A queued login whose client disconnects still gives its waiter permit back while it waits for `hash_slot`. The permit only moves into the blocking closure afterwards. This is intended: the cap counts logins waiting to hash, and a client that has gone shouldn't count.
- Still deferred from review 8: shutting down `spawn_monitor` threads, mutex poisoning in `lock().unwrap()` outside `Drop`, `Zeroizing` for `edge_secret`, and the review-7 items.

### Checks

`cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` pass on Linux with rustc 1.100.1. The count went from 209 tests to 221 (lib 152, integration 69). The full suite passed five times in a row with no hangs, and `cargo test --test login` passed 25 times in a row. Nothing is committed: `jj` isn't installed in this environment.
