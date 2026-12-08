# Review 13 — Implementation Notes

Fixes for the findings in `Notes/review-13.md`. Decisions were confirmed with the user before implementation.

## Order

1. Finding 1 (Argon2 ceiling) — small, isolated, highest security value.
2. Finding 2 (monitor full batches) — medium severity, self-contained in `serve_monitor`.
3. Finding 4 (zero `Limits`) — small API validation.
4. Finding 3 (single `serve` per `users.db`) — new lock plus README wording.
5. Finding 5 (atlas statistics) — last, so the LOC and test counts reflect all of the above.

## 1. Stored-Argon2 memory ceiling

- `MAX_STORED_M_COST_KIB` lowered from 1 GiB to **64 MiB** (`src/users.rs`), about 5x the 12 MiB generation cost and in line with the ~64 MiB host budget. The comment now says that raising `ARGON2_M_COST_KIB` past the ceiling means raising the ceiling on purpose.
- Test `users::tests::checked_phc_m_cost_ceiling`: a hand-built PHC string with `m=65536` is accepted and one with `m=65537` is rejected with `ParamsInvalid`. The test parses only and does not run a 64 MiB hash.
- README: the add-user section now gives the read-time bounds (64 MiB, 16 passes, 4 lanes).

## 2. Full monitor batches skipped the reset-detection wait

- Chosen fix: **always wait.** `serve_monitor` (`src/monitor/conn.rs`) now sleeps `PROBE_WAIT` (100 ms) after every write, before `read_eof` and `ack`, so a full batch no longer skips it. Monitor drain tops out at about 1,000 events/s, which is far above the audit stream's real rate. The protocol is unchanged, so plain `nc`/`socat` monitors still work.
- Rejected alternatives: a client acknowledgement protocol (it would break `nc`/`socat` usage) and pipelined acks (more state for little gain).
- Test `monitor::conn::tests::monitor_full_close_before_full_batch` (real TCP): queue `MAX_BATCH + 50` events, connect a monitor, read `daily_counts` plus the first event, close with unread data (which sends a RST), reconnect, and check that all 150 events arrive in order. **It failed on the old code in 3 of 3 runs and passes with the fix.** Two earlier orderings (close before push, close during drain) did not reproduce the bug because loopback surfaces the RST quickly.
- Docs: the README monitor bullet and the `src/monitor/mod.rs` module doc now describe the per-write check and the throughput cap.

## 3. Concurrent `serve` instances sharing one `users.db`

- Chosen fix: **document and enforce.** New `users::lock_for_serve(db)` opens `<db>.serve-lock` (created with mode 0600, `O_NOFOLLOW | O_CLOEXEC`) and calls `File::try_lock()` on it. If the lock is already held, `serve` exits with "users db … is in use by another web-safe-block serve (lock file …); only one serve may use a users.db at a time". The lock file is never deleted, because unlinking lock files causes races.
- `serve` in `src/main.rs` takes the lock before `UserStore::open` and keeps it for the whole run. Admin commands (`add-user`, `remove-user`, …) do not take it.
- Tests: `users::tests::lock_for_serve_excludes_a_second` (unit) and `cli_second_serve_same_users_db` (tests/cli.rs). The CLI test starts a second `serve` with a different monitor address but the same `users.db`, checks that it is refused, then checks that it starts once the first one exits.
- README: the sessions bullet says only one `serve` may use a `users.db`, and that reload is for restarts and admin changes, not active/active instances. The Backups section lists the `users.db.serve-lock` file.

## 4. Zero-value `Limits`

- Chosen fix: **reject zero.** New public `Limits::validate()` returns an error naming the field if `max_sessions`, `max_sessions_per_user` or `max_failure_keys` is 0. Those fields' doc comments now state the `>= 1` rule. `build_router` calls `validate()` first, so library callers that skip `settings::load` are covered too.
- Tests: `state::tests::limits_validate` (defaults and all-ones accepted, each zero rejected) and `app::tests::build_router_rejects_zero_limits`.

## 5. Atlas statistics

- `Notes/atlas/data.mjs` now says `~13.4k src LOC · 278 tests` (13,351 lines). The text about the monitor probe wait, the serve lock and the Argon2 read bound was updated too. `SYSTEM.md` and `atlas.html` were regenerated with `bun Notes/atlas/build.mjs`.

## Verification

- `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` are clean.
- `cargo test`: 278 passed (189 lib, 5 bin, 20 cli, 13 login, 9 monitor, 32 proxy, 10 sessions); there were 272 before, and 6 tests are new.
