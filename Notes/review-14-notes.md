# Review 14 — Implementation Notes

Fixes for the findings in `Notes/review-14.md`. All seven findings are fixed, plus the `pending_or_stop` shutdown note from the performance section.

## 1. [High] `add-user` slice-bounds panic

- `read_line_capped` (`src/users.rs`): when the buffer has no newline, the copy length is now `room.min(avail.len())`. Before, it was `room`, which was larger than `avail.len()` whenever `fill_buf` returned a short chunk with no newline. That covered three cases: a final line with no `\n`, an 8 KiB `BufReader` refill boundary, and piped stdin that arrives in pieces.
- Tests:
  - `users::tests::add_users_final_line_without_newline`.
  - `users::tests::add_users_lines_split_across_buffer_boundaries`: uses `BufReader::with_capacity(7, …)` with a CRLF line, an exactly-1024-byte line (accepted), a 1025-byte line (skipped as too long) and a final line with no newline.
  - `cli_add_user_large_input_no_trailing_newline` (`tests/cli.rs`): more than 8 KiB of stdin and a final line with no `\n`. Blank lines pad the input because the parser skips them without hashing or counting them.
- **With the old code, the CLI test panicked** with `range end index 1026 out of range for slice of length 32`, the same error the review reported. It passes with the fix.

## 2. [Medium] `lock_for_serve` hardening

`users::lock_for_serve` now works in this order:

1. **Check the db exists first** with `passphrase_file::presence`. A missing db, a dangling symlink, or a missing parent directory gets the same message `open()` gives ("no users database at …; add users with: …" / "… is a dangling symlink; …"). No `.serve-lock` is created. The message strings are now shared helpers (`HINT`, `missing_db`, `dangling_db`) rather than being duplicated in `open()`.
2. **Canonicalize** the db path and lock `<canonical>.serve-lock`. Two configs that reach one database through different symlinks now share one lock, and the lock file sits next to the real database.
3. **Fail closed on lock-file permissions**: after opening, `fstat` the file. Refuse it if `mode & 0o077 != 0` (with a `chmod 600` hint) or if its owner is not `geteuid()`. I chose to fail closed rather than just warn: any local user who can open the file can hold the flock and stop `serve` from starting. Files we create are always 0600, so this only affects lock files that someone else created or loosened.

- Tests: `lock_for_serve_missing_db_creates_nothing` (also covers a missing parent directory), `lock_for_serve_dangling_symlink_creates_nothing`, `lock_for_serve_symlink_alias_contends` (locks `real.db.serve-lock` through `alias.db`, and a second lock through either path is refused) and `lock_for_serve_rejects_permissive_lock_file` (0644 is refused; after `chmod 600` it works). `lock_for_serve_excludes_a_second` now creates the db first. `cli_second_serve_same_users_db` still passes.
- README: the Backups paragraph and the sessions bullet now say the lock follows symlinks and must be 0600 and owned by the serve user.

## 3. [Medium] Zeroization gaps

- `login_body_deadline` (`src/app.rs`): the buffered form goes into a new `ScrubOnDrop(Bytes)` guard, declared before `next.run(...)`. Its `Drop` (`mem::take` then `try_into_mut` then `zeroize`) runs after the inner future and its body copy are gone. So the scrub now happens on a normal return, on cancellation (client disconnect, shutdown) and on unwind. The explicit scrub after the await was removed.
- `phrase_strength_problem` (`src/users.rs`): it now makes a single pass over `chars().filter(!whitespace)` that counts characters and records whether there is a digit and a punctuation mark. `strength_problem` takes those values. No copy of the secret is put on the heap. The messages are unchanged, and the existing tests confirm that.

## 4. [Low] `monitor` exit status on early EOF

- `stream_monitor` (`src/main.rs`): EOF before any data line now returns `fail("monitor closed the connection")` (exit 1). Exit 0 happens only after at least one non-error line has arrived.
- Test `cli_monitor_eof_during_auth`: a fake TCP server sends `auth_required`, reads the phrase and closes. **With the old code the command exited 0 silently**; now it exits 1 with the message.

## 5. [Low] Unvalidated bounds

- `Limits::validate()` (`src/state.rs`) now also checks:
  - `max_connections` is in `1..=Semaphore::MAX_PERMITS`.
  - `max_upstream_requests` and `max_login_waiters` are at most `MAX_PERMITS`. Zero is still allowed for these two: they use `try_acquire`, so zero means every request is refused, not a deadlock.
  - `purge_interval` is greater than zero.
  - `max_header_size` is in `1024..=max_buf_size.max(8192)`, because the server raises the buffer to hyper's 8192 minimum.

  The doc comments on the method and the fields describe these rules.
- `server::serve()` calls `limits.validate()` first and maps a failure to `io::ErrorKind::InvalidInput`, so library callers can no longer deadlock or panic it.
- `settings::load` rejects `max_connections > Semaphore::MAX_PERMITS`.
- `edge_auth::write_secret_file` refuses a secret that is empty after canonicalization ("edge secret is empty") and writes nothing.
- Tests:
  - `state::tests::limits_validate` is extended to cover each new bound, plus the allowed zeros and the 8192 header/buffer edge.
  - New `server::tests::serve_rejects_invalid_limits`.
  - New settings case `max_connections = 9000000000000000000`.
  - New `edge_auth::tests::write_rejects_empty_secret` (`""` and `"  \t"`).

## 6. [Low] Minor correctness

- New `GlobalBudget::reserve_now(max, window)` (`src/rate_limit.rs`) samples `Instant::now()` under the caller's lock. `auth::login` and `MonitorAuth::reserve_failure` now use it, so the deque stays in time order. `reserve(now, …)` is kept for the deterministic tests.
- `users::open`: the `user_version` check now runs when either the `users` or the `sessions` table exists. Test `sessions_only_db_wrong_version_rejected` opens a db with only a sessions table at v99 and expects a "schema version 99" error.
- `EventQueue::pending_or_stop` (`src/monitor/queue.rs`, from the performance section): when woken by `stop`, it returns `(Vec::new(), 0)` without cloning a batch or advancing `sent_up_to`. `serve_monitor` exits its loop on stop right after this call, so nothing is lost.

## 7. [Low] Atlas

- `passphrase_file.rs` is added to both filesystem trees in `Notes/atlas/data.mjs`.
- The Sessions decision now describes the canonicalized lock path and the 0600/owner requirement.
- Stats now read `~13.7k src LOC · 289 tests` (13,724 lines).
- Rebuilt with `node Notes/atlas/build.mjs` because `bun` is not installed here.

## Verification

- `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` are clean.
- `cargo test`: 289 passed (198 lib, 5 bin, 22 cli, 13 login, 9 monitor, 32 proxy, 10 sessions). There were 278 before, so 11 tests are new.
- On this Linux sandbox, cargo needed `RUSTUP_HOME=/opt/rustup RUSTUP_TOOLCHAIN=stable-aarch64-unknown-linux-gnu CARGO_HOME=$PWD/target/linux-amd64/cargo-home`. `jj` is not installed here, so nothing was committed.
