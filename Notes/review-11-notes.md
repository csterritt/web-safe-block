# review-11 implementation notes

Work done in response to `Notes/review-11.md`.

Decisions made with the operator up front:

- **Scope: everything** — numbered findings 1–15, every section-16 nit
  (including HTTP behaviour changes), the documentation section, and all
  nine test gaps.
- **Prompt signals:** drop the `ctrlc` crate in favour of `sigaction`
  handlers installed only while echo is off.
- **Dash user names:** `add-user` rejects names starting with `-` (no
  deployments, so no migration).

## Order and why

The work was done in four batches. Severity set the order, and so did
overlap: changes that touch the same code went together, and changes that
others depend on went first.

1. **High (F1, F2), plus the proxy nits in the same code.** F1 and the
   "client stall → 408" nit both change `RequestBody`/`forward()`, so they
   were done together, with `Expect` stripping and `OPTIONS *` alongside.
2. **Medium (F3–F11).** F6 (eager `EdgeAuth`) changes `Config::new` and every
   test constructor, and makes `edge_trust` synchronous. Both had to land
   before the section-16 `record_event` cleanup. F8 (plain CLI warnings)
   went before F14, which adds another CLI path that can warn.
3. **Low (F12–F15) and the remaining section-16 nits**, plus test gaps 5–6.
4. **Docs and comments last**, because every earlier batch touched comments.
   Rustdoc lint, the terminology sweep, test gap 9 (fixed sleeps), and a
   final README/atlas sweep.

## High severity

### F1 — upload hang when the upstream stops reading — fixed
- `StallTimeoutIo` moved to `src/stall_io.rs` and is now generic over any
  `AsyncRead + AsyncWrite + Unpin` stream, with a per-use error message. It
  implements hyper-util's `Connection` by delegating to the inner stream, so
  pool metadata is preserved.
- `StallConnector<C>` (`src/upstream.rs`) wraps both `HttpConnector` and
  `UnixConnector`. Every upstream connection now fails a write that stays
  pending for the new `Limits::upstream_write_stall_timeout` (default 60s;
  a `Limits` field, not a config key).
- `forward()`: when the exchange deadline fires during the upload, the
  request now gets 504 at once instead of entering the header wait.
- Tests: `upstream_stall_on_upload_times_out` sends an 8 MiB POST to an
  upstream that never drains it, with `max_upstream_requests = 1`. The POST
  fails promptly, and a follow-up GET succeeds on the freed permit.
  `exchange_max_during_upload_504s` covers the deadline change.

### F2 — `serve` exited 0 after the monitor died — fixed
- The watchdog branch sets a flag, and `serve_exit_code()` turns a
  watchdog-triggered (otherwise clean) shutdown into `ExitCode::FAILURE`.
- Inducing a real accept-thread death end-to-end needs a production test
  hook, so the decision is a pure function, unit-tested.

## Medium severity

### F3 — `edge_auth_failed` missing from daily counts — fixed
- New `Counts::edge_auth_failed` field.
- The `_ => {}` arm is now an explicit list of uncounted kinds, so a new
  `EventKind` fails to compile until it is categorised.

### F4 — writable-directory warning skipped for a relative socket — fixed
- `bind_unix_monitor` uses `passphrase_file::parent_dir`, so a bare
  `monitor.sock` checks `.`.
- Integration test: `cli_unix_monitor_warns_on_writable_dir` runs `serve` in
  a 0777 directory.

### F5 — malformed authorities accepted — fixed
- One shared `util::valid_authority`, used by both `valid_host` and
  `http_upstream`. It requires:
  - a non-empty host and no userinfo;
  - brackets only around a valid IPv6 literal;
  - a bare-digit u16 port.
- `http_upstream` additionally rejects port 0. The unit and settings tests
  cover every case from the review.

### F6 — `EdgeAuth` hot-path mutex and lazy loading — fixed
- `EdgeAuth::load()` runs at `serve` startup. A malformed or unreadable file
  makes startup fail, and so does a dangling symlink, which is no longer
  silently treated as "no file".
- Its state is immutable (`Disabled | Enabled { digest: [u8; 32] }`).
- `check()` takes no lock and allocates nothing: it hashes the
  whitespace-separated chunks straight into SHA-256 and does a constant-time
  compare.
- The startup warning uses `is_enabled()` rather than `Path::exists()`, so
  an EACCES error no longer produces the wrong warning.
- `Config::new` takes the loaded `EdgeAuth`.
- README: changes to the edge file now take effect only after a restart.
- Tests cover a malformed file, a mode-0000 file (skipped when running as
  root) and a dangling symlink, both as unit tests and against the `serve`
  process.

### F7 — POST logout treated expired sessions as live — fixed
- Both the precheck and the guarded closure apply `valid_session`'s
  `expires > now` rule. Expired map entries are dropped without a DB write;
  the purger and `load_sessions` already handle those rows.
- The event reports no user. Test:
  `logout_expired_session_reports_no_user`.

### F8 — CLI commands printed timestamped warnings — fixed
- New `util::log_warn` and `set_plain_warnings` (exported). The default
  stays timestamped, so library callers are unchanged.
- `main` switches to plain warnings for every command except `serve`.
- `warn_if_files_exposed` (the path all permission warnings go through)
  uses it. The CLI permissions test now asserts there is no timestamp.

### F9 — day slicing and panics on extreme clocks — fixed
- `civil_from_days` backs the new `rfc3339_secs(u64)` and `ymd(u64)`.
- `DayReport` no longer does `UNIX_EPOCH + Duration` or `[..10]`.
- `monitor_survives_huge_clock_jump` now asserts the full date
  (`27381040-01-26`).

### F10 — permanent `ctrlc` handler — fixed by replacing it
- The `ctrlc` dependency is removed. While echo is off, `prompt_signals`
  (`src/main.rs`) installs SIGINT/SIGTERM/SIGHUP/SIGQUIT handlers with
  `sigaction`, skipping signals that are ignored.
- Each handler restores the termios, puts back the signal's previous
  disposition and re-raises. The process dies exactly as it would have, but
  echo is back on.
- The guard restores the termios and then the previous handlers, so nothing
  outlives the prompt. Every call in the handler is async-signal-safe.
- While reviewing I fixed a race: `restore()` used to clear the saved
  disposition before calling `sigaction`, so a signal arriving in that gap
  would re-raise into our own handler and loop. It now restores first and
  clears afterwards, and the handler falls back to `SIG_DFL` when nothing is
  saved.

### F11 — `checked_phc` gaps — fixed
- `checked_phc` now also requires Argon2 version 19.
- Too-short salts and hashes were already rejected when the PHC string is
  parsed (by the password-hash crate's minimum lengths), so they never
  reach the verifier.
- Tests confirm that bad versions, short salts and short hashes fail both
  `checked_phc` and `MonitorAuth::load` at startup.

## Low severity

### F12 — monitor accept loop busy-polled; shutdown could stall 30s — fixed
- The accept loop blocks in `poll(2)` on the listener plus a wake socket
  pair: zero wakeups while idle. `shutdown()` writes a wake byte.
- Each client thread also writes a wake byte when it exits, so the loop
  reaps it promptly; otherwise its registered stream clone would keep the
  socket open.
- `Shared` keeps a clone of each client stream, and shutdown calls
  `shutdown(Both)` on all of them before joining. A client that stopped
  reading no longer holds shutdown for `WRITE_TIMEOUT`.
- Test: `stalled_reader_does_not_delay_shutdown`.

### F13 — fixed
The first `read_line` in `stream_monitor` now retries on `EINTR`.

### F14 — fixed
- `set-monitor-passphrase` reads with echo off on a TTY and asks twice; a
  mismatch fails.
- `add-user` rejects names starting with `-`; README rule updated.

### F15 — unix lockdir hardening — fixed
- The lockdir is opened with `O_NOFOLLOW | O_DIRECTORY`; ELOOP and ENOTDIR
  mean "not a directory".
- The lockdir name is built as an `OsString`, so it is never lossy.
- If an error happens after the socket was published, cleanup also removes
  `path`, but only if it still has the published socket's (dev, ino).

## Section 16 nits — all done

- **Purger:** exits once it holds the last `Arc<Config>`, i.e. once the
  router is dropped. Test: `purger_exits_with_the_last_reference`.
- **`record_event`:** runs the edge check first and computes `ip` once.
- **`is_reserved_path`:** returns early without allocating when the path has
  no `%`. Its result is computed once per request and passed to
  `proxy_or_login` in a `WsbPath` request extension.
- **DB open:**
  - WAL mode is set only if the database isn't already in WAL.
  - Schema creation and the version stamp run only when needed.
  - While reviewing I caught a regression here: `PRAGMA foreign_keys = ON`
    lived inside `init()`, and it is per connection, so skipping `init`
    silently turned off FK enforcement on reopen. It now runs on every
    read-write open. Regression test: `reopened_db_enforces_foreign_keys`.
- **`DUMMY_PHC`:** forced in `UserStore::open`, so the first unknown-user
  login costs one hash, not two.
- **Forwarding headers:** `cf-visitor`, `x-original-url` and `x-rewrite-url`
  are now stripped.
- **`strip_hop_by_hop`:** parses `Connection` as raw bytes, so an obs-text
  token no longer hides the others.
- **`rewrite_cache_control`:** if building the header value ever fails, it
  falls back to `private` instead of dropping the header.
- **`cross_site`:** treats a default port as equal to an omitted one, using
  the Origin's scheme to decide the default.
- **`write_default`:** removes its partial file if the write fails.
- **`write_monitor_file`:** the always-identical `label` parameter is gone.
- **`DefaultBodyLimit`:** removed. `login_body_deadline` already caps the only
  body that is read.
- **POST `/robots.txt`:** the 405 now carries `Cache-Control: no-store` and
  `Allow: GET, HEAD`.
- **Login body:** the buffered body is zeroized, best-effort.
- **Small cleanups:** an `assert!(!…is_err())` became `assert!(…is_ok())`,
  and tests/cli.rs now uses the shared `sha256_hex`.

Two findings didn't match the review's description:
- **`OPTIONS *`:** the review assumed `Uri::from_parts` rejects it. It
  doesn't: the request was actually being forwarded upstream and answered
  200. An explicit asterisk-form check now answers 400, and a failed
  `from_parts` is also 400.
- **Client upload stall:** now answers 408, without logging an upstream
  failure. The existing test was renamed
  `stalled_upload_408_closes_both_sides`.

## Documentation and comments

- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` passes: the four broken or
  private intra-doc links are fixed. The check is added to AGENTS.md.
- Stale comments are fixed:
  - "edge pass phrase" naming became "edge secret", identifiers included;
  - `#[cfg(all(test, unix))]` became `#[cfg(test)]`, and leftover
    cross-platform comments were removed;
  - the "version-1 db" and "~100 KiB" comments were corrected;
  - comments citing transient review or item numbers were rewritten as
    self-contained invariants.
- README and `Notes/atlas/data.mjs` were updated with each batch; the atlas
  was regenerated with `node Notes/atlas/build.mjs` (bun is not installed
  here).

## Tests (gaps 1–9)

**Gaps 1–8** were added alongside the fixes above:
- upstream stall on upload;
- watchdog exit code;
- relative socket in a writable directory;
- malformed authorities;
- `cookie_secure = true` end-to-end (`cookie_secure_cookie_and_headers`);
- `monitor` CLI over TCP: busy refusal and clean close (`cli_monitor_tcp`);
- expired-session logout;
- edge-file startup failures.

**Not done:** the throttled-refusal case of gap 6. It needs 20 failed real
Argon2 authentications, which is too slow for the suite.

**Gap 9 (fixed sleeps)** — these now wait on an observable condition:
- tests/sessions.rs: polls the token status;
- the two monitor pending-auth tests: read until the auth line;
- the stalled-reader test: polls until the queue wraps;
- `upstream_permit_caps_concurrency`: the stalled upstream counts requests
  whose headers it has read, and the test polls that count. A first attempt
  that polled for a 503 raced for the only permit and flaked; this version
  does not.

Some sleeps were kept, each with a comment. In src/auth.rs's cancellation
tests, the wait for the blocking closure already polls `try_lock`, and the
remaining sleep is a settle window before a negative assertion. In the
monitor server-close and reconnect tests, the sleep is inherently a timed
negative check.

## Not done, and why

- **Rehash-on-login** and **credential-file size caps**: carried over as
  accepted in review-10-notes; review 11 did not raise them.
- **Throttled monitor refusal test:** see above.

## Verification

- `cargo fmt --all -- --check`: clean.
- `cargo clippy --all-targets -- -D warnings`: clean.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`: clean.
- `cargo test`: all passing, 3 runs in a row with no failures. That is 175
  lib, 4 bin, 15 cli, 12 login, 9 sessions, 32 proxy and 10 monitor tests.

`jj` is not installed in this environment, so nothing was committed. All
changes are in the working copy.
