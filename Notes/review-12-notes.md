# review-12 implementation notes

Work done in response to `Notes/review-12.md`.

Decisions made with the operator up front:

- **Scope: everything.** All eleven findings, the documentation section,
  and all eight test gaps, including the PTY prompt test (gap 7) and the
  fixed-sleep cleanup (gap 8).
- **F5:** the new route middleware rejects cross-site POSTs before the
  body is read. The existing `cross_site` checks inside `login` and
  `logout` **stay** as a defense-in-depth backstop.
- **generate-edge-secret:** print the secret first, and store the digest
  only after the print succeeded.

## Order and why

The work was done in three batches. Severity set the order, and so did
overlap: changes that touch the same code went together.

1. **High (F1, F2) plus F9 and the `main.rs` nits.** F1 and F9 both change
   `monitor/conn.rs`'s client lifecycle and `Monitor::signal`. F2 shares
   `main.rs` with the `-h`, broken-pipe and `read_line_from` nits, and the
   PTY test (gap 7) exercises the code F2 changes.
2. **Medium (F3–F8) and the Cache-Control nit.** F3 and F7.2 are the same
   bug (stat-error misclassification), so they share one helper. F5, F6
   and the Cache-Control nit all touch the login/logout POST path.
3. **Low (F10, the rest of F11), test gaps 1 and 8, docs, atlas** last,
   because every earlier batch touched comments and the atlas describes
   the final state.

## High severity

### F1: monitor reaper race left client sockets open (fixed)
- `ClientEntry` now holds `stream: Arc<Mutex<Option<Box<dyn MonitorStream>>>>`
  and `done: Arc<AtomicBool>`.
- Each client thread's first statement creates a `ClientExit` guard. It
  drops last, panics included. It takes and drops the registered stream
  clone, so the peer gets EOF without waiting on the reaper. Then it sets
  `done` (Release) and wakes the accept loop. The two sequential
  `wake_reaper` calls are gone.
- `reap_clients` collects entries with `done || is_finished()` under the
  lock, releases the lock, and then joins them. Lock order is always
  clients → slot.
- Test: `rejected_client_gets_eof_without_next_client` runs 20 wrong-phrase
  rounds. Each one must see the error line and then EOF within 2s, with no
  other client connecting. On the old code this did **not** reproduce on
  the dev machine because the race window is too narrow there. The test
  pins the invariant, and the guard closes the panic path by construction.

### F2: `prompt_signals` data race (fixed)
- `install` and `restore` block all four signals with `pthread_sigmask`
  for their whole duration. `PREV[i]` is written *before* the handler is
  installed, and reset if `sigaction` fails.
- `sa_mask` holds all four signals, so `handle` is never re-entered.
- `handle` saves and restores errno (`__errno_location` on Linux,
  `__error` on macOS).
- The SIG_IGN check now also requires `SA_SIGINFO` to be clear.
- `restore` clears `ORIG_TERMIOS`.
- The docs note that prompting is single-threaded, which is what makes a
  per-thread mask sufficient.
- Test gap 7: `tests/cli.rs` `mod pty` (via `openpty`) has three tests:
  - echo-off with a matching double entry writes the file, and the phrase
    never appears in the terminal output;
  - a mismatch is refused and no file is written;
  - SIGINT at the prompt kills the child by SIGINT, and ECHO is restored
    on the terminal.

## Medium severity

### F3: dangling `monitor-passphrase` symlink disabled auth (fixed)
- New `passphrase_file::presence(path) -> io::Result<Presence>` returns
  `Present`, `Missing` or `DanglingSymlink`. Any other stat error (EACCES,
  ELOOP) is returned as `Err` and is never called "dangling".
- `MonitorAuth::load` now fails on a dangling symlink. `EdgeAuth::load`
  uses the same helper.
- Tests: a unit test, plus `cli_dangling_symlink_monitor_passphrase`
  (`serve` refuses to start).

### F4: `EventQueue::push` panicked on extreme clocks (fixed)
- `push` now uses `rfc3339_secs(now)`.
- `ymd` clamps to `u64::MAX / 86_400` before its i64 cast, so it can no
  longer wrap to 1969.
- Test gap 4: `push_survives_extreme_clock` uses `with_clock(.., || u64::MAX)`.

### F5: cross-site login POSTs were checked after the body (fixed)
- New `reject_cross_site` route middleware, layered outside
  `login_body_deadline` on `POST /__wsb/login` and on `POST /__wsb/logout`.
  It returns 403 `forbidden` on the headers alone. The handler checks stay
  as a backstop (operator decision).
- Test gap 5: `cross_site_post_rejected_before_body` covers:
  - `text/plain` and JSON bodies get 403;
  - a stalled body gets 403 immediately, not 408 after 15s. This also
    proves the layer order;
  - the forbidden daily count goes up.

### F6: signed ports accepted in `Origin` (fixed)
- The Origin's authority must pass `valid_authority`.
- `authority_parts` uses `valid_port`, and an invalid port makes the whole
  authority invalid. During review I fixed a first draft that mapped a bad
  port to "no port", which would have compared equal to the default port.
- Bracketed IPv6 hosts compare as `Ipv6Addr`.
- Test gap 6: new `cross_site_cases` for `:+443`, userinfo, and
  non-canonical IPv6. Also new `authority_parts_cases`.

### F7: `passphrase_file` edge cases (fixed)
1. `single_line` strips at most one `\n` or `\r\n`, so `"x\n\n"` is
   rejected. Covered by `single_line_cases`.
2. `write_private_atomic` and `users::open` use `presence`. A link cycle or
   an unreadable target now reports "cannot access" / "cannot open"
   instead of "dangling symlink".

### F8: `session_ttl` overflow and upstream `TCP_NODELAY` (fixed)
- `SystemTime::now().checked_add(ttl)`: an unrepresentable expiry gives a
  500 `login_error`, and the reservation refunds both ledgers. Covered by
  `unrepresentable_session_expiry_is_a_500`.
- The upstream `HttpConnector` now calls `set_nodelay(true)`.

## Low severity

### F9: idle monitor shutdown lag and spurious heartbeat (fixed)
- `Condvar::wait_timeout_while` re-checks its predicate after a notify, so
  a bare `notify_all` would not have woken the waiter. Instead:
  - New `EventQueue::pending_or_stop(timeout, &AtomicBool)`, whose
    predicate includes the stop flag. `pending()` wraps it, so call sites
    are unchanged.
  - `wake()` takes the lock before `notify_all`, so no wakeup is lost.
- `Shared` holds the queue. `Monitor::signal` sets the flag, then wakes the
  queue, then wakes the accept loop. `serve_monitor` breaks straight after
  the wait if shutdown is set, so it no longer runs `read_eof` or a
  heartbeat probe.
- Test: `idle_monitor_shutdown_is_prompt` checks shutdown takes under
  500ms and the client sees no heartbeat.

### F10: hot-path allocations (fixed)
- `PendingEvent.ev` is now `Mutex<Option<Event>>`. `Drop` uses `take()`,
  so there is no per-request clone.
- `reload_sessions` uses `into_values()` and `sort_unstable_by`. Cookie
  keys are unique, so the order is total.
- `read_line_from` uses `String::from_utf8(mem::take(..))`, so there is no
  second copy of the secret. The bytes in a UTF-8 error are zeroized.

### F11: nits (all fixed)
- `monitor/unix.rs`: the redundant first `open_lockdir()` is gone. The
  single remaining open plus `open_race` does the same check.
- The sun_path error now computes the real extra length (5 bytes for a
  bare name, 3 otherwise) and the real maximum. Covered by a new
  bare-name case.
- Explicit `Cache-Control: no-store` on the login and logout 303s.
- `-h`/`--help` detection skips the value after `-c`. Covered by
  `wants_help_cases`.
- `list-users` writes through a locked stdout and exits quietly with
  failure on a closed pipe. `generate-edge-secret`:
  - it prints and flushes the secret first, and a print failure stores
    nothing;
  - a store failure says the printed secret was **not** saved and must
    not be used.
- The unused `EDGE_SECRET` test constant is removed.

## Documentation
- `client_ip` doc now says "edge secret file".
- `proxy.rs`: the "9.5b fix" reference is replaced with a behaviour
  description.
- `tests/common`: the "item-3/5 tests" reference is replaced the same way.
- Atlas (`data.mjs` edited, then regenerated with `node build.mjs`):
  - edge secret is loaded eagerly at startup and fails closed;
  - `generate-edge-secret` added to the Operator commands, with its
    print-then-store behaviour;
  - monitor EOF/shutdown behaviour;
  - dangling `monitor-passphrase` refusal;
  - where the cross-site check sits;
  - sun_path text;
  - test count is now 272.
- README: the `generate-edge-secret` paragraph now describes
  print-then-store.

## Test gaps
1. `cli_unix_monitor_warns_on_writable_dir` uses `listen_addr = "127.0.0.1:0"`.
2–6. Covered under F1, F3, F4, F5 and F6 above.
7. PTY tests are under F2. They had one flake under parallel load. The
   cause was that `wait_exit` returned before the stderr-drain thread had
   appended the child's last message. The test now joins the drain thread
   before asserting, and has passed 30/30 in a loop and 10× the cli suite
   with 16 threads.
8. Two of the four 200ms settle sleeps in `auth.rs` are replaced with a
   deterministic wait: `Arc::strong_count(&state.session_writes) == 4`.
   A future parked on `lock_owned()` holds the fourth clone and can never
   acquire while the test holds the guard. The other two sleeps are
   **kept**, with comments saying why:
   - they wait for a `spawn_blocking` closure to park on a std `Mutex`,
     which can't be observed from outside;
   - `try_lock().is_err()` also matches the window where the lock was
     granted but the task hasn't been polled yet, so it isn't a
     substitute. Removing the sleeps made these tests fail every time;
   - a sleep that is too short makes the test fail loudly, never pass
     wrongly.

## Verification
- `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings` and
  `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` are clean.
- Full `cargo test` passed twice in a row: **272 tests** (lib 184, bin 5,
  cli 19, login 13, monitor 9, proxy 32, sessions 10), up from 257.
- The modified cancellation tests passed 20× in a loop, and the reaper
  test 5×.
