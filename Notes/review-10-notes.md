# review-10 implementation notes

Work done in response to `Notes/review-10.md`, in the order it was implemented
and why. Two design decisions were made with the operator up front:

- the edge credential is now a **generated** 256-bit random secret (printed
  once for copying into the CDN config), verified by a fast digest rather
  than Argon2 — there are no deployments yet, so no migration/compatibility
  path was needed anywhere;
- user and monitor credentials move to **standard Argon2 PHC strings**,
  the monitor lifecycle gets the **full** shutdown/join treatment, and the
  terminal prompt uses the `ctrlc` crate.

## Finding 1 — edge-auth bootstrap starvation (medium) — fixed by redesign

The root cause was fundamental: Argon2 makes offline guessing expensive by
making verification expensive, and any expensive online verification is a
denial-of-service amplifier when the server cannot tell right from wrong
before paying. Since edge secrets are machine-generated bearer tokens,
offline brute-force protection is unnecessary — a 256-bit random secret is
uncrackable regardless of hash speed. The redesign:

- `set-edge-passphrase` is gone. The new `generate-edge-secret` command
  generates 32 random bytes (the crate's existing CSPRNG via `rand`),
  prints the 64-hex-char secret once on stdout for copying into the CDN
  edge configuration, and stores only `sha256:<digest-hex>` in the
  `edge_secret` file (renamed from `edge_passphrase`) next to the config.
- Verification (`src/edge_auth.rs`) is one SHA-256 plus a constant-time
  comparison, right or wrong — microseconds either way. The `accepted`
  cache, the bootstrap window, the mutex-held-across-Argon2 serialization,
  and the shared `hash_slot` involvement all no longer exist, and
  `EdgeAuth::check` is synchronous. ASCII whitespace in the header is
  still stripped before hashing (copy/paste tolerance); case is now
  significant, which suits a machine-copied token.
- Wrong edge attempts are now visible: refusals are reported as a new
  `edge_auth_failed` event kind instead of generic `forbidden` (which now
  means only cross-site POST rejections), addressing the review's note
  that edge failures were indistinguishable in the monitor stream.
- Regression test: `wrong_headers_are_cheap_and_do_not_starve` verifies
  1000 wrong guesses in a small fraction of one Argon2 run's time and a
  correct request still succeeds immediately after the flood.

The trade-off, documented in the README: a human-memorable edge phrase can
no longer be used at all (there is no input path), so the loss of offline
protection for weak operator-chosen phrases cannot occur in practice.

## Finding 2 — hidden `is_admin` derivation (medium) — already fixed

Resolved in the immediately preceding work: the column, all code, and all
living documentation were removed before this pass began.

## Finding 3 — Ctrl-C at the monitor prompt leaves echo off (medium) — fixed

`read_monitor_phrase` (`src/main.rs`) now installs a `ctrlc` handler (with
the `termination` feature: SIGINT/SIGTERM/SIGHUP) before disabling echo.
The handler runs on the crate's dedicated thread — not in signal context,
so calling `tcsetattr` is safe — restores the original termios, and exits
with the conventional 130 status. The existing drop guard still covers
ordinary returns; the handler covers termination, closing the race. The
dependency (`ctrlc` 3.5.3) was checked for release age before adoption.

## Finding 4 — implicit Argon2 parameters (low) — fixed

All stored credentials are now standard PHC strings
(`$argon2id$v=19$m=12288,t=3,p=1$<salt>$<hash>`):

- `users.db` rows store the PHC string in `pass_phrase`; the separate
  `salt` column is gone from the schema. Because the admin-removal schema
  bump was still unreleased and there are no deployments, `SCHEMA_VERSION`
  stays 2 with the new shape; old-shape databases are rejected (not
  migrated), consistent with project policy.
- `monitor-passphrase` files contain the PHC string on one line.
- Verification (`users::verify_phrase`) parses the string and uses the
  parameters encoded in it, so raising the compile-time cost constants in
  future cannot strand existing credentials — new credentials simply get
  the stronger parameters. Parsing enforces argon2id, the presence of
  both salt and hash, and generous sanity bounds (m ≤ 1 GiB, t ≤ 16,
  p ≤ 4) so a corrupt row or file cannot turn verification into a memory
  or CPU bomb; credential files are fully validated at load time, before
  first use.
- The unknown-user dummy is now a lazily computed valid PHC string at the
  current parameters, preserving uniform lookup timing.
- The comparison itself is the argon2 crate's constant-time `Output`
  equality, replacing the hand-rolled hex compare.

Rehash-on-login upgrades were not implemented (not required by the
finding): operators can rotate phrases with `remove-user`/`add-user`, and
the PHC format is what makes future parameter upgrades compatible at all.
Compatibility tests cover weaker-but-in-bounds parameters verifying per
the string and out-of-bounds parameters being rejected.

## Finding 5 — crash durability of credential files (low) — fixed

`passphrase_file::write_private_atomic` now fsyncs the containing
directory after the atomic rename, so the directory entry itself survives
a crash; `write-config` now also syncs both the file and its directory.
A shared `parent_dir` helper fixes a latent bug this exposed: a bare file
name's `Path::parent` is the empty path (not `None`), which previously
would have failed or mis-synced for configs/credentials written in the
current directory.

## Finding 6 — monitor thread lifecycle (low) — fixed in full

`spawn_monitor` now returns an owned `Monitor` (`src/monitor/conn.rs`):

- The listener is nonblocking, so the accept loop polls a shutdown flag
  every 50 ms; fatal accept errors (EBADF/ENOTSOCK/EINVAL — unrecoverable
  by definition) are recorded in shared state and end the loop instead of
  being retried forever.
- Every client thread's `JoinHandle` is registered; the accept loop reaps
  finished threads as it runs (logging panics), so threads are reclaimed
  independently of process exit.
- Client threads check the shutdown flag in their waits: the event loop
  (≤1 s via the idle check) and the auth read loop, whose per-read
  blocking is capped at 500 ms so joining never waits out the 15 s auth
  deadline. A shutdown interrupting the auth step is not counted as a
  failed login.
- `Monitor::shutdown()` signals and joins everything — the accept thread
  joins all client threads before exiting — typically within 1–2 s even
  with a connected monitor. Dropping a `Monitor` without shutting down
  only signals (joining in `Drop` could block a caller for seconds); the
  contract is documented on the type and the module.
- `serve` holds the monitor, watches it with a 1 s health check
  (`Monitor::health()` — liveness is panic-proof because the accept
  thread marks itself done in a drop guard): a fatal accept error or an
  unexpected thread exit now shuts the process down with a log line
  instead of running silently without access reporting. On orderly
  shutdown the monitor is stopped and joined before the unix socket is
  unlinked.
- Regression tests cover shutdown joining all threads (connected client
  sees EOF within seconds), drop signaling, and client reaping.

## Finding 7 — stale atlas command inventory (low) — fixed

`Notes/atlas/data.mjs` now lists all eight commands in both the "Running
it" flow and the filesystem summary (`generate-edge-secret` included).
Because the credential work rewrote the same content anyway, all atlas
edge/credential descriptions were updated in the same pass: file names
and formats, fast SHA-256 verification, PHC credential storage, the
`edge_auth_failed` event kind, and the narrower `hash_slot` scope.
`SYSTEM.md` and `atlas.html` were regenerated with the documented build
(`node Notes/atlas/build.mjs`), never hand-edited.

## Documentation/config-comment fixes from Part 2

- The misleading comment in `settings.rs` ("the file names the pass-phrase
  files") now says what is true: the pass-phrase files have fixed names
  beside the config, so a world-readable config advertises where the
  credentials live.
- README rewritten for all of the above: the `generate-edge-secret`
  section and Cloudflare setup instructions, the fast-digest verification
  and its rationale, PHC credential storage and upgrade compatibility,
  `edge_auth_failed`, and the file renames throughout.

## Deliberately not done (and why)

- **Rehash-on-login parameter upgrades** — the PHC format already makes
  upgrades compatible; forced rehashing is a separate feature.
- **Property/fuzz-style tests** for `is_reserved_path`, cookie parsing,
  `split_http_list`, host validation — advisory Part 2 items, not numbered
  findings; existing boundary tests remain the coverage.
- **A size cap on credential-file reads** — the files are written by the
  tool itself and strictly parsed; noted as accepted hardening gap.
- **The byte-at-a-time upload idle-timeout trade-off** — already
  documented as accepted in the atlas.

## Verification

- `cargo fmt --all -- --check` — clean
- `cargo clippy --all-targets -- -D warnings` — clean
- `cargo test` — all suites pass
