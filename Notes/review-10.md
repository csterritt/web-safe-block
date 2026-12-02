# Code Review 10

Reviewed the repository at `85fc8a0` (`Cargo.toml`, all files under `src/` and `tests/`, `scripts/linux-build.sh`, `README.md`, `Notes/atlas/data.mjs`, generated atlas files, ADRs, and prior review notes). Particular attention went to the two newest changes: replacing plaintext `edge_secret` with the lazily verified `edge_passphrase` file, and raising monitor/edge phrases to 32 non-whitespace characters.

*Verification:* after installing the missing rustup stable toolchain, `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` all passed on Linux with rustc 1.100.1. The test run reported 162 library tests, 3 binary unit tests, and 71 integration tests (236 total), with no failures. `jj` is not installed in this environment, so read-only `git log` was used only to identify the reviewed revision.

Part 1 lists prioritized findings ordered by severity. Part 2 evaluates the codebase across the ten requested review dimensions.

---

## Part 1: Prioritized Findings

### 1. [Medium] Direct wrong edge-passphrase requests can stall first-time verification and monopolize hashing capacity

**Locations:** `src/edge_auth.rs:94-185`, `src/server.rs:44-144`, `src/state.rs:112-137`.

When `edge_passphrase` exists, `EdgeAuth` starts in `State::Enabled` with `accepted: None`. Until the first correct header value is verified, `fast()` cannot classify any single-header request, so every such request is sent to `spawn_blocking()` and then to `check_slow()`:

- `check_slow()` holds the `EdgeAuth` state mutex across the full Argon2id verification;
- wrong values are never cached, counted, rate-limited, or throttled;
- every wrong value therefore costs a full Argon2id run and queues behind every other wrong value;
- the request/connection remains open while that work queues.

With the default `max_connections = 100`, a direct attacker can keep many connections busy in expensive verifications. Those connections occupy public connection slots while they wait, and every attempt also competes for the shared `hash_slot` used by user logins and monitor authentication. A legitimate browser carrying the correct header can be stuck behind attacker-created Argon2 work; if the attacker also fills all connection slots with keep-alive traffic, the correct request may not even be accepted, so `accepted` is never populated and the cheap constant-time path never activates. Keep-alive connection-slot exhaustion is a broader pre-existing risk of any small fixed connection cap, but the expensive edge check makes the bootstrap window much worse and adds continuous CPU/hash-slot amplification on top of it.

Two qualifications matter. First, in the recommended deployment Cloudflare's “set static” transform overwrites attacker-supplied values, so traffic arriving through Cloudflare carries the correct secret and populates the cache on the first request. Second, the README requires the origin port not to be reachable directly from outside. The attack therefore applies when the port is exposed anyway — a realistic misconfiguration, and a deployment shape the edge passphrase is partly meant to defend — or to a local/unprivileged process that can reach the listener. It does not affect a perfectly firewalled same-host Cloudflare Tunnel deployment.

This is a bootstrap window after every process start. Continuously spraying wrong edge headers is cheap for a direct attacker and gives them a chance of winning that window after each restart or deployment. It also converts a password-hashing primitive intended to make offline guessing expensive into an unauthenticated online CPU/queueing amplifier. The current design is explicit in comments — cache the first correct value so later checks are cheap — but the pre-cache attack window is neither bounded nor documented as a denial-of-service trade-off.

**Recommendation:**

Treat edge-header verification as a bounded authentication service rather than an unbounded per-request hash:

- Put a small, separate concurrency/queue limit in front of edge verification and fail excess requests quickly. The queue should not be able to consume all public connection slots for long.
- Consider a design appropriate to a machine-generated high-entropy bearer secret: for example a fast prefilter or a fast keyed digest, while retaining Argon2 only if low-entropy operator-chosen secrets must remain supported. Simply rate-limiting “wrong” values is not sufficient by itself because the server cannot know a value is wrong without paying the verification cost.
- At minimum, document the restart/bootstrap exposure and operationally prime the cache with a trusted correct request immediately after startup.
- Add a regression test proving that a flood of wrong edge headers cannot starve all connection slots indefinitely before the first correct request.

### 2. [Medium] `is_admin` is silently derived from whether the user name contains `admin`

**Locations:** `src/users.rs:700-745`, especially `src/users.rs:726`; exposed at `src/users.rs:553-559` and `src/main.rs:148`.

`add_users` assigns privileges with:

```rust
let is_admin = name.to_lowercase().contains("admin");
```

There is no CLI option, database migration, or documented operator control for this flag. It is nevertheless stored in the schema, returned by `lookup`, and displayed by `list-users`. The atlas correctly notes that `serve` currently grants admins no extra rights, but the derivation rule itself is not documented in the README or command help.

This is a future authorization footgun and a current data-quality problem:

- names such as `cadmin`, `notadmin`, or `administrator` are silently marked admin;
- an operator cannot make `alice` an admin without renaming her;
- an operator cannot clear the flag for `admin-bob` without renaming him;
- if any future authorization decision trusts this column, the privilege boundary will depend on an undocumented substring rule rather than an explicit administrative action.

**Recommendation:** either remove the unused column/flag until authorization exists, or make it explicit and operator-controlled (for example an `add-user --admin` input format or a separate command). If the name-based convention is intentionally kept, document it prominently and test the security consequences before using the field for authorization.

### 3. [Medium] Interrupting the interactive monitor passphrase prompt can leave the user's terminal echo disabled

**Location:** `src/main.rs:305-331`.

`read_monitor_phrase()` disables echo by writing a modified `termios` and relies on the `EchoOff` drop implementation to restore the original settings. Rust destructors do not run when the process is terminated by the default `SIGINT`/`SIGTERM` handlers. Pressing Ctrl-C while at the passphrase prompt can therefore terminate `web-safe-block monitor` without restoring `ECHO`, leaving the invoking shell in a no-echo state (`stty sane` or a reset is then needed).

This is not a remote security issue, but it is a real local terminal-state correctness bug in a security-sensitive credential prompt.

**Recommendation:** use a well-tested terminal password prompt crate that handles restoration robustly, or install a scoped signal/cleanup mechanism while echo is disabled. At minimum, catch `SIGINT` during the prompt, restore the terminal state, and then re-raise/exit with the expected status.

### 4. [Low] Argon2 parameters are implicit in every stored credential, so parameters cannot be upgraded compatibly

**Locations:** `src/users.rs:672-698`, `src/users.rs:21-44`, `src/passphrase_file.rs:16-42`, `src/passphrase_file.rs:64-99`.

User rows store `salt` and a raw 32-byte Argon2id hash as hex. Monitor/edge files store `argon2id:<salt hex>:<hash hex>`. Neither format records memory cost, iterations, parallelism, or output length; verification always uses the current compile-time `PH_M_COST`, `PH_T_COST`, and `PH_P_COST`.

That works only while those constants never change. If the project later needs to increase memory or iteration cost — a normal response to hardware and password-cracking improvements — all existing user, monitor, and edge credentials become unverifiable unless every credential is reset or the code keeps parallel parameter sets keyed by some external schema version.

**Recommendation:** store a versioned/parameterized password-hash encoding (ideally the standard Argon2 PHC string), or add explicit parameter/version metadata and a migration/rehash-on-successful-login path. This is not an immediate vulnerability at the current fixed parameters, but the current encoding makes a routine security upgrade unnecessarily disruptive.

### 5. [Low] Passphrase-file replacement is atomic but not crash-durable at the directory level

**Locations:** `src/passphrase_file.rs:101-157`; related config creation at `src/settings.rs:97-123`.

`passphrase_file::write()` creates a private temporary file, writes it, calls `sync_all()` on the file, and atomically renames it. That is good. However, it never fsyncs the containing directory after the rename. On common Unix filesystems, a crash at the wrong time can lose the directory entry even though the file contents were flushed, potentially leaving the old passphrase file or no file at all.

`write_config()` has the broader issue that it does not fsync either the file or directory, though config replacement is less critical because the command normally runs interactively and failure is immediately visible.

**Recommendation:** after a successful rename of `edge_passphrase` or `monitor-passphrase`, open the parent directory and fsync it (with appropriate platform handling). Consider the same for `write-config`, or clearly document that atomicity rather than crash durability is the intended guarantee.

### 6. [Low] Monitor accept/client threads still have no shutdown or error-propagation path

**Locations:** `src/monitor/conn.rs:39-94`, `src/main.rs:442-447`.

This was deliberately deferred in prior reviews and remains true. `spawn_monitor()` moves the listener into an OS thread that loops in `accept()` forever; `serve()` drops the returned `JoinHandle`, so neither shutdown nor panics/fatal accept errors are observed. Per-client threads are detached in the same fashion. In the normal binary this is mostly bounded because process exit cleans everything up, but it makes the public library harder to embed, keeps threads alive for the entire test binary, and can hide monitor-thread failure until operators notice the monitor is absent.

The pending-auth cap prevents unbounded thread growth, so this is a maintainability/resilience issue rather than an acute resource vulnerability.

**Recommendation:** add a shutdown token or owned monitor task handle, propagate accept-thread failure back to `serve`, and join/cancel monitor threads during graceful shutdown. If process-lifetime operation remains intentional, make that contract explicit on the public API.

### 7. [Low] The atlas still omits `set-edge-passphrase` from the command inventory

**Locations:** `Notes/atlas/data.mjs:382`, `Notes/atlas/data.mjs:410`; generated into `Notes/atlas/atlas.html` and reflected in `Notes/atlas/SYSTEM.md`.

Most of the atlas was updated for the new edge passphrase design, but two visible inventories remain stale:

- the “Running it” flow still says there are seven commands and lists no `set-edge-passphrase`;
- the filesystem summary for `main.rs` also omits `set-edge-passphrase`.

Other nearby atlas text correctly documents eight commands and the edge-passphrase file, so this is localized drift rather than a broad documentation failure. Because `atlas.html` and `SYSTEM.md` are generated, the fix belongs in `data.mjs` followed by the documented build step.

---

## Part 2: Assessment by Review Dimension

### 1. Code quality problems

The implementation remains unusually careful for a small service. Modules have clear responsibilities, security-sensitive invariants are stated near the code, and many previous review findings have been fixed with regression tests. The best examples are the cancellation-aware login/logout audit handling, the atomic rate-limit reservation/refund guards, strict SQLite schema validation, bounded monitor queues, and careful unix-socket identity checks.

The main quality concerns are localized rather than systemic:

- the hidden name-substring derivation of `is_admin` (Finding 2);
- the monitor thread lifecycle remains a deliberate but unresolved embeddability wart (Finding 6);
- the edge-verification caching design solves steady-state cost but leaves a serious bootstrap availability hole (Finding 1).

No broad duplication, dead module, or widespread style problem stood out.

### 2. Best-practice violations

The project follows many good practices: strict config parsing, `Zeroizing` for newly normalized passphrases, no unsafe code outside the narrow terminal `isatty`/`termios` use, atomic creation of private files, security headers on gate HTML, constant-time digest comparisons, and strict reserved-path handling.

Remaining deviations are mostly hardening gaps:

- raw password hashes do not encode KDF parameters (Finding 4);
- credential-file rename durability is incomplete (Finding 5);
- terminal state restoration is not signal-safe (Finding 3);
- passphrase/config files are read with unbounded `read_to_string`; local operator control makes this low risk, but a small format-specific size cap would be better validation hygiene.

Exact-pinning `rusqlite` is defensible for supply-chain control, especially with a committed lockfile, but it also means patch-level SQLite/rusqlite fixes will not be picked up without manual review.

### 3. General mistakes

No general authentication bypass, SQL injection, memory-safety issue, or obvious panic path in normal operation was found. The two clearest logic/design mistakes are the edge-auth bootstrap starvation (Finding 1) and hidden admin derivation (Finding 2). The test suite passes cleanly, and prior logic errors in logout prechecks, cancellation reporting, body idle timers, unix monitor binding races, and batch-count reporting appear fixed in the current source.

### 4. Logic correctness and edge-case handling

Edge-case handling is generally strong:

- duplicate or malformed `Host`, `CF-Connecting-IP`, and edge-auth headers fail closed;
- reserved `__wsb` paths are detected through repeated percent decoding, encoded slashes/backslashes, dot-segment tricks, mixed case, and query/fragment suffixes;
- login bodies are size- and time-bounded;
- cancellation semantics intentionally distinguish attempts that made no guess from attempts that completed a hash or a durable session write;
- unknown users still pay an Argon2 cost against a dummy salt;
- session deletion waits for durable SQLite revocation before acknowledging logout;
- unix monitor binding uses a lock directory, device+inode identity checks, live-socket probes, and retries for filesystem races.

The largest correctness caveat is conceptual: Argon2 is an offline-guessing control, but edge verification uses it in the online request path. The cache amortizes steady-state cost only after a correct request wins the bootstrap race (Finding 1).

### 5. Security vulnerabilities and data validation

No direct session-cookie forgery, reserved-path forwarding, upstream forwarding-header spoofing, or SQL injection was found. The important positive controls are present:

- only SHA-256 hashes of session tokens are persisted;
- upstream responses cannot overwrite either session-cookie name;
- client-supplied forwarding headers and the edge credential are stripped before proxying;
- `Cache-Control` is rewritten to `private` on proxied responses;
- login CSRF checks fail closed on malformed/duplicate/non-UTF-8 headers;
- rate limiting reserves capacity before hashing and uses a global anti-IP-spray budget;
- users.db, config, passphrase files, and unix sockets are created with restrictive permissions and warnings rather than silent chmods.

The most important security issue is availability rather than confidentiality: where the listener is directly reachable, unauthenticated wrong edge headers can monopolize connection and hash capacity before the first correct value is cached (Finding 1). Related hardening gaps are that failed edge attempts produce no separate throttle/budget/audit signal, and once a correct value is cached, wrong guesses become cheap constant-time comparisons with no failure accounting. Given the intended 32+-character machine-generated secret, brute-force recovery remains impractical, but the absence of any edge-attempt budget is still worth revisiting.

As previously documented, trusting `CF-Connecting-IP` from arbitrary loopback peers when no edge file exists is a real local spoofing exposure. It is clearly warned about in the README and therefore appears deliberate rather than accidental.

### 6. Performance implications and resource usage

The design is conscious of the small-memory deployment target. Important bounds include one serialized Argon2 hash slot, capped sessions/failure ledgers, a count- and byte-bounded monitor queue, connection/read/write caps, login body caps, upstream concurrency permits, header/body timeouts, and a global exchange deadline. The monitor queue's byte accounting is approximate but conservative enough because individual event fields are strictly capped.

Performance concerns are concentrated in edge verification and lifecycle management:

- pre-cache edge verification can serialize large volumes of attacker-induced Argon2 work (Finding 1);
- detached monitor threads are bounded but never reclaimed independently of process exit (Finding 6);
- a byte-at-a-time upload is technically bounded by idle time rather than total duration and can hold an upstream permit for a long time; this is explicitly documented in the atlas and appears to be an accepted trade-off.

The body idle timers now arm only while a frame is pending, avoiding the prior backpressure false-timeout problem.

### 7. Code style and maintainability

Style is consistent, compact, and idiomatic Rust. Error strings are generally actionable and avoid leaking passphrases. Tests use shared helpers rather than repeated ad-hoc setup. The split of monitor code into `queue`, `daily`, `unix`, and `conn` is a maintainability improvement.

Large files remain large (`users.rs` and `util.rs` in particular), but much of that length is focused unit tests. The maintainability issues more likely to matter are implicit behavior (`is_admin`), fixed implicit KDF parameters, and lifecycle contracts that are described in comments but not represented in API types.

### 8. Error handling and logging

Error handling is generally fail-closed and avoids panics on external input. Throttled logging is used for repeated DB/upstream/auth/accept errors, serve-time logs are timestamped, CLI output remains untimestamped as documented, and broken-pipe writes do not panic. Poisoned mutexes are handled explicitly in the important event-push path and through `lock_or_recover()` elsewhere; while poisoning still collapses distinctions between panic and data corruption, it is a deliberate availability-oriented choice.

Notable remaining gaps:

- terminal restoration failure is not signal-safe (Finding 3);
- monitor accept-thread failure is not propagated (Finding 6);
- wrong edge-auth attempts are not separately logged or counted, making both attacks and misconfiguration hard to distinguish from generic `forbidden` events.

### 9. Test coverage and quality

Coverage is extensive and unusually integration-heavy. The current suite covers end-to-end proxying, unix upstreams, header forwarding/scrubbing, upgrade/CONNECT rejection, body stalls, timeouts, exchange deadlines, connection caps, graceful shutdown, session persistence/restart ordering, remove-user propagation, cookie edge cases, login throttling/global budgets, edge-passphrase behavior, monitor TCP/unix authentication, malformed lines, queue truncation, CLI permissions, dangling symlinks, and schema validation. All 236 tests passed.

Useful additions would be:

- a deterministic edge-auth starvation/queueing regression test for Finding 1;
- a terminal-prompt unit test abstracted behind a termios interface, if feasible;
- property/fuzz-style tests for `is_reserved_path`, cookie parsing, `split_http_list`, and host validation;
- migration/compatibility tests if credential hash formats become versioned;
- a repeated full-suite or stress run in CI rather than only local manual runs.

The suite is not merely nominal: several tests exercise real sockets, real processes, cancellation, contention, and exact line/byte boundaries. That substantially raises confidence in the reviewed behavior.

### 10. Documentation and comments

The README is detailed, operationally useful, and generally honest about trade-offs: loopback header spoofing without edge auth, monitor TCP lockout risk, direct-access requirements, Cloudflare cache behavior, restart/rotation behavior, and memory sizing. Code comments often explain not just what but why, especially in cancellation and filesystem-race paths.

Documentation defects found in this pass are small but real:

- the atlas command inventory is stale in two places (Finding 7);
- the `is_admin` naming rule is undocumented (Finding 2);
- the edge-auth pre-cache denial-of-service trade-off is not documented (Finding 1);
- the comment in the default config saying the config “file names the pass-phrase files” is slightly misleading: the file names are fixed and derived beside the config, not configurable names in the TOML.

Overall documentation quality remains high relative to the size of the project.

---

## Overall assessment

This is a carefully hardened small codebase with strong tests and a clear operational threat model. I did not find a high-severity flaw in the documented same-host/firewalled Cloudflare deployment. The most important new concern introduced or exposed by the `edge_passphrase` change is not secret storage but the online cost of bootstrapping the cached verifier when the listener is directly reachable. The remaining findings are narrower correctness, lifecycle, migration, and documentation issues rather than evidence of systemic poor quality.
