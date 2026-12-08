# Code Review 13 — Full End-to-End Review

## Executive Summary

`web-safe-block` remains in very good shape. The review-12 concurrency and signal-handler bugs are fixed, the security boundaries are unusually explicit, and validation is clean: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, and all 272 tests pass (184 lib, 5 bin, 19 cli, 13 login, 9 monitor, 32 proxy, 10 sessions).

This round found **no high-severity correctness or memory-safety bugs**. It did find **two medium-severity availability/audit-reliability issues** and three lower-severity API, operational, and documentation gaps:

1. **The stored-Argon2 “sanity” ceiling still permits a ~1 GiB allocation per verification**, 87× the current 12 MiB cost and far beyond the process’s documented memory envelope (`src/users.rs`).
2. **Exactly-full monitor batches are acknowledged without the reset-detection delay**, so the highest-volume event bursts are the ones most likely to be silently lost when a monitor closes mid-stream (`src/monitor/conn.rs`).
3. **The session design neither supports nor clearly prohibits concurrent `serve` instances sharing one `users.db`**; revocation and session-cap semantics are only eventually consistent in that configuration.
4. **Zero values for some public `Limits` fields do not mean zero**: session caps of zero still admit one session, and `max_failure_keys = 0` behaves like one key.
5. **Atlas source statistics are stale** (~10.9k source lines claimed versus 13,124 currently).

---

## Medium-Severity Findings

### 1. The stored-Argon2 cost ceiling permits a ~1 GiB verification allocation

- **Locations:** `src/users.rs:148-159, 189-214`; users of `checked_phc` include `src/users.rs` login verification and `src/passphrase_file.rs` monitor-passphrase loading/verification
- **Category:** Security / availability / defensive validation

New credentials are generated with `m=12288,t=3,p=1` — about 12 MiB per Argon2 run. The parser for stored credentials is intentionally conservative:

```rust
const MAX_STORED_M_COST_KIB: u32 = 1024 * 1024;
const MAX_STORED_T_COST: u32 = 16;
const MAX_STORED_P_COST: u32 = 4;
```

That “small enough” ceiling accepts `m=1048576`, i.e. approximately **1 GiB of Argon2 memory**, with up to 16 passes. The global `hash_slot` serializes hash attempts, but it does not reduce the size of one attempt. Consequently a corrupt row in `users.db` or a corrupt/accidentally replaced `monitor-passphrase` file can make a single verification allocate roughly a gigabyte before password verification fails or succeeds. On a small host that is enough to trigger the OOM killer; even when the allocation succeeds, it can stall the serialized login/monitor-auth path for a long time.

This is not a remote attacker-controlled parameter — the relevant files are meant to be private — but the comment says these bounds exist precisely so a corrupt database row or credential file cannot become a memory/CPU bomb. A 1 GiB ceiling does not accomplish that goal for the documented target deployment (the README describes roughly 64 MiB as a comfortable memory budget).

**Recommendation:** Reduce the ceiling to a small multiple of the generation cost — for example 64 or 128 MiB — or accept only the current parameter set plus explicitly versioned migration values. Add boundary tests at and just above the ceiling. If large future cost upgrades are expected, encode that migration policy in a named constant/comment rather than leaving two orders of magnitude of accidental headroom.

---

### 2. Full monitor batches skip the reset-detection delay and can be silently lost

- **Locations:** `src/monitor/conn.rs:616-684` (especially `672-683`), `src/monitor/queue.rs:135-164`; user-facing description at `README.md:147-153`
- **Category:** Audit reliability / correctness under failure

`serve_monitor` writes up to `MAX_BATCH` (100) events, then normally waits `PROBE_WAIT` (100 ms) and calls `read_eof` before `events.ack(...)`. That delay gives TCP time to surface a reset when the monitor process closed just before or during the write. However, the delay is deliberately skipped when the batch is exactly full:

```rust
if batch.len() < MAX_BATCH {
    thread::sleep(PROBE_WAIT);
}
half_closed |= read_eof(&mut *stream)?;
events.ack(batch.last().map(|e| e.seq), dropped);
```

The in-code comment acknowledges the residual risk, but the impact is larger than it first appears:

1. A monitor process exits while the server is waiting for work or processing a burst.
2. The next batch is exactly 100 events because a scan/login burst filled the queue.
3. The first write to the closing TCP socket often succeeds before the reset is observable.
4. Without the 100 ms wait, `read_eof` commonly sees no pending error yet.
5. All 100 events are acknowledged and removed even though no monitor consumed them. They are neither redelivered nor counted in `dropped_unseen`.

Thus loss is concentrated in precisely the high-volume periods where monitoring is most valuable. The module documentation says events are “re-reported if the connection drops unacknowledged,” and the README does not qualify the reliability story for full batches.

**Recommendation:** Treat successful `write_all` as only a transport write, never as evidence of consumption. Best: add an explicit monitor-client acknowledgement protocol (the events already carry sequence numbers). If that is too invasive, apply the probe wait regardless of batch fullness; even the simple version caps monitor drain throughput around 1,000 events/second, which is high for this audit stream. A pipelined variant can preserve throughput by acknowledging batch *N* only after a liveness check following batch *N+1*. Add a regression test that queues at least `MAX_BATCH` events, fully closes the monitor before they are written, and verifies that unobserved events remain queued or become `dropped_unseen`.

---

## Low-Severity Findings

### 3. Concurrent `serve` instances sharing one `users.db` are neither supported nor clearly prohibited

- **Locations:** `src/auth.rs:420-455`, `src/sessions.rs:153-223`, `src/state.rs:168-170`, `README.md:161`
- **Category:** Operational correctness / documentation

Sessions are persisted in SQLite, but every running process also keeps its own in-memory map and serializes created stamps only through its process-local `session_writes` mutex. Reloading from the database happens on a timer (default 60 seconds).

That design is coherent for one `serve` process plus occasional administrative commands. It is not coherent for two simultaneously running `serve` processes sharing the same `users.db`:

- A logout is durable in the database, but the other process can keep accepting the revoked cookie from memory until its next reload.
- Each process enforces the per-user and global session caps independently, so concurrent logins can overshoot the caps until reloads prune rows.
- The two processes choose eviction victims without coordinating with each other, so which sessions survive can depend on reload timing rather than a single creation order.

The README explains that rows written by “another process or an older binary” are pruned on reload, but does not distinguish administrative writers from another live `serve`. It is easy for an operator to read the persistent-session design as active/active safe when it is not.

**Recommendation:** State explicitly that only one `serve` may use a given `users.db` at a time (the reload exists for restarts, `remove-user`, and administrative changes), or enforce that invariant with a database-adjacent lock. If active/active operation is intended, session validation/revocation and creation-stamp allocation need a shared database protocol rather than process-local caches alone.

---

### 4. Zero-value `Limits` violate the public resource-bound contract

- **Locations:** `src/state.rs:24-85, 110-155`, `src/sessions.rs:77-130`, `src/rate_limit.rs:35-67`
- **Category:** Library API correctness / validation consistency

`Limits` is public and most of the crate is careful to defend library callers that bypass `settings::load` (for example hyper’s minimum buffer size is enforced defensively). But the count caps have unstated nonzero invariants:

- `max_sessions = 0` or `max_sessions_per_user = 0` cannot actually mean “no sessions.” `evictions` searches for a victim, finds none on an empty map, breaks, and the caller inserts the new session anyway. The steady-state cap becomes one rather than zero.
- `max_failure_keys = 0` behaves like a one-key cache: when the map is empty no victim exists, so `reserve_attempt` inserts the first key. Subsequent distinct keys evict it, but the configured cap of zero is never enforced.

Zero may be an invalid configuration rather than a useful one, but the public type does not say so and production construction does not validate it.

**Recommendation:** Either document and enforce `max_sessions >= 1`, `max_sessions_per_user >= 1`, and `max_failure_keys >= 1` (panicking or clamping at construction), or implement zero consistently as “deny all new sessions/tracked keys.” Unit-test both boundaries rather than only the default nonzero values.

---

### 5. Atlas source statistics are stale

- **Location:** `Notes/atlas/data.mjs:10-13`
- **Category:** Documentation freshness

The atlas advertises `~10.9k src LOC · 272 tests`. The test count is current, but `src/` is now 13,124 lines. Because `SYSTEM.md` and `atlas.html` are generated from this file, the stale statistic propagates to both outputs.

**Recommendation:** Update `Notes/atlas/data.mjs` and regenerate with `bun Notes/atlas/build.mjs` or `node Notes/atlas/build.mjs` as directed in `AGENTS.md`.

---

## Test Coverage & Quality

The suite is broad and unusually behavior-oriented: it covers proxy cancellation/timeouts/trailers/header caps, connection shutdown, CLI filesystem edge cases, session persistence and eviction, cross-site login rejection, unix-socket monitor lifecycle, monitor authentication, and clock-skew handling. The integration tests exercise real sockets rather than only pure functions.

The main gaps correspond directly to this round’s findings:

1. **No full-close/mid-burst monitor acknowledgement test.** Existing coverage exercises half-closed clients and reconnect redelivery, but not a fully closed monitor with at least `MAX_BATCH` pending events.
2. **No explicit boundary test for `MAX_STORED_M_COST_KIB`.** `checked_phc` tests algorithm/version/salt/hash shape, but not the memory ceiling that is supposed to prevent an availability failure.
3. **No tests for zero or near-zero `Limits` values.** Either zero should be rejected or its semantics should be pinned down.
4. **No multi-instance session coherence test.** That is fine if concurrent `serve` is unsupported, but then the prohibition should be documented/enforced rather than tested.

The remaining test-suite concern is inherent rather than new: several tests intentionally use short real-time sleeps for TCP/scheduler behavior. They are currently stable, but they remain the most likely source of flaky CI results on a heavily loaded host.

---

## Documentation Review

The README is detailed, threat-model aware, and generally matches the implementation closely, including the edge-secret trust model, cookie/cache rules, upstream timeouts, monitor authentication, unix-socket permissions, and memory bounds. The two documentation corrections needed are:

- qualify or fix monitor delivery semantics for full batches (Finding 2);
- clarify single-`serve` ownership of a `users.db` (Finding 3);
- refresh the atlas LOC statistic (Finding 5).

No stale review-12 statements were found in the main operational documentation during this pass.

---

## Positive Observations

- The monitor accept/client-thread lifecycle is now much more robust: wakeups, panic paths, socket shutdown, and reaping were all visibly reworked since review 12.
- Header/body/upload timeouts are layered coherently, and hyper’s timer is correctly installed for `header_read_timeout`.
- The edge-secret design avoids expensive password hashing, strips the credential before proxying, and fails closed on duplicate or malformed values.
- Session tokens are validated syntactically before hashing, persisted only as SHA-256 hashes, and revocation waits for durable database deletion.
- The unix monitor socket implementation is careful about ownership, mode, lock-directory privacy, stale sockets, temporary bind paths, and cleanup races.
- Passphrase normalization, PHC parsing, constant-time comparison, dummy hashes for unknown users, and serialized Argon2 access show a consistent understanding of authentication side channels.
- Memory bounds are pervasive: request bodies, headers, event fields, queue bytes, failure ledgers, upstream concurrency, connection counts, and monitor authentication all have explicit caps.
