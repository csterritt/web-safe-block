# Code Review 7

Reviewed the repository at `a246d89933f9ebc3ad57d090a9ae859ca2cea5a8` (the same tree as `main`): `Cargo.toml`, `src/`, `tests/proxy.rs`, `scripts/`, `README.md`, and the design notes/ADRs. This review focuses on the current post-review-6 implementation rather than re-litigating fixes already landed for downstream header limits, Host validation, forwarding-header scrubbing, monitor query redaction, session-cookie hashing under the map lock, database symlink creation, and unix-monitor publication.

*Verification note:* this environment has no installed Rust toolchain (`rustup` reports no toolchains) and no `jj` binary, so I could not run `cargo fmt`, `cargo clippy`, or `cargo test`. I used read-only `git` commands only to identify the revision because the documented `jj` workflow is unavailable here. Findings are based on static review, dependency documentation for the pinned Hyper/Hyper-util versions, and inspection of the existing tests.

Part 1 lists prioritized findings ordered by severity. Part 2 evaluates the codebase across each of the ten requested review dimensions.

---

## Part 1: Prioritized Findings

### 1. [High] Loopback is not a sufficient trust boundary for `CF-Connecting-IP`; the untrusted local application can forge every client identity

**Locations:** `src/util.rs:301-343`, `README.md:154-172`, `Notes/atlas/adr/0003-trusted-edge-header.md`.

`client_ip` trusts a single parseable `CF-Connecting-IP` whenever the TCP peer is loopback:

```rust
if peer_ip.is_some_and(|ip| ip.is_loopback()) {
    ...
    return Some(ip.to_canonical());
}
```

That distinguishes “came from this machine” from “came from the network”, but it does **not** distinguish cloudflared from any other local process. The README simultaneously says the protected application is “the thing you don't trust” and should run as a separate user, while the client-IP section says any local process can set the header and local users must be treated as trusted. Those statements cannot both describe the intended security boundary: the protected application is itself a local process even when it runs as a different UID.

Consequences:

- A compromised or merely malicious protected app can connect to `listen_addr` and choose a fresh claimed IP per login attempt, bypassing the 10-failures-per-15-minutes budget.
- It can claim loopback, private-network, or otherwise privileged addresses in the gate-generated `X-Forwarded-For`; upstream applications commonly trust such addresses differently.
- It can poison monitor logs and daily counts with attacker-chosen geographies/networks, weakening the observability that is supposed to detect brute-force activity.
- A full local exploit is not even necessary if the protected application has any server-side-request/proxy functionality that can be induced to call the gate with attacker-controlled headers.

The ADR explicitly accepts “local users are trusted”, but that is a materially different threat model from the rest of the project. If the gate is meant to contain an untrusted app, this mechanism is not enforceable as implemented.

**Recommendation:**

- Treat this as an architectural defect, not a documentation footnote. The edge identity needs an authenticated channel: for example, cloudflared (or another trusted local proxy) connecting over a unix socket whose peer credentials are checked, or a trusted local proxy injecting a high-entropy shared-secret header that untrusted processes cannot read.
- Until such a channel exists, state plainly that the per-IP login limit and monitor IP attribution are not robust against the protected app or any other local process.
- Add an independent global/adaptive login throttle (see Finding 2) so forged or rotating identities cannot convert directly into unbounded guessing.
- Add a regression test documenting the current behavior, even if the architectural fix is deferred; right now the forwarding test actually enshrines trusting any loopback client.

---

### 2. [Medium] The login rate limit is only a per-claimed-IP counter, so it is not a brute-force ceiling even when the Cloudflare path is honest

**Locations:** `src/auth.rs:64-100`, `src/rate_limit.rs:13-60`, `README.md:136`, `Notes/atlas/SYSTEM.md:135-153`.

`reserve_attempt` keys failures solely on the claimed client IP (IPv6 folded to a /64). That is useful noise reduction, but it is not a meaningful upper bound against a motivated online attacker:

- IPv4 botnets and proxy networks trivially supply many source addresses; IPv6 attackers can use multiple /64s.
- Once the 10,000-key ledger is full, every new key forces eviction of an existing key. An attacker spraying unique keys keeps the ledger in constant churn, so history is lost precisely during the attack it is meant to remember.
- The serialized Argon2 slot is an incidental throughput cap, not a policy cap. The README says one hash was about 16 ms on the development machine; even at that speed, the theoretical ceiling is roughly 5.4 million attempts/day before counting parallelism limits elsewhere. On a weaker server it will be lower, but still far above a safe online-guessing budget for weak human-chosen phrases.

A hard per-user lockout would create the denial-of-service problem the design notes correctly reject, but “no per-user control” is not the only alternative. Adaptive delays, progressive per-user backoff with a recovery path, global failure budgets, proof-of-work, or alerting thresholds can all raise cost without simply locking out a victim.

**Recommendation:**

- Add a global failed-login rate budget and/or adaptive backoff independent of claimed IP. It should fail closed or degrade gracefully during an attack rather than silently erasing ledger history.
- Consider progressive per-user delays that never become a permanent lockout.
- Emit explicit monitor/stdout telemetry when global guessing pressure is detected; the existing counters are useful but only after an operator happens to watch them.
- Document the residual online-guessing model honestly rather than presenting “10 per 15 minutes” as the effective ceiling.

---

### 3. [Medium] Proxied request bodies and total response lifetime are unbounded, so an authenticated client can pin connection and upstream slots indefinitely

**Locations:** `src/proxy.rs:120-165, 168-234`, `src/server.rs:127-181`, `src/app.rs:79-100`, `tests/proxy.rs:2311-2353, 2382-2426`.

The new timeout coverage is asymmetric:

- Login form bodies are bounded by `login_body_deadline`.
- Downstream writes have a stall timeout.
- Upstream response bodies have an idle timeout.
- **Ordinary proxied request bodies have no idle timeout at all.** `StallTimeoutIo::poll_read` passes reads through untouched, and `forward` hands the original body to the upstream client.

A client with any valid session can send request headers and then never finish a large `Content-Length` body, or dribble one byte at intervals. The upstream semaphore permit is held across `state.client.request(req).await`, so each such request occupies both a client connection and one of the upstream concurrency slots for as long as the client/upstream keeps the exchange alive. There is no test for this path; the existing slow-body tests cover only `/__wsb/login` and shutdown.

The response side has a related boundlessness: `IdleTimeoutBody` resets its timer on every frame. An upstream that sends one byte every 59 seconds can hold a permit forever. Long-lived streaming may be legitimate for some applications, so this may need to be configurable rather than universally banned, but at present the cost model has no maximum exchange duration and the documentation does not call that out.

This is not exploitable before authentication, which limits severity, but it undermines the resource-isolation story for a gate in front of software it explicitly does not trust.

**Recommendation:**

- Wrap proxied request bodies in an idle-timeout body before passing them to Hyper. A timeout should fail the upstream exchange and release the permit.
- Consider a configurable maximum total upstream exchange duration. If long streaming is intentionally supported, document that it can occupy one of the concurrency slots indefinitely.
- Add raw-socket integration tests for: no request-body bytes after headers, a body dribbled just inside the timeout, chunked bodies, and a response that emits small bytes indefinitely.
- State these bounds in the cost model rather than implying that the existing 60-second timers cover the entire proxied exchange.

---

### 4. [Medium] The upstream HTTP client still uses Hyper's approximately 400 KiB per-connection read-buffer default

**Locations:** `src/state.rs:165-188`, `Cargo.toml:12-13`, `Cargo.lock` (`hyper 1.12.0`, `hyper-util 0.1.21`).

Review 6 correctly fixed the public server-side buffer. The reverse direction remains uncapped:

```rust
let mut b = Client::builder(TokioExecutor::new());
b.pool_timer(TokioTimer::new())
    .pool_idle_timeout(config.limits.upstream_pool_idle_timeout)
    .pool_max_idle_per_host(config.limits.upstream_pool_max_idle);
```

In Hyper-util 0.1.x, `http1_max_buf_size` defaults to approximately 400 KiB per upstream connection. The upstream is local, but it is explicitly not trusted and its responses can also be influenced by authenticated remote users. Concurrent responses with very large headers can therefore amplify memory inside the gate:

- 256 active upstream requests × ~400 KiB is about 100 MiB before parsed header copies, bodies, downstream buffers, tasks, sockets, and application state.
- Up to 32 idle pooled connections per host may retain enlarged buffers after a burst.
- This alone can exceed the README's approximately 67 MiB free-memory target.

Even if the exact retention behavior changes across Hyper versions, the transient parse-time memory budget is still far too large for the stated deployment.

**Recommendation:**

- Set `http1_max_buf_size` deliberately, probably to the same order as the public-side 16 KiB budget (with a separate configurable upstream value if large upstream headers are expected).
- If Hyper-util exposes a response-header-size cap in the version in use, set that too; otherwise the buffer cap is still the important control.
- Add a raw upstream integration test that returns large response headers and assert both failure behavior and memory/connection cleanup. Include idle-pool reuse in the test because the memory-retention case happens after the first large response.

---

### 5. [Medium] Header and cookie scrubbing does not apply to HTTP trailer frames; the proxy relies on Hyper serialization side effects instead of enforcing the invariant

**Locations:** `src/proxy.rs:95-118, 144-165, 192-224`, `src/util.rs:395-466`.

The gate carefully strips session cookies, forwarding metadata, hop-by-hop fields, and upstream `Set-Cookie: wsb_session` values in the **initial header maps**. It does not inspect body trailer frames:

- Client request bodies are forwarded as opaque frames. A `Frame::trailers` can contain a completely separate `HeaderMap` that has never passed through `strip_session_cookie`, `strip_hop_by_hop`, or `strip_forwarding_headers`.
- Upstream response bodies are likewise forwarded through `IdleTimeoutBody` without inspecting trailers. A trailer can carry fields that would have been filtered or rewritten in the initial response headers, including `Set-Cookie` or cache metadata.

With the pinned Hyper 1.12 behavior, the HTTP/1 encoder generally suppresses undeclared or forbidden trailer fields, and because the proxy strips the initial `Trailer` header many such trailers may never reach the wire. I did not establish a definite live exploit against the pinned dependency. That is not a sufficient security boundary: Hyper exposes trailers to the application precisely so the application can decide what to do with them, its exact trailer-forwarding policy is not the invariant this proxy documents, and upstream Hyper discussion has considered loosening the declaration enforcement.

If a trailer is ever forwarded, the trust-splitting problem is exactly the class this proxy is trying to prevent: the gate validates one set of metadata while the protected application may consume another.

**Recommendation:**

- Make an explicit policy. The safest v1 policy is to drop all trailer frames in both directions and document that trailers are unsupported.
- If trailers must be supported, sanitize them with the same rules as headers: remove hop-by-hop/framing fields, forwarding metadata, session-cookie writes, and cache override fields; rewrite cache directives where applicable.
- Add integration tests with chunked client request trailers and chunked upstream response trailers. Do not write the tests merely against accidental pass/fail behavior of the current Hyper encoder; assert the proxy's intended contract.

---

### 6. [Medium] The default monitor remains an unauthenticated loopback TCP service even though local observability is sensitive and the app is explicitly untrusted

**Locations:** `src/settings.rs:41-47`, `src/monitor.rs:759-799`, `README.md:104-130`.

The generated default config uses:

```toml
monitor_addr = "127.0.0.1:8081"
```

Loopback binding prevents network access but does not authenticate local callers. Any local process — including the protected application even when it runs as a separate user — can:

- read IP addresses, user names, user agents, methods, paths, and login timing;
- observe when administrators rotate users or when brute-force activity occurs;
- occupy the single monitor slot indefinitely, denying the operator the stream;
- race a legitimate monitor after every disconnect.

The README does warn about this and recommends a unix socket, which softens the finding. Nevertheless the shipped default is the less-safe option, and the warning is far easier to miss than a secure default or startup warning. The sensitive data problem was reduced when query strings were removed, but the remaining metadata is still operationally sensitive.

**Recommendation:**

- Prefer a unix-socket default where the platform supports it, or require the operator to opt in explicitly to TCP monitor exposure.
- At minimum print a prominent startup warning whenever the monitor is TCP, similar to the non-loopback `listen_addr` warning.
- Document the denial-of-observability consequence of holding the single slot, not just the confidentiality consequence.
- Consider multiple read-only monitor consumers or an authenticated/token-protected TCP mode if TCP remains a first-class feature.

---

### 7. [Low] The reserved-path matcher misses encoded separator variants, despite being intentionally broader than upstream normalization

**Locations:** `src/util.rs:69-97`, `src/proxy.rs:36-43`, `tests/proxy.rs:2650-2688`, `README.md:144`.

`is_reserved_path` splits the raw path and only then percent-decodes each segment:

```rust
path.split(['/', '\\'])
    .any(|seg| percent_decode(seg).eq_ignore_ascii_case(b"__wsb"))
```

This catches `/__WSB`, `/%5f%5Fwsb/x`, doubled raw slashes, and raw backslashes. It does not catch encoded separators. For example, `/x%2f__wsb/login` is not split at `%2f`, and the decoded first segment is `x/__wsb`, not `__wsb`, so the request is forwarded. Likewise `%5c` can hide an encoded backslash separator.

Many frameworks do not treat `%2f` as a path delimiter, but some normalize or decode before routing; the implementation comment explicitly says the matcher is broad because the untrusted upstream may normalize differently. Under that stated threat model, encoded separators should fail closed rather than being passed through.

This is not an authentication bypass by itself — unauthenticated requests still do not reach upstream — but it weakens the “never forwarded” namespace invariant for authenticated traffic and for upstreams with inconsistent normalization.

**Recommendation:**

- Reject or reserve paths containing `%2f`/`%5c` in any case when they participate in decoding, or decode first and then split/conservatively detect `__wsb` at any separator position.
- Consider repeated-decode detection or explicit rejection of nested encoding for this reserved token.
- Add integration tests for `%2f`, `%2F`, `%5c`, `%5C`, and doubly encoded variants, documenting which are rejected versus merely treated as ordinary paths.

---

### 8. [Low] Database schema validation checks only two historical columns, so malformed current-shaped databases can be accepted and fail later

**Locations:** `src/users.rs:137-154, 249-310`, `README.md:142`.

`stale_schema` detects only:

- a `users` table without `salt`, or
- a `sessions` table without `created`.

`init` uses `CREATE TABLE IF NOT EXISTS`, which does not reconcile an existing table with missing or wrong columns. Consequently a database can pass the current checks while still being unusable. For example:

- a `users` table containing `salt` but lacking `pass_phrase` or `is_admin` passes `SELECT COUNT(*)` and is not “stale”; `serve` starts, but every login lookup fails;
- a `sessions` table containing `created` but lacking `timestamp` or `cookie_string` causes later reload/write failures;
- incorrect types, constraints, collations, or foreign-key behavior are not validated at all.

This is primarily robustness/data-validation rather than a remote exploit, because the database is local operator state. Still, the README's “predates the current schema is rejected” language suggests stronger validation than the code performs, and fail-fast behavior is especially important for a small system with few moving parts.

**Recommendation:**

- Validate the exact required column set (and preferably key constraints/types where practical) for both tables, or introduce a schema version marker.
- Reject malformed schemas before converting to WAL or serving.
- Add tests for tables that contain the two sentinel columns but omit other required columns.

---

### 9. [Low] `add-user` has unbounded input memory and CPU exposure because it accumulates every validated row before writing

**Locations:** `src/users.rs:356-455`.

`add_users` intentionally reads all stdin and computes every Argon2 hash before opening the write transaction. That correctly avoids holding the database write lock while hashing, but it creates a different operational problem: a large input file causes the process to retain one `Pending` row (name, salt, hash, metadata) for every valid line. `BufRead::lines()` also allocates without a per-line length cap.

This is an admin CLI rather than an internet-facing endpoint, so the severity is low. Still, accidental paste of a huge file or an untrusted batch-generation pipeline can consume substantial memory and a very large amount of CPU before the operator learns whether anything will be written.

**Recommendation:**

- Process input in bounded chunks: validate/hash a chunk, write it in one immediate transaction, then continue. This preserves most of the no-lock-while-hashing benefit without unbounded memory.
- Impose a documented maximum line length and perhaps a maximum batch size.
- Add a test or benchmark with a large input to make the memory behavior explicit.

---

### 10. [Low] Assorted correctness, hardening, and operational defects

**Locations:** `src/util.rs:468-510`, `src/app.rs:110-129`, `src/main.rs:24-30`, `src/auth.rs:105-113`, `src/proxy.rs:135-141`, `src/monitor.rs:264-401, 1445-1618`.

1. **Host port validation accepts a leading plus sign.** Rust's `u16` parser accepts `+80`, while URI `port` grammar is digits only. `valid_host` should require ASCII digits before numeric parsing.
2. **The monitor query marker can be truncated away.** When a 1024-byte path has a query, `record_event` appends `?` and then truncates to 1024 bytes, removing the marker it just added. The event is marked `truncated`, but the documented invariant “a trailing `?` marks that a query was present” is false at the boundary.
3. **Non-UTF-8 CLI arguments panic.** `std::env::args()` panics on invalid Unicode on Unix; `args_os` plus explicit validation would produce a controlled usage error.
4. **Pass phrases are copied unnecessarily and never zeroed.** `form.phrase.clone()` creates an extra copy purely to move into the blocking closure; normalization creates further copies. Process-memory disclosure is mostly outside the stated threat model, but a credential-handling service should avoid needless copies and consider zeroizing secrets where practical.
5. **Upstream error logging is unthrottled.** Every failed proxied request writes to stderr. During an upstream outage an authenticated client can turn request volume into log/journal volume. Rate-limit or aggregate repeated identical upstream errors.
6. **Unix-monitor hardening still depends on filesystem hygiene.** The lock directory's owner/mode is not validated, the foreign-socket liveness probe is a blocking real connection, and hard-linking a socket plus the temporary-name length remain portability/operational hazards (some already acknowledged in `review-6-notes.md`). The private-directory deployment recommendation is therefore not optional hardening; it is part of the mechanism's correctness assumptions.
7. **Several unix-monitor unit tests remove the socket directory before dropping the guard/listener.** That cleanup order unlinks the locked directory while it is still in use and means those tests do not really exercise orderly guard cleanup. It also masks the fact that unlinking a locked directory can invalidate path-based mutual exclusion on shared filesystems.

These are individually small, but they are inexpensive to correct and several sit directly on security-boundary code paths.

---

## Part 2: Review by Requested Dimension

### 1. Code quality problems

The implementation is generally disciplined and unusually explicit about invariants. The modules have clear responsibilities, security-sensitive choices are commented with rationale, and the session write-through design is much stronger than in the earlier reviews.

The remaining quality concerns are concentrated in boundary code:

- Trust decisions are based on convenient deployment facts (loopback peer) rather than authenticated identity (Finding 1).
- Resource bounds cover some directions of an HTTP exchange but not the whole lifecycle (Findings 3 and 4).
- Filtering is applied to initial header maps but not every metadata-bearing frame (Finding 5).
- Database validation is a pair of historical-schema heuristics rather than a schema contract (Finding 8).
- `src/monitor.rs` remains large and mixes queueing, clock/calendar logic, filesystem locking, socket publication, and connection serving. `src/users.rs` similarly combines schema, validation, credentials, file permissions, and CLI batch logic.

### 2. Best practice violations

The most significant violations are:

- trusting a bearer client-identity header based only on loopback provenance (Finding 1);
- shipping an unauthenticated local observability interface as the default (Finding 6);
- relying on dependency-default memory sizes in a memory-constrained security service (Finding 4);
- depending on serializer implementation details for trailer suppression rather than enforcing proxy policy directly (Finding 5);
- accepting malformed schema state and deferring failure to runtime (Finding 8);
- not zeroizing or at least minimizing copies of pass phrases (Finding 10).

Positive practices remain substantial: strict config parsing, Argon2id with per-user salts, constant-time hash comparison, session hashes at rest, HttpOnly/SameSite cookies, fail-closed CSRF checks, careful Host cardinality validation, wildcard `X-Forwarded-*` stripping, cache rewriting, bounded public header memory, connection caps, and graceful-shutdown deadlines.

### 3. General mistakes

Concrete mistakes include:

- incomplete proxied-body timeout coverage (Finding 3);
- omission of upstream client buffer configuration (Finding 4);
- encoded-separator gap in reserved-path matching (Finding 7);
- incomplete schema validation (Finding 8);
- loss of the monitor query marker at the truncation boundary;
- acceptance of a plus sign in a URI port;
- panic-prone use of `std::env::args` for CLI paths/names.

None of these are stylistic nitpicks; each is a mismatch between a stated invariant and actual behavior.

### 4. Logic correctness and edge case handling

Strengths:

- Session insertion/removal is serialized and write-through ordering is deliberate.
- Session eviction order survives restart through persisted creation stamps.
- Multiple cookies, malformed cookies, and non-UTF-8 cookie bytes receive unusually careful treatment.
- Cross-site POST handling fails closed in the important cases.
- Host validation rejects missing/duplicate values and absolute-form disagreement.
- Monitor daily counters have extensive clock-jump tests.
- Header-size, login-body, connection-cap, write-stall, and shutdown tests cover many adversarial network shapes.

Remaining edge-case concerns:

- Proxied upload stalls and infinite drip streams are not bounded (Finding 3).
- Trailer metadata is outside the validation model (Finding 5).
- Encoded separators create a normalization mismatch (Finding 7).
- `reload_sessions` still trusts database rows rather than re-enforcing caps and invariants; this was consciously deferred in review-6 notes, but it means malformed persisted state can amplify eviction scans or produce unexpected ordering.
- Rate-limit refunds still pop the newest timestamp rather than the exact reservation. The practical effect is small because same-key reservations are close in time, but it remains attributionally incorrect under concurrent completion.
- Daily/count behavior under backward clocks is documented in comments but necessarily unintuitive; events can land in a “future” retained day until real time catches up.

### 5. Security vulnerabilities and data validation

The highest-impact security concern is not memory corruption — the Rust code has no visible `unsafe` — but inconsistent trust boundaries:

- unauthenticated local processes can choose client identity (Finding 1);
- per-IP throttling is not a real distributed brute-force ceiling (Finding 2);
- local unauthenticated monitor access is the default (Finding 6);
- trailers create a second metadata channel outside the scrubbed-header model (Finding 5);
- upstream response heads have an overly large memory budget (Finding 4);
- malformed schema state is not fully rejected (Finding 8).

Positive security properties are significant: no session tokens at rest, strong token entropy, no query strings in monitor events, secure cookie defaults, no protocol upgrades, strict Host validation, careful forwarding-header denial, private cache rewriting, `nosniff` on gate responses, and no obvious injection-prone SQL because queries use parameters.

Data-validation gaps remain in the database schema, unix-monitor filesystem assumptions, Host port characters, and batch input size. Pass-phrase memory hygiene is weaker than ideal but should be prioritized below the remote/trust-boundary findings.

### 6. Performance implications and resource usage

The project has a much better resource model than earlier revisions: bounded sessions, failure keys, monitor queue bytes/count, header memory, login queueing, upstream concurrency, upstream idle pool, and shutdown drain.

The holes are now lifecycle asymmetries:

- slow or infinite proxied uploads can pin upstream permits (Finding 3);
- regularly dribbling response bodies can also hold permits indefinitely (Finding 3);
- upstream response-head memory can dwarf the downstream budget (Finding 4);
- `add-user` batches are unbounded in memory (Finding 9);
- reloaded over-cap session state can make eviction repeatedly scan a large map because reload does not reapply caps;
- stderr logging during upstream failure is unthrottled and can amplify request rate into journald/syslog cost.

The serialized Argon2 slot is an appropriate memory control, but it also means authentication throughput is inherently low. That makes a deliberate global/adaptive brute-force policy more important, not less.

### 7. Code style and maintainability standards

The Rust style is idiomatic and compact. Comments usually explain *why* and often identify cancellation/ownership subtleties that many projects miss. The use of small helper functions for cookie/header manipulation is good.

Maintainability concerns:

- `src/monitor.rs` and `tests/proxy.rs` have grown into catch-all files. The test file is especially difficult to reason about because raw TCP, reqwest, CLI subprocesses, unix sockets, upstream fixtures, and monitor fixtures all share one namespace.
- Several important limits are hardcoded in `Limits::default()` rather than operator-configurable. That may be a defensible simplicity choice, but new resource limits should be added consciously rather than accreted.
- The public library surface exposes pieces primarily intended for the binary/tests (`EventQueue`, `MonitorAddr`, `Upstream`, `Config`); invariants are mostly rechecked now, but the API still invites uses outside the validated CLI path.
- Scripts remain peripheral personal deployment helpers rather than portable project tooling; they should not be treated as part of the security boundary.

### 8. Error handling and logging

User-facing error handling is generally correct: internal database/upstream details are not reflected to browsers, login failures are generic, and status distinctions (502/503/504) are sensible. SQLite transaction ordering is careful.

Concerns:

- Logging is unstructured and split between stdout and stderr without levels or consistent redaction/aggregation policy.
- Upstream request failures are logged per request without rate limiting (Finding 10).
- Monitor accept errors are silent; some silence is reasonable to avoid recursive noise, but persistent fd exhaustion or socket misconfiguration may be invisible.
- `spawn_monitor` panics if the OS thread cannot be created. Thread-spawn failure is rare, but a security service should degrade or exit deliberately rather than panic after partial startup.
- Mutex poisoning is uniformly handled with `unwrap()`. The critical sections are small and panics inside them are unlikely, but a single panic can cascade into widespread request failures rather than a controlled restart/fail-closed path.

### 9. Test coverage and quality

Coverage is broad and materially better than typical for a project of this size: approximately 50 integration tests plus extensive unit tests cover authentication, session persistence/eviction, logout durability, rate limiting, cross-site posts, malformed cookies, forwarding headers, Host validation, cache rewriting, unix upstreams, unix monitor sockets, slow login bodies, oversized login bodies, connection caps, shutdown drains, response-body stalls, monitor redaction, daily counters, and CLI behavior.

Important missing coverage corresponds directly to the findings:

- no slow or never-ending proxied upload test;
- no test that a continuously dribbling upstream response cannot hold a permit forever (if a total lifetime bound is added);
- no upstream large-response-header/buffer test;
- no client or upstream trailer tests;
- no encoded `%2f`/`%5c` reserved-path tests;
- no malformed “current sentinel columns exist but other columns missing” schema tests;
- no test for local/non-cloudflared `CF-Connecting-IP` spoofing as a threat-model regression test;
- `max_login_waiters` saturation remains untested (already acknowledged in review-6 notes);
- unix-monitor cleanup tests often remove the directory before guard drop, so they do not test the cleanup invariant they appear to exercise;
- non-Unix compilation and macOS-specific socket hard-link behavior remain unverified in this environment.

The test suite is valuable but increasingly unwieldy. Splitting fixtures and adversarial network tests into focused files would make regressions easier to diagnose. Some timing tests necessarily use real sleeps; most use generous deadlines, but loaded CI machines can still make them flaky.

### 10. Documentation and comments

The README is unusually candid and detailed. The Cloudflare setup, backup warning, separate-user advice, cache warning, and cookie-port caveat are all useful operator documentation. Inline comments often capture subtle cancellation and locking reasoning accurately.

Documentation problems:

- The local-user trust caveat contradicts the separate-user/untrusted-app threat model rather than resolving it (Finding 1).
- The operational consequence of the default TCP monitor is documented, but not prominently enough relative to its default status (Finding 6).
- The cost model does not disclose unlimited proxied upload/exchange lifetime (Finding 3).
- Upstream response-header memory is absent from the resource discussion (Finding 4).
- Trailer behavior is undocumented (Finding 5).
- Reserved-path documentation does not address encoded separators or nested decoding (Finding 7).
- The schema-rejection wording implies more validation than is implemented (Finding 8).

The atlas is detailed and internally consistent, but any design corrections should be made through `Notes/atlas/data.mjs` and regenerated as required by the project instructions.

---

## Overall assessment

This is a carefully iterated codebase with unusually good attention to cancellation, persistence, header ambiguity, and bounded state. The review-6 fixes appear broadly effective. The remaining serious issues are not simple implementation sloppiness; they are mismatches between the desired security boundary and the mechanisms enforcing it.

The highest priority is Finding 1: loopback provenance cannot authenticate cloudflared in a deployment whose central premise is that another local process is untrusted. Findings 2–4 should follow because they determine whether the brute-force and memory/connection budgets mean anything under adversarial load. Finding 5 is smaller in immediate exploitability but exactly the sort of proxy invariant that should be enforced explicitly rather than inherited from a dependency's current serialization behavior.

The project does not need a large redesign to address most of these. Explicit upload/trailer body policies, an upstream client buffer cap, a startup-visible TCP monitor warning or safer default, exact schema validation, and focused regression tests are all bounded changes. The client-identity/channel problem is the one that requires an architectural decision.
