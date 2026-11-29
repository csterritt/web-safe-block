# Plan for Code Review 7

This plan covers every finding in `Notes/review-7.md`. For each finding it:

1. checks the review's claim against the current code,
2. lists the options and whether each one actually works,
3. gives a recommendation, the tests to add, and the doc changes.

This is a plan only. No code has been changed.

Rules that apply to every item (from `AGENTS.md`):

- Checks: `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Make design changes in `Notes/atlas/data.mjs`, then run `bun Notes/atlas/build.mjs`. Never hand-edit `atlas.html` or `SYSTEM.md`. The ADR markdown files in `Notes/atlas/adr/` are not generated, so they are edited directly.
- Use `jj` for version control, not `git`.
- When the work is done, write `Notes/review-7-notes.md` in the same style as `review-6-notes.md`: decisions made, and what was left alone on purpose.

Suggested order: 6 → 1 → 2 → 4 → 5+3 (they share the response body wrapper; item 3's request-body wrapper hooks into it) → 7 → 8 → 10 → 9. Items 6 and 1 change config and protocol, so it is best to land them before the smaller fixes. That way existing deployments only have to update once.

---

## 1. [High] `CF-Connecting-IP` trusted from any loopback peer

### Checking the claim

Confirmed. `client_ip` (`src/util.rs:301-317`) believes the header whenever the peer is loopback. README "Client IP" and ADR 0003 both say "any local process can still set the header; local users are trusted". The README section "Run the protected app as a separate user" calls the app untrusted. These two statements contradict each other.

The review lists four consequences. All of them hold:

- The protected app (or anything it can be tricked into requesting, e.g. SSRF) can connect to `listen_addr` from loopback and send a new `CF-Connecting-IP` with every login attempt. That gets it a fresh 10/15 min budget each time.
- Forged IPs end up in the monitor and in the gate-stamped `X-Forwarded-For`.

### Options

**A. Shared-secret edge header (recommended).**
A Cloudflare *Request Header Transform Rule* ("Set static") adds e.g. `X-WSB-Edge-Auth: <secret>` to every request for the hostname. A "set" rule overwrites any value the client sent, so visitors can't forge it. The header travels through the tunnel to cloudflared and on to the gate.

The gate would:
- trust `CF-Connecting-IP` only when this header is present exactly once and matches the configured secret (constant-time compare with `subtle`, which is already a dependency);
- always strip the header before forwarding, by adding it to `strip_forwarding_headers`' denylist (or stripping it explicitly), so the protected app never learns the secret.

Does it make sense? Yes:
- The secret lives in `config.toml`. The README already says that file must be `0600` and owned by the gate's user, so the app can't read it.
- Transform Rules are available on the Free plan.
- No change to the listener or to the network stack.

Config, following strict config (ADR 0004): add a required setting `edge_secret`. An empty string means "loopback trust, as today". When it is empty, `serve` prints a startup warning saying that local processes can forge client IPs. When set, it must be at least 32 characters (enforced).

Behaviour when the secret is set and a request lacks it or has a wrong one: **refuse with 403** (counted as `forbidden`). Do not fall back to the peer address. Two reasons:
- In this mode every legitimate request arrives via Cloudflare.
- Falling back would give `X-Forwarded-For: 127.0.0.1`, and many upstreams treat that as a privileged address.

Trade-off: the operator can no longer reach the gate directly on the machine for local testing. Document this. The "keep it but ignore the header" behaviour is a possible alternative, but it is weaker for the reason above.

The ADR 0003 alternative "shared-secret header: more moving parts for the same guarantee" was wrong. The guarantee is *not* the same: loopback cannot authenticate cloudflared. The ADR must be amended to say so.

**B. Gate listens on a unix socket; cloudflared connects to it.**
cloudflared supports `service: unix:/path.sock` ingress. A socket mode `0660` in a group shared only with cloudflared's user authenticates the peer through file permissions.

Does it make sense? It is technically the strongest option, but it is a large refactor:
- `server.rs` is built around `TcpListener`, `StallTimeoutIo` wraps `TcpStream`, and the handlers take `ConnectInfo<SocketAddr>`.
- It only works on Unix.
- It would need a new listener abstraction and a new identity model ("unix peer ⇒ trust header").

Defer it. Record it as the long-term alternative in the ADR.

**C. Firewall owner match.**
For example, `iptables -A OUTPUT -o lo -p tcp --dport 8080 -m owner ! --uid-owner cloudflared -j REJECT` (on macOS, pf's `user` keyword).

Does it make sense? Yes, as an operator-side defence that needs no code. But it is OS-specific and easy to get wrong. Document it as an optional extra layer, not as the fix.

**D. Documentation only.**
Not enough on its own, because it leaves the High finding open. It is still needed as part of A: the README must say plainly what holds and what doesn't when `edge_secret` is empty.

### Recommendation

1. A (with the 403-on-mismatch behaviour)
2. D (docs)
3. C (documented as optional)
4. Item 2's global throttle, so even forged identities can't make guessing unbounded

Leave B for the future.

### Changes

- `settings.rs`: add `edge_secret` (required) to `RawSettings`, `Settings` and `DEFAULT_CONFIG` (default `""`), plus validation and tests.
- `state.rs` `Config`: add `edge_secret: Option<String>`.
- `util.rs`: `client_ip`, `client_key` and `rate_limit_key` take the edge policy.
- An early middleware (next to `validate_host`) returns 403 when the secret is configured and doesn't match.
  - Decide whether `/robots.txt` is also gated. Recommendation: yes, everything is gated.
- `strip_forwarding_headers` removes `x-wsb-edge-auth`.
- `main.rs`: print the startup warning when the secret is empty.

### Tests

- A regression test that records today's behaviour: with `edge_secret = ""`, a loopback client's forged `CF-Connecting-IP` is believed. Keep it, renamed, as the "loopback mode" contract. The existing forwarding test already asserts this; give it a name that says so.
- With a secret set:
  - missing header → 403;
  - wrong header → 403;
  - duplicated header → 403;
  - correct header → `CF-Connecting-IP` is used for the rate limit, the monitor `ip` and `X-Forwarded-For`;
  - the edge header never reaches the upstream fixture.
- Settings: a short secret is rejected, a missing key is rejected.

### Docs

- README "Client IP": rewrite it. Add a "Cloudflare Transform Rule" setup step to "Running behind Cloudflare Tunnel".
- ADR 0003: amend it (new decision, and correct the alternatives section).
- `data.mjs`: settings count, trust model.

---

## 2. [Medium] Per-claimed-IP limit is not a brute-force ceiling

### Checking the claim

Confirmed, with one detail the review didn't mention that makes the case stronger. In `auth.rs` the `fail_delay` sleep runs *after* `spawn_blocking` returns. By then the hash slot and the `login_waiters` permit have both been released. So the 1 s delay doesn't throttle anything globally; it only ties up the attacker's own connection.

Global throughput is therefore about `min(1 / argon2_time, max_connections / (argon2_time + 1 s))`. That is roughly 60/s at 16 ms per hash, or about 5 million attempts per day, as the review says.

Ledger churn is also real. Once `max_failure_keys` (10,000) is reached, every new key evicts an old one.

### Options

**A. Global failed-login budget (recommended).**
A sliding window shared by all logins, e.g. at most 100 failures per 15 minutes. It uses the same reserve-before-hash and refund-on-success/error pattern as `reserve_attempt`. When the budget is used up, *every* new login attempt gets the existing 429 page until the window has room again.

Does it make sense? Yes:
- It turns about 5M/day into about 9,600/day, a hard ceiling no matter how many IPs the attacker has (including forged ones from item 1).
- Against the 20-character / digit / punctuation policy in `phrase_problem`, that makes online guessing hopeless.

Cost: an attacker can block *new* logins for everyone by spending about 100 requests per 15 minutes. Existing sessions (180-day TTL) are unaffected, so real users are rarely hurt. This is an availability-vs-guessing trade-off that every global control makes. Document it.

Constants go in `Limits` (not new required settings), like the other hard-coded limits:
- `max_global_failures`
- `global_failure_window`

Use a `VecDeque<Instant>` capped at `max_global_failures`, so memory is bounded and the refund can pop the exact entry.

**B. Serialize the failure delay (hold the hash slot during `fail_delay`).**
This caps global throughput at 1 attempt per second with no new state.

Does it make sense? Only partly:
- 86,400 per day is still a lot.
- An attacker fills the 32 `login_waiters` and real users get 503s anyway.

So it has A's availability cost with a weaker ceiling. Rejected.

**C. Progressive per-user delay or backoff.**
A delay only on the *response* doesn't slow down a parallel attacker. It only works as a "next attempt allowed at" timestamp per user name, with early attempts rejected without hashing. That is a temporary lockout, and it lets an attacker keep a chosen victim locked out, which is exactly the DoS the design notes reject.

There is also an information leak: if backoff state existed only for real users, a 429 for one name and a 401 for another would reveal which names exist. To avoid that, track all submitted names in a bounded map.

Does it make sense? Not as an addition to A. A already bounds the total, and C adds a targeted-DoS risk. Defer it, and note why.

**D. Stop evicting when the ledger is full (refuse new keys instead).**
With A in place, churn no longer weakens the ceiling: the global budget still counts every failure. Keep the current eviction, but document that once A exists the per-IP ledger is only there to stop one noisy client from eating the global budget alone.

**E. Telemetry.**
- Add an `EventKind::LoginThrottled` (global budget exhausted) with its own daily counter, `login_throttled`.
- Print one stderr line when the budget first runs out in a window, and one when it recovers. Use the throttled logger from 10.5.

Adding a counter changes the documented `daily_counts` field list, so update the README.

### Recommendation

A + E, with docs that describe the real model honestly:
- per-IP: 10 per 15 min;
- global: N per window;
- what an attacker can and can't do.

C and B are rejected for the reasons above.

### Tests

- Unit tests for the global window: reserve, refund, expiry, and the cap.
- Integration test using a test-only `Limits` with a small budget (e.g. 3):
  - failures from different `CF-Connecting-IP`s hit the global 429;
  - a successful login refunds its reservation;
  - the monitor shows `login_throttled`.

---

## 3. [Medium] Proxied request bodies and total exchange lifetime are unbounded

### Checking the claim

I tested this. The review gets the mechanism wrong for the common case, but the experiment turned up a different real hole, and confirms the response-side claim.

**How it was tested.** `tests/item3_probe.rs` has six observation-only scenarios. Each one:
- uses a raw-TCP client and a raw-TCP fake upstream, with every read, write and EOF logged with a timestamp;
- runs a permit probe that sends a GET every 100 ms;
- uses `Limits { max_upstream_requests: 1, upstream_response_timeout: 500ms, upstream_body_idle_timeout: 1s }`.

Run with `cargo test --test item3_probe -- --nocapture --test-threads=1`. It ran on Linux with rustc 1.100.1 and the locked hyper 1.12.0 / hyper-util 0.1.21. Two runs matched to within about 30 ms.

Every scenario except S5 POSTs with `Content-Length: 1000`; S5 is a GET.

| # | Upstream behaviour | Client upload | What happened |
|---|---|---|---|
| S1 | Waits for the whole body | 10 bytes, then stalls; writes more at 1.5 s and 2.5 s | **504 at 500 ms after the request.** At the same moment the gate closed the upstream connection (upstream saw EOF) and the client connection (client saw EOF). Permit free at the next probe (~35 ms later). The bytes written after the 504 never reached the upstream; the later write got `EPIPE`. |
| S2 | Waits for the whole body | 1 byte every 100 ms (upload making progress) | Bytes reached the upstream as sent, then **504 at 500 ms after the request anyway**. Both connections closed and the permit was freed, as in S1. |
| S3 | Sends a complete `200 ok` straight away, without reading the body | 10 bytes, then more at 1.5 s and 2.5 s | Client got the 200 at once. **The permit was free at the first probe.** The connections closed at 2.5 s, but only because the test client half-closed its socket when its last write finished. That is a harness artifact, so see S3b. |
| S3b | Same as S3 | 10 bytes, then 100 bytes at 1.5, 2.5, 4 and 6 s; socket left open for the whole 8 s | **The gate closed nothing.** Every later body write was forwarded to upstream connection 1 for the full 8 s (410 of 1000 bytes delivered). The permit was free from about 190 ms. All probe requests went to a *second* upstream connection that hyper opened, because connection 1 was still busy streaming the request body. |
| S4 | Starts a chunked 200 straight away; one 1-byte chunk every 300 ms | 10 bytes, then stalls | **The permit stayed taken for the whole 4 s** while chunks kept flowing; the 1 s body idle timeout never fired. When the client disconnected at 4 s, both connections closed at once and the permit was freed within about 70 ms. |
| S5 | Same drip as S4 | GET, no body | Same as S4: the permit stayed taken until the client disconnected. |

**What this shows:**

1. **Stalled or slow uploads to an upstream that buffers the body are bounded already (S1, S2).** `upstream_response_timeout` frees the permit, closes both connections, and hyper stops forwarding the body as soon as the response future is dropped. That answers the open question from the first draft of this plan: cancellation works. The review's "pins an upstream slot indefinitely" is wrong for this case, which is the common one.

2. **New hole: if the upstream replies early, the rest of the request body is forwarded with no limit (S3b).** Once the response is complete, the permit goes back to the pool, yet hyper keeps the client connection and the upstream connection open for as long as the client keeps trickling body bytes, at any rate.

   An authenticated client can repeat this to:
   - hold up to `max_connections` (100) client connections;
   - hold the same number of upstream connections that `max_upstream_requests` doesn't count, so the permit cap stops bounding upstream connections (hyper opens a new connection for every following request).

   This is the actual resource hole behind the review's finding, but its mechanism is different from what the review describes. It needs a valid session and an upstream that replies before reading the whole body. That is common for error replies (401, 413, redirects), and an untrusted upstream can do it on purpose.

3. **The response-side claim is confirmed (S4, S5).** A response that keeps dripping holds the permit and both connections until the client goes away. What the upload is doing doesn't matter.

4. **Upload limitation confirmed (S2).** `upstream_response_timeout` counts from the start of the request, not from the end of the upload. Any upload that takes more than 60 s to an upstream that buffers the body fails with 504, even when it is making steady progress.

5. **`max_upstream_requests` (256) vs `max_connections` (100).** Each in-flight upstream request still comes from one client connection, so permits are never the scarce resource. The finding from (2) adds that upstream connections can outlive their permit.

### Options

**D. End the request body once the response is finished or dropped (recommended).**
This fixes hole (2) directly.

How:
- Wrap the client's request body in a small `RequestBody` wrapper that also holds a `tokio::sync::oneshot::Receiver<()>`.
- The response body wrapper (`IdleTimeoutBody`) owns the matching `Sender`.
- When the response body finishes or is dropped (completed, client disconnected, idle timeout, or `forward` returning early on an error), the `Sender` is dropped. The receiver then resolves, and `RequestBody::poll_frame` ends the stream with an error.
- Hyper then aborts the upstream request and closes that upstream connection. Dropping the unread client body makes hyper's server close the client connection. S1 shows both of those mechanisms already work after a 504.

Does it make sense? Yes:
- Once an HTTP/1.1 response is complete, the exchange is over for the client. The rest of the upload has no reader that matters.
- Closing the connection when an upstream answers early is normal reverse-proxy behaviour.
- It ties every upstream connection's lifetime to a permit-holding response again.
- It is a small, testable change. It needs no new limit and no new setting.

To check while implementing: when the request body ends with an error after the response is already complete, make sure hyper doesn't log noise or retry. Upstream errors after the response come back through the client connection task, not through `forward`'s `eprintln!`. Check stderr in the test.

**A. Idle timeout on the proxied request body.**
Now that the experiment has been run, this is **not needed on its own**:
- with no response yet, the upload phase is already bounded by `upstream_response_timeout` (S1, S2);
- after the response is finished, D ends the body;
- while a response is still streaming, the permit is held by the response, and C is what bounds that.

A request idle timeout also wouldn't stop a client that drips one byte just inside the timeout. A only becomes necessary together with B (below). Rejected as a standalone fix.

**B. Start the response-header timeout after the request body has finished (together with A).**
This fixes the confirmed limitation (4), uploads over 60 s, while A bounds stalled uploads.

Cost:
- an end-of-body signal from the request wrapper to `forward`, with `forward` `select!`-ing on it;
- a new `request_body_idle_timeout`.

Even then a slow drip is bounded only by the idle timeout, not by a total limit. Recommendation: not now. Document the 60-second end-to-end limit for uploads to upstreams that buffer the body, and keep B + A as follow-up work if large uploads over slow links turn out to matter.

**C. Opt-in maximum total exchange duration.**
An absolute deadline in the response body wrapper (`Limits::upstream_exchange_max: Option<Duration>`, default `None`). This bounds (3).

Does it make sense? Yes, as opt-in. A fixed default would break SSE and long downloads, and pinning needs an authenticated session. With `None`, document that a streaming response can hold a permit and a connection for as long as the upstream keeps sending at least one frame per idle timeout (60 s).

### Recommendation

D + C (opt-in, default `None`) + docs. A on its own is rejected; B + A goes in `review-7-notes.md` as possible follow-up work. This replaces the first draft's recommendation (A + C), which was based on the hypothesis the experiment disproved.

### Tests

Turn the probe scenarios into asserting tests in `tests/proxy.rs` (raw sockets, logged-in cookie, `max_upstream_requests: 1`, short timeouts). Then delete `tests/item3_probe.rs`. It was a one-off experiment, and its helpers duplicate the ones in `tests/proxy.rs`.

1. **S1 regression (current behaviour, keep it):** an upstream that buffers the body plus a stalled upload gives 504 within the timeout; the upstream sees EOF; the client connection is closed; the permit is free (a following request gets 200); body bytes sent after the 504 never reach the upstream.
2. **S2 regression:** a dripped upload still gets 504 at the response timeout. This records the 60-second end-to-end upload limit; if B is ever done, the test changes.
3. **S3b, the fix for D:** an upstream that replies early plus a client that keeps its socket open and writes again after 1 s. Assert:
   - the client connection is closed shortly after the response completes (well under 1 s);
   - the upstream connection sees EOF;
   - the later bytes never reach the upstream;
   - no stray stderr line.

   This test fails on the current code: S3b showed the bytes being forwarded for 8 s.
4. **Early reply, upload complete:** the same upstream with the body already fully sent before the response. Keep-alive behaviour is unchanged: the next request on the same client connection works. This guards against D tearing down normal exchanges.
5. **C:** with `upstream_exchange_max = Some(1s)`, an S5-style dripping response is cut off and the permit is freed within the bound. With `None`, no test; it is documented behaviour.

### Docs

README cost-model paragraph:
- an upload has to finish, and response headers arrive, within 60 s of the start of the request;
- an early upstream reply ends the rest of the upload and closes the connection;
- streaming responses are unlimited unless `upstream_exchange_max` is set.

Update the matching atlas text in `data.mjs`.

---

## 4. [Medium] Upstream client uses hyper's ~400 KiB read buffer

### Checking the claim

Confirmed. `state.rs` builds the client without calling `http1_max_buf_size`. hyper-util 0.1.21 `legacy::Builder` has:
- `http1_max_buf_size` (default ~400 KB; **panics if less than 8192**);
- `http1_max_headers` (a header *count*, default 100).

There is no separate byte cap for response headers, so the buffer cap is the control.

Correction to the review's arithmetic: concurrent upstream requests are capped by `max_connections` (100), not by `max_upstream_requests` (256), because each comes from one HTTP/1 client connection. (The item 3 experiment found that an upstream connection can outlive its permit after an early reply, but it is still tied to one client connection, so the 100 bound holds. Item 3's fix D also ties it back to the response.) The worst case is therefore about 100 × 400 KiB ≈ 40 MiB in flight, plus up to 32 idle pooled connections that may keep their grown buffers. That is still far too much for the ~67 MiB target, so the finding stands.

### Options

**A. Reuse `max_buf_size` for the upstream side.**
Simple, but 16 KiB may be too small for some apps' response headers (large CSP headers, many `Set-Cookie`s). Those would get a 502 that the operator can only fix by also raising the client-side buffer.

**B. New required setting `upstream_max_buf_size` (recommended).**
- Default 65536.
- Minimum 8192, validated in `settings.rs` so the hyper panic can't happen.
- Worst case: 100 × 64 KiB ≈ 6.4 MiB, plus the idle pool.

Because `Limits` fields are public and library callers can build a `Config` directly, `AppState::new` must also clamp the value (or `Config` must reject values below 8192) rather than panic.

**C. Also lower `max_upstream_requests` to `max_connections`.**
Today it is an inert extra limit. Optional. Mention it in the notes, but don't change it now.

### Recommendation

B. Leave `http1_max_headers` at its default (100) and document that responses with more header lines get a 502.

### Tests

Raw upstream fixture:
- a response with a single 100 KiB header → client gets 502;
- a following normal request on the same gate succeeds, which shows the pool isn't left broken and an idle connection is reused correctly;
- a response with a 32 KiB header is accepted under the 64 KiB default.

Asserting memory use isn't practical in a portable test. Say so in the notes and don't fake it.

Settings tests cover the minimum and the missing key.

### Docs

README resource paragraph and `DEFAULT_CONFIG` comment; settings count in `data.mjs`.

---

## 5. [Medium] Trailers bypass header scrubbing

### Checking the claim

Correct as a gap in the invariant:
- Request bodies are forwarded as raw `Incoming` frames (hyper 1.x parses chunked trailers into `Frame::trailers`).
- Response bodies pass through `IdleTimeoutBody` unchanged.

As the review says, nothing is exploitable today:
- `strip_hop_by_hop` removes `Trailer` in both directions;
- hyper's HTTP/1 encoder only sends declared trailers (and only when the peer sent `TE: trailers`, which is also stripped toward the upstream).

But that is hyper's behaviour, not the gate's.

### Options

**A. Drop all trailer frames in both directions (recommended).**
Drop them in both body wrappers: the response wrapper (`IdleTimeoutBody`) and the `RequestBody` wrapper that item 3's fix D adds. A trailers frame ends the stream: mark it done and return `Ready(None)`. Trailers are always the last frame. (If item 5 lands before item 3, add a minimal request wrapper here, and item 3 extends it.)

Does it make sense? Yes. It's the smallest rule the gate can enforce itself, and it can be tested without depending on hyper. What it gives up: gRPC-web style trailers. gRPC itself needs HTTP/2, which isn't supported anyway.

**B. Scrub trailers with the header rules.**
More code, plus a second place to keep in sync with the header scrubbing. Nothing needs trailers today. Rejected for v1.

### Recommendation

A, documented as "trailers are not supported and are dropped".

### Tests

- **Unit test on the wrapper:** an inner body that yields data then trailers; assert that only data comes out and the stream ends. This is the "the gate enforces it" test the review asked for.
- **Integration, request direction:** a raw chunked request with `Trailer: X-Evil` and a `0\r\nX-Evil: 1\r\n\r\n` trailer. The upstream fixture (a hyper service that collects frames) records no trailers.
- **Integration, response direction:** the upstream fixture sends a chunked response with `Trailer: Set-Cookie` and a trailer `Set-Cookie: wsb_session=x`. The raw client read contains no trailer lines.

---

## 6. [Medium] The default monitor is an unauthenticated loopback TCP service

### Checking the claim

Confirmed:
- `DEFAULT_CONFIG` uses `monitor_addr = "127.0.0.1:8081"`;
- `spawn_monitor` calls `try_connect()` (taking the single slot) as soon as a connection is accepted, before any check, and then sends `daily_counts` and events.

So any local process can:
- read the stream;
- hold the slot, after which the operator gets `{"error":"another monitor is already connected"}`;
- grab the slot again after every disconnect.

The README warns about this, but only inside the unix-socket bullet. ADR 0005 / Q-M1 settled it with "file permissions rather than a token", which helps only users who switch to a unix socket. TCP is also the *only* option on non-Unix builds.

### Options

**A. Startup warning when the monitor is TCP.**
Trivial. Do it whatever else is chosen, at least for the TCP-without-passphrase case if C is accepted with an opt-out.

**B. Unix-socket default.**
For example `monitor_addr = "unix:monitor.sock"`, resolved relative to the config file's directory like `users_db`.

Does it make sense? Partly:
- It needs relative `unix:` paths. Today they are explicitly rejected, and tests assert that.
- The config directory has to be private.
- Deep config paths can exceed `sun_path` (104/108 bytes).
- It doesn't help non-Unix builds.

A reasonable *additional* change, but not enough alone. An absolute default such as `/run/web-safe-block/monitor.sock` fails on any machine where that directory doesn't exist (macOS dev machines, first runs), so that is worse.

**C. Passphrase file next to `config.toml` (the requested option; recommended).**

*Storage.* A file `monitor-passphrase` in the same directory as the config file (fixed name, resolved in `settings::load`, the same way `users_db` is resolved). It holds one line:

```
argon2id:<salt-hex>:<hash-hex>
```

- It reuses `users::new_salt` and `users::hash_phrase`: the same Argon2id parameters (12 MiB, t=3, p=1), the same normalization (whitespace removed, lower-cased) and the same strength policy (`phrase_problem`) as user pass phrases. No new crypto, no new dependency.
- Argon2 is the right choice even though this is "just a local file". If the file leaks, guessing it offline costs as much as guessing a user phrase.
- A fast hash (SHA-256) would be wrong here: phrases are human-chosen, so a leaked SHA-256 would be cheap to brute-force.

*Creating it.* A new CLI command `set-monitor-passphrase`:
- reads one line from stdin (like `add-user`, so a phrase never appears in argv or shell history);
- checks the line with `phrase_problem`;
- writes the file safely: a temp file in the same directory created with `create_new` and mode `0600`, then `rename` over the target, so a reader never sees a half-written file;
- refuses to write through a dangling symlink, matching `users.db`.

To remove the passphrase, delete the file (document it). Don't add a command for that.

*Loading.* `serve` reads and parses the file once at startup:
- a malformed file is a startup error (fail fast);
- if the file is readable by group or others, print the same warning `users.db` gets, and never chmod it.

Rotating the passphrase means restarting `serve`. Re-reading the file on every connection was considered and rejected: if the file were deleted mid-run, auth would quietly turn off.

*Policy.*
- When `monitor_addr` is TCP, the file is **required**: `serve` refuses to start without it, with an error that names the file and the command to create it.
- When `monitor_addr` is a unix socket, the passphrase is optional (`0600` already authenticates), but enforced if the file exists.

Requiring it for TCP is a breaking change. That is in line with earlier reviews, which added required settings, and the error message says exactly what to do.

*Protocol.* This keeps `nc` usable:
1. On connect, the server sends one line: `{"kind":"auth_required"}`. This reveals nothing.
2. The client sends the passphrase followed by `\n`.
3. The server reads at most 1 KiB, up to the first `\n`, within a read deadline (`MONITOR_AUTH_TIMEOUT`, about 15 s). It uses a blocking read with `set_read_timeout`, *before* the stream is switched to the existing non-blocking `read_eof` handling.
4. Only after a successful check does the server call `try_connect()` and send `daily_counts` and events.
5. Failure:
   - a fixed 1 s delay;
   - `{"error":"authentication failed"}`;
   - close;
   - push a monitor event / daily counter `monitor_auth_failed`, so the operator sees attempts on the next connect;
   - print a throttled stderr line (10.5).
6. A successfully authenticated client that finds the slot busy gets the existing busy message.

Usage to document:

```sh
{ printf 'monitor pass phrase: ' >&2; read -rs p; echo >&2; printf '%s\n' "$p"; cat; } | nc 127.0.0.1 8081
```

(`cat` keeps stdin open, so the monitor isn't half-closed straight away.) Typing the phrase into plain `nc` also works, but it is echoed on screen. A built-in client command (`web-safe-block monitor`, prompting without echo) can come later. It would need termios via a direct `libc` dependency (already in the lock file) and isn't required for the protocol.

*Why each design choice was made:*

- **Authenticate before taking the slot.** If the slot were taken first, an unauthenticated process could still hold it, and the denial-of-observability problem would remain.
- **Bound unauthenticated connections.** Today every accepted connection gets its own thread. To stop a flood of unauthenticated connections from creating threads without limit (and Argon2 runs of 12 MiB each), cap pending auth connections, e.g. `MONITOR_MAX_PENDING_AUTH = 4` via an atomic counter. Extra connections get `{"error":"busy"}` and are closed immediately. Run the Argon2 check under the **existing `AppState::hash_slot`**. The monitor is a plain OS thread, so it uses `tokio::sync::Mutex::blocking_lock`, which is allowed outside the runtime. That keeps "at most one 12 MiB Argon2 at a time" true for the whole process, which matters on the 67 MiB target. `spawn_monitor` then needs the slot and the parsed passphrase passed in.
- **Residual DoS.** A local attacker can still keep the few pending-auth slots full, re-opening a connection every 15 s. That delays the operator's connection, but the attacker can no longer *read* anything or *hold the stream*. This is much less than today. Document it. On TCP it can't be removed without peer identity, which TCP doesn't provide.
- **Online guessing.** Checks run one at a time, with Argon2 plus a 1 s delay per failure, against a phrase that meets `phrase_problem` (≥20 characters, a digit, punctuation). That is far beyond any realistic online attack, so no lockout is needed. A lockout would just give a local attacker a cheaper DoS.
- **Plaintext over loopback or a unix socket.** Acceptable: only root can sniff loopback, and root has already won. `monitor_addr` is still restricted to loopback, so the phrase never goes over a network.
- **Constant-time comparison** of the hex hashes with `subtle`, as `UserStore::lookup` does.
- **Why not challenge-response (HMAC)?** It would avoid sending the phrase, but the server would have to store a key the client can derive. Then the stored file is equivalent to the password: whoever reads it can log in. Plain `nc` also couldn't do it. Rejected.

*Where the code goes:*
- `settings.rs`: `MONITOR_PASSPHRASE_FILE` constant; resolve `Settings::monitor_passphrase_path`.
- `main.rs`: new command and usage text; loading and the policy check in `serve`.
- `monitor.rs`: the auth step in the accept/serve path; pending-auth counter; the `monitor_auth_failed` kind and counter.
- `users.rs`: possibly expose a small `verify_phrase(salt, phrase, expected_hex)` helper next to `hash_phrase`, so the comparison is shared.

**D. Peer-credential check on the unix socket (`SO_PEERCRED` / `getpeereid`).**
This repeats what mode `0600` already enforces. `UnixStream::peer_cred` is still unstable on 1.89, so it would also need `libc`. Not worth it. Rejected.

**E. Multiple read-only monitor consumers.**
Today events are consumed when written, so this would need a cursor per consumer and a redesign of the queue (ADR 0005). It doesn't help confidentiality at all, and once C is in place, holding the slot already requires the passphrase. Rejected for now.

**F. Remove the TCP monitor entirely.**
That would leave non-Unix builds with no monitor. Rejected.

### Recommendation

- C (TCP requires the passphrase file; unix socket uses it if present).
- A, as a one-line startup note saying which monitor auth mode is active (for TCP it can only be "passphrase").
- README: move the monitor security text into the main monitor section and add the denial-of-observability point explicitly.
- B is optional and can be added later.

Update ADR 0005 (Q-M1 resolution: token protection for TCP) and the atlas.

### Tests

- **Unit:**
  - parsing the hash file: good, malformed, wrong prefix, bad hex;
  - `set-monitor-passphrase` writes `0600`, refuses a weak phrase, replaces an existing file atomically, refuses a dangling symlink.
- **Monitor unit tests** (with a fast Argon2, or a precomputed fixture hash so tests don't run 12 MiB hashes repeatedly — decide which when implementing):
  - with a passphrase configured, a client that sends nothing gets only `auth_required`, and after the timeout it is closed and never receives `daily_counts`;
  - a wrong passphrase → error, close, `monitor_auth_failed` counted;
  - the right passphrase → `daily_counts` then events;
  - an unauthenticated client does **not** take the slot: an authenticated client connecting while an unauthenticated one is pending still gets the stream;
  - more than `MONITOR_MAX_PENDING_AUTH` pending → `busy`.
- **Integration / CLI:**
  - `serve` with a TCP monitor and no passphrase file fails with a helpful message;
  - with the file present it starts, and a monitor helper that sends the passphrase receives events.
  - Update the existing monitor integration helpers to authenticate.

---

## 7. [Low] Reserved-path matcher misses encoded separators

### Checking the claim

Confirmed. `is_reserved_path` splits on `/` and `\` *before* decoding, so `/x%2f__wsb/login` has a segment that decodes to `x/__wsb`, which doesn't match. The same goes for `%5c`. Double encoding (`%255f%255fwsb`) also isn't caught today, because decoding happens only once.

### Options

**A. Decode until nothing changes, checking every round (recommended).**
- Round 0 is the raw path.
- Each round percent-decodes the *whole* path once, as bytes. Stop when nothing changes or after a small limit (e.g. 4 rounds; after the limit, treat the path as reserved — fail closed).
- In each round, split on `/` and `\` and compare segments ASCII case-insensitively with `__wsb`.

This catches `%2f`, `%5c`, `%5f`, double encoding, and any mix of them. False positives (a real app path whose decoded form contains a `__wsb` segment) aren't realistic. `sanitize_next` uses the same function, so `next=` gets the same strictness at no extra cost.

**B. Reject any path containing `%2f`, `%5c` or `%25` with 400.**
Simpler, but it breaks legitimate apps that encode slashes in IDs (e.g. `group%2Fproject` APIs). That is too broad for a transparent proxy. Rejected.

### Recommendation

A. Also fix `percent_decode`'s doc comment, and update the README reserved-path bullet: decoded forms, encoded separators, and repeated decoding.

### Tests

Unit tests and an integration test (404 `reserved`, never forwarded) for each of:
- `/x%2f__wsb/login`, `/x%2F__wsb`, `/x%5c__wsb`, `/x%5C__wsb`
- `/%255f%255fwsb/x`, `/x%252f__wsb`

Also confirm that `/a%2fb` and `/__wsbx%2f` are still forwarded as ordinary paths.

---

## 8. [Low] Schema validation checks only two historical columns

### Checking the claim

Confirmed. `stale_schema` only looks at `users.salt` and `sessions.created`, and `init` uses `CREATE TABLE IF NOT EXISTS`. So a `users` table with `salt` but no `pass_phrase` passes, and `serve` starts and then fails on every login.

### Options

**A. Check the structure through PRAGMAs against an expected spec (recommended).**
For each table:
- `PRAGMA table_info` must match the exact column set: name, declared type, not-null flag.
- Extra columns are rejected: an extra `NOT NULL` column with no default would break our `INSERT`s.

Also check:
- `users.user_name` has a unique index with `NOCASE` collation (`PRAGMA index_list` + `index_xinfo`);
- `sessions.cookie_string` is unique;
- `PRAGMA foreign_key_list(sessions)` references `users(user_name)` with `ON DELETE CASCADE`.

A missing table is still fine where it is today: `init` creates it, and `list-users` doesn't need `sessions`. A missing `sessions_user` index is only a performance issue and `init` recreates it, so don't check it.

Keep the two historical checks and their specific "predates the current schema" message. Any other mismatch gets a new message: "has an unexpected schema: <what's wrong>".

This works for the read-only `list-users` path, because it writes nothing.

**B. Schema version marker (`PRAGMA user_version`).**
Every existing valid database has `user_version = 0`, so this would need a stamping migration (structure check, then write the version). `list-users` opens read-only and can't stamp. It still needs A's structure check once anyway. Possible later, but A alone meets the need. Not recommended now.

**C. Compare `sqlite_master.sql` text.**
Too fragile: SQLite stores the exact original text, so any formatting change to `SCHEMA` would reject valid databases. Rejected.

### Recommendation

A. The check runs in `open` in the same place as today: after the busy timeout, before `configure` (WAL) and `init`. A rejected database is still never converted to WAL. Fix the README wording to match what is really checked.

### Tests

For each of `serve`, `remove-user`, `list-users` and `add-user` (rejected, and no `-wal` file created):
- `users` with `salt` but no `pass_phrase`;
- `users` with no `is_admin`;
- `sessions` with `created` but no `cookie_string`;
- an extra `NOT NULL` column;
- `user_name` without `NOCASE`;
- `sessions` with no foreign key.

A freshly created database passes.

---

## 9. [Low] `add-user` buffers every row and has no line-length cap

### Checking the claim

Mostly right, with a sense of scale:
- Each `Pending` row is about 200 bytes, so memory for the rows grows slowly: a million lines is about 200 MB.
- The real costs are:
  - **CPU** (one Argon2 run, about 16 ms or more, per line, before anything is written or reported as committed);
  - **unbounded single lines**, because `BufRead::lines()` reads a whole line however long it is.

### Options

**A. Line-length cap (recommended).**
Read with `read_until(b'\n')` through `Read::take(MAX_LINE + 1)`. If a line goes over the cap:
- discard the rest of it up to the next `\n` without storing it;
- report `line N: skipped: longer than 1024 bytes`;
- carry on.

The cap is 1024 bytes: name ≤ 64 plus a generous phrase. Non-UTF-8 lines keep today's "unreadable" handling.

**B. Commit in chunks (recommended).**
Hash a chunk (e.g. 64 lines), insert it in one `IMMEDIATE` transaction, and repeat. This keeps the property that no write lock is held while hashing.

Behaviour change to document: if a database error happens partway through, earlier chunks are already committed. On error, report how many rows were added before it (return the partial counts with the error, or write them to `err` before returning). The `seen` set for duplicates within the batch stays across chunks. It is small.

**C. A maximum batch size.**
Not needed once A and B are in place. Rejected.

### Recommendation

A + B. Make the chunk size a parameter of an internal function so tests can use a small value.

### Tests

- A 10 KiB line is skipped with the "longer than" message, and the lines after it are still added.
- With chunk size 2 and 5 valid lines: all added, across 3 transactions.
- A duplicate name across chunk boundaries is still caught.

Don't add a memory benchmark: it can't be measured meaningfully in a unit test. Note this in the notes.

---

## 10. [Low] Small fixes

1. **Host port accepts `+80`.**
   - Confirmed: `u16::from_str` accepts a leading `+`.
   - Fix: in `valid_host`, require `!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())` before parsing.
   - Tests: `host:+80`, `host:-1`, `[::1]:+80` → 400; `host:080` is still accepted (digits only, and it is a valid u16).

2. **The query marker `?` can be cut off.**
   - Confirmed: in `record_event`, `?` is pushed and then the string is cut to 1024 bytes.
   - Fix: when a query is present, cut the raw path to 1023 bytes, then add `?`. `truncated` reports whether the path itself was cut. URI paths are ASCII, so `truncate_at`'s char-boundary handling is enough.
   - Test: a 1024-byte path plus a query → event path is 1024 bytes, ends in `?`, `truncated: true`.

3. **Non-UTF-8 arguments panic.**
   - Confirmed: `std::env::args()` panics.
   - Fix: use `args_os()`. `-c` takes an `OsString` straight into a `PathBuf`, so non-UTF-8 config paths are legitimate. The command and `NAME` must be UTF-8, otherwise print usage and exit 2. `-h`/`--help` detection compares `OsStr`.
   - Test: a CLI subprocess with a non-UTF-8 argument (Unix only, `OsStr::from_bytes`) exits 2 with the usage text and does not panic.

4. **Pass-phrase copies.**
   - Confirmed: `form.phrase.clone()` is unnecessary. `form` is owned and only `form.next` is used before the closure, so `form.user` and `form.phrase` can be moved in.
   - Zeroizing: `zeroize` 1.9.1 is already in `Cargo.lock` (pulled in by another dependency), so adding it directly brings in no new code. Use `Zeroizing<String>` for the moved phrase and for the normalized copy inside `hash_phrase` / `normalize_phrase`, and also for the monitor passphrase line from item 6.
   - Be honest about the limit: the raw form body buffered by axum/hyper (`Bytes` in `login_body_deadline` and the `Form` extractor) can't be zeroized from here. Write it down in the notes as a known limit rather than claiming full hygiene.
   - Recommendation: remove the clone (definitely); add `zeroize` for the copies we own (yes, it costs little).

5. **Upstream error logs aren't rate-limited.**
   - Confirmed: `forward` calls `eprintln!` on every failure.
   - Fix: a small `LogThrottle` (`Mutex<(Option<Instant>, u64)>`) used through a helper. It prints the first message, then at most one every 10 s, with "(N similar messages suppressed)". Use it for upstream request failures, user-lookup failures and session-save failures, and for the new item 2 and item 6 messages.
   - Test: a unit test with an injected clock: the first call prints, a burst is suppressed, the next window prints the right suppressed count.

6. **Unix-monitor hardening.**
   - Confirmed:
     - when the lock directory already exists, only `is_dir()` is checked;
     - the stale-socket probe `UnixStream::connect` blocks (on Linux, connecting to a listener whose backlog is full blocks).
   - Fix:
     - after taking the flock, `fstat` the locked fd and require `mode & 0o077 == 0`. Otherwise error with "fix permissions or remove <dir>". Owner check: a `0700` directory owned by another user can't be bound into unless we are root, so the mode check covers the realistic case. Add a uid check with `libc::geteuid` only if `libc` becomes a direct dependency anyway (e.g. for item 6's optional client). Otherwise note it.
     - warn if the parent directory is writable by group or others without the sticky bit.
     - run the liveness probe on a helper thread with a 2 s timeout. A timeout counts as "in use by another process" (fail closed).
   - README: say plainly that a private directory is *required* for the guarantees, not just recommended.
   - Hard-link portability (macOS) and the 3-byte `sun_path` margin stay as recorded in `review-6-notes.md`.
   - Tests: a pre-created lock directory with mode `0755` → bind error; a probe against a listener with a full backlog returns an error within the timeout instead of hanging (backlog 1, filled by unaccepted connects).

7. **Unix-monitor tests remove the directory before dropping the guard.**
   - Confirmed: e.g. `src/monitor.rs:1492-1493` calls `remove_dir_all` before `drop(guard)`, and other tests remove the directory while the listener and guard are still alive.
   - Fix: in every such test, drop the listener and guard first, assert that the socket and `.<name>` lock directory are gone (orderly cleanup), then remove the test directory.
   - This is a test-only change, but it should go *before* 10.6 so the new hardening is exercised by tests that clean up correctly.

---

## Things in Part 2 that aren't separate findings

These are listed so nothing is lost. Recommendation: **defer**, and record them in `review-7-notes.md` under "Left alone on purpose" unless they are cheap while touching nearby code.

- `reload_sessions` doesn't re-apply the caps, and refunds pop the newest timestamp. Both were already deferred in review-6. The item 2 global ledger should refund the exact entry from the start.
- `spawn_monitor` uses `.expect()` on thread spawn. Since item 6 touches `spawn_monitor` anyway, return `io::Result<JoinHandle>` and let `serve` exit with an error instead of panicking. It's cheap: include it with item 6.
- Monitor accept errors are silent. Item 6 rewrites this loop, so log them with the 10.5 throttle. Include it with item 6.
- Splitting `monitor.rs` and `tests/proxy.rs`, structured logging, the public API surface, and mutex poisoning: deferred, as in review-6. Item 6 adds a lot to `monitor.rs`, so consider putting the auth step in a new `src/monitor/auth.rs` submodule, or at least clearly separate functions. Choose when implementing.
- Daily counts under clock jumps going backward: already documented. No change.
