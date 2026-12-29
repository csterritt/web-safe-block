# web-safe-block — System Definition

_**This file is the living source of truth for the design.** The interactive atlas (`atlas.html`) is built from the same data; edit this file and rebuild, never the outputs._

_Question status: **0 open · 26 resolved**._

## One paragraph

web-safe-block is a small Rust program that parks itself in front of a web server you don't fully trust. The internet reaches only its public port (through a TLS terminator such as Cloudflare Tunnel); it answers every request with a small login form until someone submits a user name and pass phrase that verifies against `users.db` — then it mints a session cookie (persisted as a hash in `users.db`) and becomes a plain reverse proxy to the protected app on loopback or a unix socket. A separate local monitor endpoint — a unix socket by default, loopback TCP if configured — streams one JSON line per request to a single watcher. v1 answers protocol upgrades with a 501 instead of relaying them, and sessions survive a restart.

## Decisions locked

| Axis | Decision | ADR |
|---|---|---|
| Runtime | Rust + axum/hyper on one tokio runtime; the monitor accepts on its own OS thread and serves clients on further threads | — |
| Credential | User name + pass phrase; names are 1–64 printable ASCII, matched case-insensitively | [0001](./adr/0001-phrase-is-the-credential.md) |
| Phrase storage | Standard Argon2 PHC strings ($argon2id$v=19$m=12288,t=3,p=1$…) of the normalized phrase, looked up by user name — parameters are stored with each hash so cost upgrades do not break existing users; unknown names still cost one hash against a dummy PHC; ≥20 chars + digit + punctuation enforced at add time | [0001](./adr/0001-phrase-is-the-credential.md) |
| Sessions | Write-through to a sessions table in users.db (SHA-256 of the token only), in-memory map as cache, 3/user and 10k total with earliest-created evicted; the db write lands before the map mutates; reload at startup and on the 60s purge tick picks up remove-user and re-enforces the caps (excess rows deleted, map swapped in only after); PRAGMA user_version stamps the schema — a db at another version is refused; only one serve may use a users.db at a time (flock on <canonicalized users.db>.serve-lock, next to the symlink-resolved db; the lock file must be 0600 and owned by the serve user) | [0006](./adr/0006-sessions-persisted.md) |
| Hash work | Argon2 runs are serialized through hash_slot on the blocking pool — at most one ~12 MiB hash at a time across logins and monitor auth; edge verification is fast SHA-256 outside the slot | — |
| Client IP | CF-Connecting-IP is trusted only when the request carries one matching x-wsb-edge-auth (edge_secret present — a generated 256-bit secret stamped by a Transform Rule; the peer no longer matters) or, without that file, when the TCP peer is loopback — a trust any local process can claim. The file is loaded once at serve startup — malformed, unreadable or dangling-symlink fails closed; verification is one SHA-256 plus a constant-time compare, so wrong guesses cost the server almost nothing. Duplicate CF-Connecting-IP values fail closed to the peer; IPv6 values are canonicalized. serve warns while the file is absent | [0003](./adr/0003-trusted-edge-header.md) |
| Config | Every setting required; unknown keys rejected; relative users_db and unix monitor_addr paths resolve against the config file; session_ttl_secs bounded to 1s–10y | [0004](./adr/0004-strict-config.md) |
| Monitor | One JSON-lines client at a time; TCP requires a pass phrase (argon2id hash in monitor-passphrase next to the config), unix socket (0600 — the default, unix:monitor.sock next to the config) enforces it if present; web-safe-block monitor streams it; queue bounded by count and ~4 MiB, oldest overwritten | [0005](./adr/0005-one-monitor.md) |
| Upstream | http:// (no path) or unix:/absolute/path socket — the protected app stays on the same machine | — |
| Reserved paths | any path segment that percent-decodes to __wsb (any case, any position) is never forwarded — decoding repeats on the whole path (up to 4 rounds, encoded %2f/%5c separators count; deeper nesting fails closed as reserved); cross-site POSTs to /__wsb/ endpoints are rejected | — |
| Crawlers | /robots.txt is answered by the gate with Disallow: / for every agent, cached a day, and never forwarded | — |
| Shared caches | Upstream Cache-Control is rewritten to private (public/s-maxage/proxy-revalidate and CDN override headers dropped; a value with an unclosed quote fails closed and is dropped whole) — a shared cache must never serve a gated page | — |
| Protocol upgrades | An Upgrade header or a CONNECT request gets 501 after the session check — never proxied (a real WS relay is still a ghost) | — |

## Cost model

Bounds, not dollars — this is one process on one box. Every in-memory structure is capped:

| Resource | Bound | Where |
|---|---|---|
| Sessions | 3 per user, 10,000 total, TTL from `session_ttl_secs` (default 180d); earliest-created evicted; persisted as hashes in users.db | `src/state.rs` `Limits` + `src/sessions.rs` |
| Failed-login keys | 10,000 IPs, ≤10 stamps each, 15-minute window; fullest ledger evicts the fewest-stamp key | `src/rate_limit.rs` `reserve_attempt` |
| Global login failures | 100 per 15 min across all clients, reserved before the per-IP insert — spent = 429 `login_throttled` | `src/rate_limit.rs` `GlobalBudget` |
| Monitor auth | ≤4 pending-auth connections (`MONITOR_MAX_PENDING_AUTH`); 20 failed phrases per 15 min, read failures count | `src/monitor/` `MONITOR_MAX_PENDING_AUTH` + `src/monitor_auth.rs` |
| Argon2 memory | one ~12 MiB hash at a time, on the blocking pool, shared by logins and monitor auth (edge auth is fast SHA-256); at most 32 logins queued, extras get 503 | `src/state.rs` `hash_slot` + `login_waiters` + `src/auth.rs` |
| Client connections | 30s to send request headers; header block ≤ max_header_size (16 KiB → 431 + close); read buffer ≤ max_buf_size (16 KiB); writes may stall 60s; login body within 15s (408); at most max_connections (100) connections; 15s shutdown drain | `src/server.rs` `serve` + `src/stall_io.rs` `StallTimeoutIo` + `src/app.rs` `login_body_deadline` |
| Login POST body | 4,096 B | `src/app.rs` `LOGIN_BODY_LIMIT` in `login_body_deadline` |
| Event queue | `monitor_queue_len` (default 100) events *and* ~4 MiB retained, oldest overwritten | `src/monitor/` `EventQueue` |
| Upstream waits | 10s to connect, 60s for response headers (timed from the upload end), 60s body-idle, 60s write-stall (a body the upstream stops draining fails the connection); 256 requests upstream at once plus ≤32 idle pooled connections per host (30s); read buffer ≤ upstream_max_buf_size (64 KiB); a client upload idle 60s (upstream_body_idle_timeout) aborts the exchange with 408 | `src/proxy.rs` `forward` + `src/stall_io.rs` + `src/state.rs` pool |
| users.db | one row per user; phrase kept only as an Argon2id PHC string (parameters encoded); 5s busy timeout | `src/users.rs` |
## Reading order (the atlas chapters)

1. **The front door** — Every request arrives at one public port; everything else hides behind it. _(adds BR, CF, G)_
2. **The phrase book** — A name and a secret per person: the phrase proves you, the name says who. _(adds U)_
3. **The session table** — A correct phrase mints a token; the cookie is your ticket from then on. _(adds S)_
4. **Through to the app** — Once you're known, the gate rewrites and forwards — the app never sees the login dance. _(adds F, UP)_
5. **Slowing down guessing** — Wrong phrase? Ten tries per quarter-hour per client — and each miss costs a second. _(adds R)_
6. **Watching the door** — Every request leaves a one-line trace on the local monitor endpoint. _(adds EQ, MO)_
7. **Running it** — Nine commands: write-config, add-user, remove-user, list-users, set-monitor-passphrase, generate-edge-secret, monitor, serve, version. _(adds OP, C)_
8. **Not switched on** — Designed for, not built. _(adds WS)_
9. **The whole system** — Everything at once, for free exploration.

## Structures

### The edge

#### B · Visitor's browser

**In one line.** A person with a browser, outside, who wants in.

**What it does.** Anyone on the internet. They see exactly two things from web-safe-block itself: the phrase form, and — once they are in — whatever the protected app serves.

**How it's built.** All it ever needs to send is a `POST /__wsb/login` with `user` and `phrase` fields, then carry the session cookie (`__Host-wsb_session` under TLS). No JavaScript on our pages; plain forms only.

**Steps in execution.**

1. **Ask** — GET any path — gets the login form back until logged in.
2. **Submit** — POST the user name and phrase to /__wsb/login.
3. **Carry** — Browser sends the session cookie automatically on later requests.

#### T · TLS terminator

**In one line.** Cloudflare Tunnel (or any TLS front) — the only road in.

**What it does.** TLS is not web-safe-block's job. A tunnel or reverse proxy holds the certificate and forwards plain http to the public port, stamping the real client IP in a header.

**How it's built.** Forwards to `listen_addr` (default `127.0.0.1:8080`) and sets `CF-Connecting-IP`, plus — when `edge_secret` exists — a Request Header Transform Rule stamps `X-WSB-Edge-Auth: <secret>` (a "set" rule overwrites any client-sent value). The gate trusts the CF header **only when one matching edge-auth header arrives** — any other request gets 403 — or, without that file, only when the TCP peer is loopback; the value must also parse as an IP. The client IP feeds rate limiting, event logs and the stamped X-Forwarded-For.

**Steps in execution.**

1. **Terminate** — TLS ends here; onward hop is plain http.
2. **Stamp** — Adds CF-Connecting-IP with the real client address.
3. **Forward** — Sends the request to listen_addr.

**Questions.**

- ~~**Q-T1** If listen_addr is ever exposed directly, CF-Connecting-IP becomes attacker-controlled — should the gate only honor it from the tunnel's peer address?~~ ✓ Yes, option A: the header is honored only from a loopback peer (127.0.0.0/8, ::1, IPv4-mapped loopback), with no new config setting; other peers are keyed on their own address, and serve warns at startup when listen_addr is not loopback (2026-11-21).
- ~~**Q-T2** Loopback trust still lets any local process — including the protected app — forge CF-Connecting-IP and reset its rate-limit budget. How is that closed?~~ ✓ edge_secret (2026-11-29 plaintext key, then an argon2id pass-phrase file, now a generated 256-bit secret whose SHA-256 digest is stored, 2026-12-03): the edge stamps the secret header via a Transform Rule and the gate requires one matching value on every request — else 403 edge_auth_failed — before trusting CF-Connecting-IP; loopback is no longer the check and a remote/Docker cloudflared works. The digest file is loaded once at startup — a malformed, unreadable or dangling-symlink file refuses serve; verification is fast SHA-256, so a wrong-header flood costs almost nothing. No file keeps the old loopback rule, with a startup warning.

### The gate

#### G · The gate

**In one line.** The public listener: login page, session check, reserved endpoints, upgrade refusal, then forward-or-refuse.

**What it does.** One port answers every request the internet sends. Without a valid session you get the phrase form and nothing else; with one, your request is handed to the forwarder — unless it asks for a protocol upgrade, which earns a 501. A tiny /__wsb/ namespace carries login, logout, and nothing else.

**How it's built.** `axum` router in `src/app.rs`: `GET|POST /__wsb/login` (GET just 303s to /; POST bodies capped at 4 KiB), `GET|POST /__wsb/logout` live in `src/auth.rs`, and `GET /robots.txt` — the gate's own **Disallow: /** for every agent, never forwarded, kind `robots` — live in `src/app.rs`, fallback `proxy_or_login` in `src/proxy.rs`. With an `edge_secret` file, `require_edge_secret` runs **before** `validate_host`: a request without one matching edge header is a flat 403 no matter how malformed. Then every request passes `validate_host` — exactly one well-formed `Host` header, matching an absolute-form URI if there is one — or gets **400**. Any path with a segment that decodes to `__wsb` (any case, percent-encoded — including `%2f`/`%5c` separators revealed by repeated decoding, up to 4 rounds, deeper fails closed — any position) is a 404 **reserved**. The root login page — a `front_page_message` paragraph above the form — is **rendered once at startup** (`AppState.root_page`) and answered `Cache-Control: public, max-age=3600` with `Vary: Cookie`; other paths render per request and stay no-store. The login form carries a sanitized `next` so a successful login returns you to what you asked for. Cross-site POSTs are refused via `Sec-Fetch-Site` (`same-origin`/`none` pass), then an `Origin` that must match Host — https when cookies are Secure — whose authority must itself be well-formed (a bad port or userinfo fails closed) and carry **nothing after it** (a path, query or fragment fails closed). A POST with neither header is refused too. The check runs as a route layer on the login/logout POSTs — on headers alone, **before any body is buffered** — with the in-handler check as a backstop; the login/logout 303s are `Cache-Control: no-store`. Phrase checks run on the blocking pool, **one Argon2 hash at a time** (`hash_slot`), and at most **32 logins may queue** for it — extras get 503, kind `login_busy`; the queue check runs **before any failure ledger is touched**, so a busy refusal spends no budget. Authenticated requests with an `Upgrade` header get **501**, kind `upgrade`. Every request exits through `record_event` middleware: the event is built up front inside a **drop guard** (`PendingEvent`), so a cancelled request still reports — status **499** for a client-closed request unless a provisional outcome was already recorded; the login/logout outcome decided inside the blocking closures counts and records even when the client has gone, while one cancelled before the lookup refunds both ledgers. Gate pages are frame-denied; apart from the anonymous root login page and `/robots.txt`, they are `no-store`.

**Steps in execution.**

1. **Route** — /__wsb/ endpoints handled here; unknown ones are 404 reserved.
2. **Authenticate** — Check every cookie under the configured session-cookie name — first valid wins; expired ones drop lazily. A tossed cookie under the other name is ignored.
3. **Decide** — Login page (401), the login/logout handlers, 501 for upgrade attempts, or hand to the forwarder.
4. **Report** — Attach an Outcome; middleware pushes one event per request.

**Questions.**

- ~~**Q-G1** Should GET /__wsb/logout end the session?~~ ✓ No — GET shows a confirm form; only POST destroys the session, and cross-site POSTs are rejected (review-1 finding 5, fixed).
- ~~**Q-G2** Cross-site POST checks fall back to Origin only when Sec-Fetch-Site is absent; a client sending neither is allowed through. Keep that posture?~~ ✓ No, option B: fail closed — a POST to /__wsb/login or /__wsb/logout with neither Sec-Fetch-Site nor Origin gets 403 forbidden; every supported browser sends Origin on POST, and scripted clients must add one of the headers (2026-11-21).
- ~~**Q-G3** A client that disconnects mid-login drops the hash_slot guard while its Argon2 run continues — rapid resets can stack many 12 MiB hashes in parallel and OOM the box. Move an owned guard inside the blocking task?~~ ✓ Fixed — owned hash_slot (and session_writes) guards now move inside the blocking closures, so a cancelled request cannot release them early; at most 32 logins may queue for the slot, extras get 503 login_busy (review-4 finding 1, fixed).
- ~~**Q-G4** A non-UTF-8 byte in any sibling cookie makes parse_cookies skip the whole Cookie header — a valid wsb_session is ignored (lockout loop) and logout then revokes nothing server-side. Parse cookies on raw bytes like strip_session_cookie does?~~ ✓ Fixed — session_tokens parses Cookie headers on raw bytes, matching the configured session-cookie name and keeping only UTF-8 values (review-4 finding 3, fixed).

#### S · Session table

**In one line.** The gate's memory: hashed token → user + expiry, cached in RAM and persisted in users.db.

**What it does.** A small table that answers "who is this cookie?" Login puts a random token in; every later request trades the cookie for a user name. A restart reloads the live sessions — nobody is logged out.

**How it's built.** `HashMap<String, Session>` behind a `Mutex`, write-through to the `sessions` table in `users.db`. Tokens are **32 random bytes, hex**; only their **SHA-256 hash** is stored — the raw token exists solely in the Set-Cookie header. Each session also gets a unique, increasing `created` stamp (unix µs, persisted) — when a cap is hit, expired entries drop first, then **the earliest-created is evicted**, so expiry changes can't reshuffle the order. On login the db write (insert + evictions, one transaction) lands **before** the map mutates; a failed save evicts nothing. Caps: 3 per user and 10,000 total — re-enforced on every reload (excess rows deleted, the map swapped in only after the delete). Every cookie under the configured session-cookie name is checked — `wsb_session`, or `__Host-wsb_session` when cookie_secure (the prefix pins Secure/Path=/no-Domain so a sibling subdomain cannot toss one) — the first valid wins; expired ones drop lazily. The table is reloaded at startup and every 60s, dropping expired rows and picking up sessions deleted by `remove-user`.

**Steps in execution.**

1. **Insert** — new_token() → hash → Session{user, expires, created}; plan evictions (earliest-created first); write rows to users.db, then mutate the map.
2. **Check** — Each offered cookie → SHA-256 → lookup; valid + unexpired → user name.
3. **Reload** — At startup and every 60s: delete expired rows, clear the map, refill from the table — also sees remove-user deletions.

**Questions.**

- ~~**Q-S1** Sessions die on restart — acceptable while this guards one box, or should they persist?~~ ✓ Persisted — write-through to the sessions table in users.db, hashes only, reload at startup and on the purge tick (ADR 0006, 2026-11).
- ~~**Q-S2** A running serve notices remove-user deletions only on the 60s reload — is up to a minute of grace acceptable?~~ ✓ Yes — up to 60s is accepted; restart serve after remove-user to drop the sessions immediately (2026-11-23).
- ~~**Q-S3** A client that disconnects while a session write is in flight drops the session_writes guard but not the blocking db call — the table can commit a session the map never learns, or keep rows the write evicted, until the next reload. Move the owned guard and the map mutation inside the blocking task?~~ ✓ Fixed — login, logout and the purger move the owned session_writes guard into the blocking closure, which also performs the map mutation on success (review-4 finding 1, fixed).

#### R · Failure ledger

**In one line.** Ten failed logins per quarter-hour per client — and each miss costs a second.

**What it does.** The brute-force brake. Every failed login is written down against the client's IP; after ten in fifteen minutes the answer is "too many attempts" until the window slides past.

**How it's built.** `HashMap<ip, Vec<Instant>>`, keyed by client IP — **IPv6 clients count per /64** network, and an IPv4-mapped IPv6 address folds to plain IPv4. Checks run in order so a refused attempt touches as little as possible: **per-IP check first** (a key already at 10 in-window gets 429 without inserting anything), then the `GlobalBudget` reserve (refused = 429 `login_throttled`, per-IP ledger untouched), then **one attempt is reserved under a single lock** before the database lookup — refunded on a db error and on success (a success only undoes its own reservation, so failures against other names keep counting), kept on a wrong phrase. The global budget caps failures at **100 per 15 minutes across all clients** — once spent, every new login waits out the window, so forged client IPs cannot multiply the guess count (an attacker can block new logins for everyone but not exceed ~9,600 guesses/day). The exact-instant refund applies here too. Ledger bounded to 10,000 keys — when full, the key with the fewest in-window stamps (then oldest last failure) is evicted, so a throttled key keeps its budget. A wrong answer also waits 1s before responding.

**Steps in execution.**

1. **Reserve** — Count this attempt under one lock; refuse if the key already has 10 in-window.
2. **Judge** — Lookup miss → keep the stamp; db error or success → refund it.
3. **Delay** — Failed logins sleep 1s before the 401.

**Questions.**

- ~~**Q-R1** Limiting keys on client IP — visitors sharing one NAT or carrier-grade address share the 10/15min budget. Acceptable?~~ ✓ Yes — a shared budget behind one NAT or carrier-grade address is accepted (2026-11-23).
- ~~**Q-R2** Should failures count the attempt before the lookup (atomically)?~~ ✓ Yes — reserve_attempt takes the slot under one lock, then refund/clear reconciles (review-1 finding 7, fixed).
- ~~**Q-R3** Keyed on the full IP — an IPv6 client rotating host bits inside its /64 gets a fresh 10-attempt budget every request. Key IPv6 on the /64 prefix, or add a per-user-name throttle?~~ ✓ IPv6 clients now rate-limit per /64 (rate_limit_key; IPv4-mapped IPv6 folds to plain IPv4) — deliberately no per-user-name throttle, which would let anyone lock a user out (review-4 finding 4, fixed).

#### U · Phrase book

**In one line.** The sqlite file of who may enter — salted phrase hashes only, never phrases.

**What it does.** The list of people allowed in. It stores each user name and the Argon2id PHC string of their normalized phrase — parameters and salt encoded — not the phrase itself. The gate asks it "does this name + phrase verify?" on every login.

**How it's built.** NaN

**Steps in execution.**

1. **Normalize** — Drop all whitespace, lower-case ("Open Sesame" == "opensesame").
2. **Hash** — Argon2id of the normalized phrase with a fresh salt — the PHC string is what is stored.
3. **Lookup** — SELECT row WHERE user_name = ?1, then verify the Argon2id hash in constant time.
4. **Manage** — add-user inserts; remove-user deletes the row and its sessions; list-users prints names.

**Questions.**

- ~~**Q-U1** There is no remove-user or phrase-rotation command — revoking someone means editing users.db by hand. Acceptable?~~ ✓ remove-user NAME deletes the row — and now their sessions too (2026-11). A running serve drops those sessions on its next 60s reload; phrase rotation is still add-then-remove.
- ~~**Q-U2** Why not a per-user salt on the hash?~~ ✓ Done — the move to user name + phrase (commit c3f8099) gave a name to salt against: Argon2id with a random per-user salt replaced unsalted SHA-512 (ADR 0001 superseded).
- ~~**Q-U3** add-user holds the WAL write lock across stdin reads and every Argon2 hash — a large batch stalls serve logins past the 5s busy timeout, and the deferred read-then-write can fail SQLITE_BUSY outright. Hash first, then insert in one immediate transaction?~~ ✓ Fixed — lines are validated and hashed with no transaction open (concurrent writers proceed), then BEGIN IMMEDIATE inserts them with ON CONFLICT DO NOTHING (review-4 finding 2, fixed); since 2026-11-29 commits happen in batches of 64 lines and stdin lines are capped at 1024 bytes.

### Through to the app

#### F · Forwarder

**In one line.** Rewrites the request, scrubs it, sends it upstream, brings the answer back.

**What it does.** Once you are known, this is the actual proxy. It points your request at the protected app, removes everything that could confuse or poison it — including the session cookie itself — and returns the app's answer.

**How it's built.** `hyper-util` client in `forward()` (`src/proxy.rs`), connecting over TCP or the configured unix socket (same 10s connect timeout). Swaps scheme+authority for `upstream`; strips both session-cookie names (`wsb_session` and `__Host-wsb_session`), hop-by-hop headers (a client `Connection` header can't remove Host or Content-Length), and **all client-sent forwarding headers** — every `X-Forwarded-*` plus a denylist (Forwarded, X-Real-IP, CF-Connecting-IP and the other CF client-IP headers, True-Client-IP, X-Client-IP, X-Cluster-Client-IP, Fastly-Client-IP, X-Original-Forwarded-For, Client-IP, X-Originating-IP, X-Remote-IP, X-Remote-Addr, X-Envoy-External-Address, X-URL-Scheme, Front-End-Https, X-Host, X-Original-Host, CF-Visitor, X-Original-URL, X-Rewrite-URL, X-WSB-Edge-Auth) — CF-Connecting-IP and the edge credential are read for the trust check first but **never forwarded**; `Expect` is dropped too (the gate already answered any 100-continue) — then stamps its own X-Forwarded-For (client IP), -Proto (https when cookies are Secure), -Host. 10s connect, 60s response-header deadline that starts when the upload ends → 502/504 (a slow-but-progressing upload is bounded by its own 60s idle timeout, a stalled one ending the exchange with **408** — still, a byte-per-period dripper can hold a permit indefinitely), plus a 60s write-stall timeout on the upstream socket itself (`upstream_write_stall_timeout`, library-only — an upstream that stops draining a request body fails the connection instead of hanging the exchange forever), plus a 60s body-idle timeout (`IdleTimeoutBody`) that cuts off stalled streams — the timer arms only while a frame is pending, so backpressure never burns the idle budget. An early upstream reply ends the rest of the upload: the response body holds a oneshot that, when dropped, makes `RequestBody` error out so hyper aborts the upload and closes that upstream connection. Trailers are **dropped in both directions** (a trailers frame always ends the stream). `Limits::upstream_exchange_max` (library-only, not a config key) adds one shared whole-exchange deadline — bounding the upload wait, the response-header wait and the response body. At most **256 requests** run upstream at once — extras get 503 — and the permit is held until the response body finishes — and a client that stops reading loses the connection (and the permit) after the 60s write-stall timeout in `src/stall_io.rs`. Each upstream connection's read buffer is capped by `upstream_max_buf_size` (64 KiB, approximate — a single read can overshoot ~2×, so only a header block far over it reliably fails) — a response header block that doesn't fit earns the client a 502; worst-case buffer memory ≈ max_connections × upstream_max_buf_size (≈6.4 MiB default) plus up to 32 idle pooled connections per host. Upstream Cache-Control is **rewritten to private** (public/s-maxage/proxy-revalidate and CDN override headers dropped) so a shared cache never serves a gated page; upstream Set-Cookie for either session-cookie name is dropped. Upgrade requests never reach here — the gate answers them 501.

**Steps in execution.**

1. **Rewrite** — Keep path+query; replace scheme and authority with upstream.
2. **Scrub** — Session cookie out; hop-by-hop out; client forwarding headers out.
3. **Stamp** — Write X-Forwarded-For/-Proto/-Host from verified values.
4. **Send** — 10s connect timeout, 60s to response headers, 60s write-stall on the upstream socket; else 502/504 (408 for a stalled client upload); cap 256 concurrent, else 503.
5. **Return** — Strip hop-by-hop on the way back; drop any session-cookie Set-Cookie under either name.

**Questions.**

- ~~**Q-F1** Trust client-sent X-Forwarded-* / X-Real-IP headers?~~ ✓ No — inbound forwarding headers are discarded and rebuilt from verified proxy metadata (review-1 finding 1, fixed).
- ~~**Q-F2** Only connect (10s) and response-header (60s) deadlines exist — a response that stalls mid-body streams forever. Is that a real exposure?~~ ✓ Fixed — a 60s body-idle timeout (IdleTimeoutBody) ends stalled streams, and a 256-permit semaphore bounds concurrent upstream requests (commit f5285b2).
- ~~**Q-F3** The body-idle timer only runs while downstream polls frames — a slow-reading client can hold an upstream permit indefinitely. Idle the connection, not just the upstream read?~~ ✓ Fixed — a custom accept loop (src/server.rs) wraps each connection in StallTimeoutIo: a write stalled 60s fails the connection, plus a 30s header-read timeout; a stalled client frees its permit (review-4 finding 5, fixed).
- ~~**Q-F4** The upstream socket had no write timeout at all — an upstream that stops draining a request body hangs the exchange (and its permit) forever once the socket buffers fill. Bound it?~~ ✓ Fixed — both upstream connectors wrap their streams in the same StallTimeoutIo (upstream_write_stall_timeout, 60s, a Limits field only): the write fails TimedOut, the request gets 502, and the permit frees; a client-side mid-upload stall is a 408, not a 502 blamed on upstream (review-11 finding 1, fixed).

#### A · Protected app

**In one line.** The web server being sheltered — bound to loopback or a unix socket, reachable only through the gate.

**What it does.** Whatever app you are protecting: a blog, a dashboard, a thing that was never hardened. It sees only requests the gate already decided to allow, carrying honest forwarding headers.

**How it's built.** Any http server on `upstream` (default `http://127.0.0.1:3000`, http with no path — or `unix:/absolute/path.sock`, where **file permissions** keep other local processes out; a loopback TCP port cannot). It receives the visitor's `Host`, `X-Forwarded-For/Proto/Host` and never a session cookie.

**Steps in execution.**

1. **Serve** — Handle the request as if the caller were already trusted.
2. **Respond** — Answer streams back through the forwarder to the visitor.

**Questions.**

- ~~**Q-A1** Upstream is http-on-loopback only — will a real deployment ever need https upstream or a unix socket?~~ ✓ Unix socket: yes — upstream = "unix:/absolute/path.sock" (2026-11-23); socket permissions keep other local processes out. https upstream: not supported; use a sidecar (stunnel/socat) if the app is off-host.

### Operating it

#### O · Operator

**In one line.** The person with shell access who owns the box.

**What it does.** You, on the machine itself: writing the config, adding users by piping lines, starting the server, and tailing the monitor with the built-in monitor command.

**How it's built.** Everything is one binary: `web-safe-block write-config | add-user | remove-user | list-users | set-monitor-passphrase | generate-edge-secret | monitor | serve | version`, plus `-c path` for a non-default `config.toml`. Watching is `web-safe-block monitor`, which answers auth_required when challenged (nc still works on TCP).

**Steps in execution.**

1. **Configure** — write-config emits a commented config.toml; refuses to overwrite.
2. **Populate** — add-user reads "name pass phrase…" lines from stdin.
3. **Maintain** — list-users shows names; remove-user NAME deletes the user and their sessions.
4. **Run** — serve binds the public port and the monitor endpoint.
5. **Watch** — web-safe-block monitor answers auth_required (TTY echo-off or piped stdin) and streams the events to stdout.

#### C · CLI & config

**In one line.** Nine commands and one strict config file.

**What it does.** The whole control surface. write-config lays down a commented config.toml; add-user, remove-user and list-users maintain the phrase book; set-monitor-passphrase stores the monitor credential hash; generate-edge-secret mints the edge secret; monitor tails the event stream; serve runs everything; version prints the program version without reading a config file. The config is all-or-nothing: every setting must be present and no unknown keys are allowed.

**How it's built.** `src/main.rs` + `src/settings.rs`. Twelve settings, **all required, unknown keys denied**: users_db, listen_addr (a literal IP:port), upstream, front_page_message, session_ttl_secs (1s–10y), cookie_secure, monitor_addr (unix socket created 0600 — default unix:monitor.sock resolved next to the config — or loopback TCP), monitor_queue_len (≥1), max_header_size (1024–max_buf_size), max_buf_size (≥8192), max_connections (≥1), upstream_max_buf_size (≥8192 — a response header block that does not fit is cut off with 502). The old plaintext edge_secret key is rejected as unknown. Relative users_db resolves against the config file directory, as do the fixed-name `monitor-passphrase` and `edge_secret` files. The monitor file is one standard Argon2 PHC string (parameters encoded); the edge file is `sha256:` of a generated 256-bit secret. Both are written atomically 0600 with the directory entry synced for crash durability. A TCP monitor_addr refuses to start without the monitor file; a unix socket enforces it only when present — a dangling-symlink file is refused outright rather than treated as absent. The edge file is optional: it is loaded and validated once at startup — a malformed, unreadable or dangling-symlink file refuses serve — and verification is fast SHA-256 — no cache, no bootstrap window. The monitor phrase is normalized like user phrases (whitespace stripped, lower-cased) and needs ≥32 non-whitespace chars + digit + punctuation. config.toml itself is written **mode 0600**, and any file these commands open that is group/other-accessible earns a stderr warning, never a chmod.

**Steps in execution.**

1. **write-config** — Emit defaults with comments; refuse to overwrite an existing file.
2. **add-user** — Per stdin line: first word = name, rest = phrase; weak or duplicate lines skipped; any skip fails the exit code.
3. **remove-user NAME** — Deletes the row and its sessions in one transaction; errors if the name is not found.
4. **list-users** — Print user names, sorted.
5. **set-monitor-passphrase** — Read one phrase line from stdin — prompted twice with echo off on a TTY; write its Argon2 PHC string to monitor-passphrase (0600, atomic rename + dir sync).
6. **generate-edge-secret** — Generate a random 256-bit secret, print it once first, then write its sha256 digest to edge_secret (0600, atomic rename + dir sync; a failed write means the printed secret was never stored).
7. **monitor** — Connect to monitor_addr (unix or TCP); answer auth_required when challenged (TTY echo-off or piped stdin); stream events to stdout.
8. **serve** — Load config + users.db (must exist, be current schema, and be non-empty) + any monitor pass phrase file; edge_secret loads at startup; bind the public port and the monitor.
9. **version** — Print the program version from Cargo.toml (no config file needed).

**Questions.**

- ~~**Q-C1** Single config file, no environment overrides or flags — fine for a small self-hosted tool, or will it annoy deployment?~~ ✓ Fine — one strict config file, no env overrides or flags, stays the design (ADR 0004, 2026-11-23).
- ~~**Q-C2** If the monitor accept thread dies, serve shuts down — but it used to exit 0, so a Restart=on-failure supervisor never restarted it. Fixed?~~ ✓ Fixed — the watchdog flags its shutdown and serve exits nonzero (serve_exit_code in src/main.rs; review-11 finding 2, fixed).

#### Q · Event queue

**In one line.** A bounded ring of "what just happened" — handlers push without blocking.

**What it does.** Every request — page shown, login won or lost, request proxied — becomes one small record. The queue holds the most recent ones until a monitor comes to read them; when it fills, the oldest are overwritten.

**How it's built.** `VecDeque<Event>` + `Condvar` in `src/monitor/`. Each event: `{seq, time, kind, status, ip, method, path, user?, user_agent?, truncated}` — the middleware caps fields (method 32 B, path 1 KiB — **the query is never recorded**, a trailing '?' only marks that one was present — UA 512 B) on char boundaries and sets `truncated`. The queue is bounded by count **and ~4 MiB of retained bytes**; overwrites of unsent events during a live connection are counted and later reported as **{"kind":"dropped"}**; events leave only after they are written to the client, at most 100 per write — **every write then waits 100 ms** for a possible reset before the batch is marked consumed (a successful write is not proof of consumption), capping drain near ~1000 events/s. Alongside the queue, **per-UTC-day security counters** (last 7 days, memory only) tally logins won/lost, unauthenticated non-root probes, rate-limited, login_throttled, login_busy, forbidden, edge_auth_failed, reserved, other, login/logout errors, monitor auth failures — and events evicted while nobody is watching (`dropped_unseen`).

**Steps in execution.**

1. **Push** — Stamp seq + UTC time; count the kind in today's counters; if full, evict the oldest (dropped notice if a monitor is attached, dropped_unseen if not).
2. **Pending** — Wait on the condvar; hand the batch out but keep it queued.
3. **Consume** — ack(seq, dropped) only after the bytes hit the socket; unacked drops land in dropped_unseen on disconnect.

**Questions.**

- ~~**Q-Q1** Events overwritten while no monitor is connected vanish silently — should that count be surfaced to the next monitor?~~ ✓ Yes — every eviction with no monitor attached is counted as dropped_unseen in in-memory per-UTC-day security counters (logins won/lost, unauthenticated non-root probes, rate-limited, globally throttled, login_busy, forbidden, edge_auth_failed, reserved, other, login/logout errors, monitor auth failures); a new monitor first receives the last 7 days as daily_counts lines, and a connected monitor gets each day's final line at 00:00 UTC (2026-11-23).

#### M · Monitor endpoint

**In one line.** One local client at a time gets the live JSON-lines feed.

**What it does.** A peephole for the operator: connect with `web-safe-block monitor`, answer auth_required when the server asks for a monitor pass phrase, and watch one JSON line per request scroll by. Only one watcher at a time; a second connection that completes any required auth is told it is busy and hung up.

**How it's built.** Plain listener on `monitor_addr` (**canonical loopback enforced in config** (v4-mapped v6 folds), or `unix:path.sock` (a relative path resolves next to the config; a path beyond sun_path, ~104–108 B minus the lock-dir temp name's extra bytes — `.<name>/s`, 2 more when the path is a bare name — is refused) — bound inside a lock dir `.<name>` next to it (flock-held for the instance's life, so a second `serve` is refused before it can touch a live socket; a pre-existing one must be mode 0700 and owned by the gate's uid or the bind is refused; entries that vanish mid-bind under a racing cleanup retry rather than fail), chmod 0600, hard-linked into place no-clobber; a stale socket is replaced after a **2s liveness probe** (a connect that must answer — a full backlog fails closed), a live one is refused, a group/other-writable parent directory earns a warning, and a clean shutdown unlinks socket and lock dir) on its own OS thread; each client is served on a further thread, writes timing out at 30s and client input discarded — a client's stream drops when its thread exits (the peer sees EOF without waiting on the reaper), and shutdown wakes the event wait so an idle connection closes promptly, before any heartbeat. When a pass phrase is configured (**required for TCP**, optional on a unix socket), the client first gets `{"kind":"auth_required"}` and must send the phrase on one line (≤1024 B **excluding the LF/CRLF terminator**, 15 s deadline) — only then does the slot check happen, so **an unauthenticated connection never holds the stream**; failures get a 1 s delay, `{"error":"authentication failed"}`, and the `monitor_auth_failed` daily counter, and at most 4 connections may sit in the auth step (`{"error":"too many pending monitor connections"}` beyond that). A **failure budget of 20 per 15 minutes** across all connections refuses further attempts — even a correct phrase — until it drains (any local process can lock out a real monitor this way, which is one more reason to prefer the unix socket). The Argon2 check shares the login `hash_slot` via `MonitorAuth` in `src/monitor_auth.rs`. Second clients get `{"error":"another monitor is already connected"}` — **never the counters**. On connect the client first receives one `daily_counts` line per retained UTC day (up to 7, oldest first); while it stays connected, each day that ends at 00:00 UTC is pushed with `"final":true`. Once a client half-closes, a `heartbeat` line every 10s probes for gone-aways — a reset frees the slot.

**Steps in execution.**

1. **Accept** — TCP or unix socket (created 0600 in its flock-held .<name> lock dir, hard-linked in); ≤4 pending-auth connections when auth is configured.
2. **Auth** — Send auth_required; read one phrase line (≤1024 B, 15 s); verify under the shared Argon2 slot; wrong/late → 1 s delay + authentication failed + monitor_auth_failed.
3. **Slot** — After a good phrase: try_connect or send the busy error and close.
4. **Report** — Write the retained days' daily_counts lines first.
5. **Stream** — Wait for pending events; write JSON lines + dropped notices; a finished day's final counts go out at 00:00 UTC.
6. **Probe** — After EOF on reads, heartbeat every 10s; a reset ends the connection.

**Questions.**

- ~~**Q-M1** The monitor trusts loopback alone — any local process can watch the request stream. Is that fine, or should it take a token?~~ ✓ Token now: TCP requires the monitor pass phrase (argon2id hash in monitor-passphrase next to the config; set-monitor-passphrase). A client answers auth_required before it may hold the slot — a local process can no longer read the stream or hold it; it can only occupy the ≤4 pending-auth slots (delay, not visibility). A unix socket (0600) stays the stronger option and enforces the phrase if the file exists (2026-11-29).
- ~~**Q-M2** Unlimited phrase guesses against the monitor — is the pass phrase enough of a brake?~~ ✓ Bounded — a shared failure budget of 20 per 15 minutes refuses further attempts (even correct ones, without hashing); the lockout trade-off is accepted because a unix socket avoids it entirely (review-8, 2026-11-30).

### Not switched on (designed for, not built)

#### W · WebSocket relay _(not switched on)_

**In one line.** Designed for, not built: live upgrade connections to the app.

**What it does.** Apps that want WebSockets cannot work through the gate today — an authenticated request carrying an Upgrade header, or a CONNECT, is answered 501 and never reaches the app.

**How it's built.** `proxy_or_login` returns **501 Not Implemented**, kind `upgrade`, for any authenticated request with an `Upgrade` header **or a CONNECT method**; the hop-by-hop scrub still removes `connection`/`upgrade` from ordinary traffic. A real relay needs an upgrade path in `forward()` and a decision about streaming bodies.

**Steps in execution.**

1. **Upgrade** — Detect a genuine upgrade request after the session check.
2. **Relay** — Pipe the connection to upstream instead of request/response.

**Questions.**

- ~~**Q-W1** Until then: should v1 answer upgrade attempts with a clear 501 instead of forwarding a stripped request that fails mysteriously?~~ ✓ Yes — the gate answers 501 (kind upgrade) to authenticated Upgrade requests and forwards nothing (2026-11-17).

## Flows (representative packets)

Payload shapes are what the design implies, not measured traffic.

### A login

| # | From → To | Packet | Representative payload |
|---|---|---|---|
| 1 | BR → CF | POST /__wsb/login | `{"form":{"user":"chris","phrase":"correct horse battery staple 42!","next":"/"}}` |
| 2 | CF → G | name + phrase + client IP | `{"headers":{"cf-connecting-ip":"203.0.113.9"}}` |
| 3 | G → R | reserve attempt | `{"key":"203.0.113.9","in_window":0}` |
| 4 | G → U | SELECT by user_name + Argon2id verify | `{"user_name":"chris"}` |
| 5 | U → G | user row | `{"user_name":"chris"}` |
| 6 | G → S | insert session (users.db first, then map) | `{"token":"9f3a…(32B hex)","stored":"sha256(9f3a…)","user":"chris","created":"<unix µs>","ttl_secs":15552000}` |
| 7 | G → CF | 303 + Set-Cookie | `{"set_cookie":"__Host-wsb_session=9f3a…; HttpOnly; SameSite=Lax; Path=/; Max-Age=15552000; Secure"}` |
| 8 | CF → BR | redirect | `{"status":303,"location":"/"}` |

### A proxied request

| # | From → To | Packet | Representative payload |
|---|---|---|---|
| 1 | BR → CF | GET /app + cookie | `{"cookie":"__Host-wsb_session=9f3a…"}` |
| 2 | CF → G | http + client IP | `{"headers":{"cf-connecting-ip":"203.0.113.9"}}` |
| 3 | G → S | token valid? | `{"token":"9f3a…"}` |
| 4 | S → G | user | `{"user":"chris","ok":true}` |
| 5 | G → F | forward | `{"note":"session cookies + hop-by-hop stripped"}` |
| 6 | F → UP | GET /app | `{"headers":{"x-forwarded-for":"203.0.113.9","x-forwarded-proto":"https"}}` |
| 7 | UP → F | response | `{"status":200}` |
| 8 | F → G | response | `{"status":200,"note":"Cache-Control → private; session-cookie Set-Cookie dropped"}` |
| 9 | G → BR | response via tunnel | `{"kind":"proxied","status":200}` |

### A failed login

| # | From → To | Packet | Representative payload |
|---|---|---|---|
| 1 | BR → G | POST wrong phrase | `{"form":{"user":"chris","phrase":"let me in"}}` |
| 2 | G → R | reserve attempt | `{"key":"203.0.113.9","in_window":"n/10"}` |
| 3 | R → G | under limit | `{"allowed":true}` |
| 4 | G → U | SELECT by user_name + Argon2id verify | `{"user_name":"chris"}` |
| 5 | U → G | miss | `{"found":false}` |
| 6 | G → BR | 401 after 1s | `{"page":"Incorrect user name or phrase.","kind":"login_failed"}` |

### Logging out

| # | From → To | Packet | Representative payload |
|---|---|---|---|
| 1 | BR → G | POST /__wsb/logout | `{"headers":{"sec-fetch-site":"same-origin"}}` |
| 2 | G → S | remove minted-shaped tokens — only if one is in the sessions map (no cookie or no live session → skip db) | `{"token":"9f3a…"}` |
| 3 | S → G | gone (users.db, then map) | `{"user":"chris"}` |
| 4 | G → BR | 303 + cookie cleared | `{"set_cookie":"__Host-wsb_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Secure"}` |

### Tailing the monitor

| # | From → To | Packet | Representative payload |
|---|---|---|---|
| 1 | OP → MO | web-safe-block monitor | `{"auth":"auth_required → slot"}` |
| 2 | BR → G | any request | `{"method":"POST","path":"/__wsb/login"}` |
| 3 | G → EQ | push event | `{"kind":"login_succeeded","status":303,"ip":"203.0.113.9","user":"chris"}` |
| 4 | EQ → MO | JSON line | `{"seq":4,"time":"2026-11-17T18:40:01Z"}` |
| 5 | MO → EQ | mark consumed | `{"up_to":4}` |

## Questions — index

Reference by ID. ✓ resolved (with date) · otherwise open.

- ~~**Q-T1**~~ (T) ✓ Yes, option A: the header is honored only from a loopback peer (127.0.0.0/8, ::1, IPv4-mapped loopback), with no new config setting; other peers are keyed on their own address, and serve warns at startup when listen_addr is not loopback (2026-11-21).
- ~~**Q-T2**~~ (T) ✓ edge_secret (2026-11-29 plaintext key, then an argon2id pass-phrase file, now a generated 256-bit secret whose SHA-256 digest is stored, 2026-12-03): the edge stamps the secret header via a Transform Rule and the gate requires one matching value on every request — else 403 edge_auth_failed — before trusting CF-Connecting-IP; loopback is no longer the check and a remote/Docker cloudflared works. The digest file is loaded once at startup — a malformed, unreadable or dangling-symlink file refuses serve; verification is fast SHA-256, so a wrong-header flood costs almost nothing. No file keeps the old loopback rule, with a startup warning.
- ~~**Q-G1**~~ (G) ✓ No — GET shows a confirm form; only POST destroys the session, and cross-site POSTs are rejected (review-1 finding 5, fixed).
- ~~**Q-G2**~~ (G) ✓ No, option B: fail closed — a POST to /__wsb/login or /__wsb/logout with neither Sec-Fetch-Site nor Origin gets 403 forbidden; every supported browser sends Origin on POST, and scripted clients must add one of the headers (2026-11-21).
- ~~**Q-G3**~~ (G) ✓ Fixed — owned hash_slot (and session_writes) guards now move inside the blocking closures, so a cancelled request cannot release them early; at most 32 logins may queue for the slot, extras get 503 login_busy (review-4 finding 1, fixed).
- ~~**Q-G4**~~ (G) ✓ Fixed — session_tokens parses Cookie headers on raw bytes, matching the configured session-cookie name and keeping only UTF-8 values (review-4 finding 3, fixed).
- ~~**Q-S1**~~ (S) ✓ Persisted — write-through to the sessions table in users.db, hashes only, reload at startup and on the purge tick (ADR 0006, 2026-11).
- ~~**Q-S2**~~ (S) ✓ Yes — up to 60s is accepted; restart serve after remove-user to drop the sessions immediately (2026-11-23).
- ~~**Q-S3**~~ (S) ✓ Fixed — login, logout and the purger move the owned session_writes guard into the blocking closure, which also performs the map mutation on success (review-4 finding 1, fixed).
- ~~**Q-R1**~~ (R) ✓ Yes — a shared budget behind one NAT or carrier-grade address is accepted (2026-11-23).
- ~~**Q-R2**~~ (R) ✓ Yes — reserve_attempt takes the slot under one lock, then refund/clear reconciles (review-1 finding 7, fixed).
- ~~**Q-R3**~~ (R) ✓ IPv6 clients now rate-limit per /64 (rate_limit_key; IPv4-mapped IPv6 folds to plain IPv4) — deliberately no per-user-name throttle, which would let anyone lock a user out (review-4 finding 4, fixed).
- ~~**Q-U1**~~ (U) ✓ remove-user NAME deletes the row — and now their sessions too (2026-11). A running serve drops those sessions on its next 60s reload; phrase rotation is still add-then-remove.
- ~~**Q-U2**~~ (U) ✓ Done — the move to user name + phrase (commit c3f8099) gave a name to salt against: Argon2id with a random per-user salt replaced unsalted SHA-512 (ADR 0001 superseded).
- ~~**Q-U3**~~ (U) ✓ Fixed — lines are validated and hashed with no transaction open (concurrent writers proceed), then BEGIN IMMEDIATE inserts them with ON CONFLICT DO NOTHING (review-4 finding 2, fixed); since 2026-11-29 commits happen in batches of 64 lines and stdin lines are capped at 1024 bytes.
- ~~**Q-F1**~~ (F) ✓ No — inbound forwarding headers are discarded and rebuilt from verified proxy metadata (review-1 finding 1, fixed).
- ~~**Q-F2**~~ (F) ✓ Fixed — a 60s body-idle timeout (IdleTimeoutBody) ends stalled streams, and a 256-permit semaphore bounds concurrent upstream requests (commit f5285b2).
- ~~**Q-F3**~~ (F) ✓ Fixed — a custom accept loop (src/server.rs) wraps each connection in StallTimeoutIo: a write stalled 60s fails the connection, plus a 30s header-read timeout; a stalled client frees its permit (review-4 finding 5, fixed).
- ~~**Q-F4**~~ (F) ✓ Fixed — both upstream connectors wrap their streams in the same StallTimeoutIo (upstream_write_stall_timeout, 60s, a Limits field only): the write fails TimedOut, the request gets 502, and the permit frees; a client-side mid-upload stall is a 408, not a 502 blamed on upstream (review-11 finding 1, fixed).
- ~~**Q-A1**~~ (A) ✓ Unix socket: yes — upstream = "unix:/absolute/path.sock" (2026-11-23); socket permissions keep other local processes out. https upstream: not supported; use a sidecar (stunnel/socat) if the app is off-host.
- ~~**Q-C1**~~ (C) ✓ Fine — one strict config file, no env overrides or flags, stays the design (ADR 0004, 2026-11-23).
- ~~**Q-C2**~~ (C) ✓ Fixed — the watchdog flags its shutdown and serve exits nonzero (serve_exit_code in src/main.rs; review-11 finding 2, fixed).
- ~~**Q-Q1**~~ (Q) ✓ Yes — every eviction with no monitor attached is counted as dropped_unseen in in-memory per-UTC-day security counters (logins won/lost, unauthenticated non-root probes, rate-limited, globally throttled, login_busy, forbidden, edge_auth_failed, reserved, other, login/logout errors, monitor auth failures); a new monitor first receives the last 7 days as daily_counts lines, and a connected monitor gets each day's final line at 00:00 UTC (2026-11-23).
- ~~**Q-M1**~~ (M) ✓ Token now: TCP requires the monitor pass phrase (argon2id hash in monitor-passphrase next to the config; set-monitor-passphrase). A client answers auth_required before it may hold the slot — a local process can no longer read the stream or hold it; it can only occupy the ≤4 pending-auth slots (delay, not visibility). A unix socket (0600) stays the stronger option and enforces the phrase if the file exists (2026-11-29).
- ~~**Q-M2**~~ (M) ✓ Bounded — a shared failure budget of 20 per 15 minutes refuses further attempts (even correct ones, without hashing); the lockout trade-off is accepted because a unix socket avoids it entirely (review-8, 2026-11-30).
- ~~**Q-W1**~~ (W) ✓ Yes — the gate answers 501 (kind upgrade) to authenticated Upgrade requests and forwards nothing (2026-11-17).

## What the platform gives vs what we own

**Platform gives:** axum 0.8 (router, form extractor, middleware), hyper + hyper-util (HTTP/1 server and client with timeouts), rusqlite with bundled sqlite, tokio, rand, argon2, sha2, subtle, serde + serde_json, toml.

**We own:** the gate: user-name + pass-phrase login, persisted sessions (write-through to users.db behind an in-memory map), the per-IP throttle, header scrub + forwarding-header rebuild, the bounded event queue and monitor thread, strict config loading, and the users.db schema plus pass-phrase strength policy.

## Planned filesystem

```
web-safe-block/
  src/
    main.rs       commands: write-config · add-user · remove-user · list-users · set-monitor-passphrase · generate-edge-secret · monitor · serve · version
    lib.rs        crate root: module wiring + re-exports
    app.rs        router, record_event middleware, 60s purger
    auth.rs       login/logout handlers
    server.rs     accept loop: header-read + write-stall timeouts, connection cap, drain deadline
    stall_io.rs   write-stall stream wrapper shared by client and upstream connections
    upstream.rs   upstream setting parser + unix-socket connector + stall-wrapping connector
    proxy.rs      session check, 501 on upgrade, forwarder
    sessions.rs   session table ops + token minting
    rate_limit.rs per-IP failure ledger ops
    state.rs      Config · Limits · AppState
    util.rs       cookie/header/HTML helpers
    users.rs      users.db schema, phrase normalize/hash, UserStore
    monitor/      EventQueue + daily counters + monitor threads (mod, queue, daily, unix, conn)
    monitor_auth.rs monitor pass phrase file + verify
    passphrase_file.rs owner-only file helpers: parent_dir · presence · sync_dir · write_private_atomic · single_line · parse_phc · write_monitor_file
    edge_auth.rs  edge secret digest file + fast verify
    settings.rs   config.toml: strict load + write_default
    test_support.rs shared test helpers (TempDir, AppState fixtures)
  tests/          end-to-end suites against a real upstream (common helpers in tests/common)
  Notes/atlas/    this atlas
```

## How this file is maintained

Generated from `Notes/atlas/data.mjs` by `bun Notes/atlas/build.mjs`, which also builds the interactive atlas (`atlas.html`). Edit the data file, rebuild, republish — never edit this file by hand.
