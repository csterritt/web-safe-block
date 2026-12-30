## Web-Safe Block

### Overview

It's 2026, so there are two problems. First, a *lot* of CVEs of critical infrastructure (i.e., bugs that compromise security). Second, AI companies that try to scrape every byte of data off of your website, straining your server.

The second of these can be addressed by programs like [Anubis](https://anubis.techaro.lol) that "use a combination of heuristics to identify and block bots before they take your website down. You can customize the rules with your own policies." This is a fantastic solution for big projects, but as it says on Anubis's front page, "On average it uses less than 128 MB of ram" - but my server currently has 67 MB free, so that's out for me.

I'd like to host some open-source programs, but I don't know if they have security issues.

I'd also like to serve a simple program to allow some friends to search the articles for a neighborhood magazine - and these folks are pretty tech challenged. So it has to be simple to use.

This program, `web-safe-block`, is a simple Rust program that gates access to a server process. `web-safe-block` listens on one port for incoming connections, and presents for any URL, from memory, a tiny (~730 bytes) log-in page. Users enter a user name and a pass phrase (more about that below) and from then on, they're forwarded directly to the protected upstream — another loopback port or a unix socket — where the actual application listens only for local connections.

It doesn't do TLS termination, so it's meant to be run behind a Cloudflare tunnel or some other such service.

Notably, administration is handled through command-line tools, not through the web interface. So the operator can set up reasonable pass phrases, and there is no facility for users to change their own pass phrases.

### Usage

web-safe-block supports Unix only (Linux, macOS).

```sh
cargo build --release

# Write ./config.toml with default values, then edit it.
./target/release/web-safe-block write-config

# Add users: one per line, "user-name pass phrase words...".
./target/release/web-safe-block add-user <<'EOF'
chris correct horse battery staple 42!
sam Purple Monkey Dishwasher, 1999.
EOF

# Remove a user:
./target/release/web-safe-block remove-user chris

# List all users:
./target/release/web-safe-block list-users

# Run the server
./target/release/web-safe-block serve
```

Then point Cloudflare Tunnel (or another TLS terminator) at `http://127.0.0.1:8080` — see [Running behind Cloudflare Tunnel](#running-behind-cloudflare-tunnel).

Every command accepts `-c path-to-config` (before or after the command name) to use a config file other than `./config.toml`:

```sh
web-safe-block -c /etc/web-safe-block/config.toml serve
```

#### Configuration

Every command except `write-config` and `version` (`add-user`, `remove-user`, `list-users`, `set-monitor-passphrase`, `generate-edge-secret`, `monitor`, `serve`) validates the config file first, exiting with an error if it is missing, can't be parsed, is missing any setting, or contains an unknown one. Config files written before `max_header_size`, `max_buf_size`, `max_connections` or `upstream_max_buf_size` existed must add them (run `write-config` somewhere fresh to see the defaults). Edge authentication is never a config key: it is the `edge_secret` file created by `generate-edge-secret`. An existing config that still uses a TCP `monitor_addr` also needs a monitor pass phrase (`set-monitor-passphrase`) before `serve` will start.

| Setting | Default | Meaning |
|---------------------|---------------------------|---|
| `users_db`          | `"users.db"`              | sqlite3 users database. A relative path is relative to the config file's directory. |
| `listen_addr`       | `"127.0.0.1:8080"`        | Public-facing literal IP:port web-safe-block listens on. |
| `upstream`          | `"http://127.0.0.1:3000"` | Protected server: `http://host[:port]` (no path) or `unix:/absolute/path.sock`. |
| `front_page_message` | `"Site Description Here"` | Plain text in a paragraph above the sign-in form (HTML is escaped; empty shows nothing). |
| `session_ttl_secs`  | `15552000` (180 days)     | Session lifetime; 1 second to 10 years (315360000). |
| `cookie_secure`     | `true`                    | Set to `false` to use the plain `wsb_session` cookie name and omit the `Secure` flag (plain-http testing on a non-localhost host). |
| `monitor_addr`      | `"unix:monitor.sock"`     | Local monitor: a unix socket `unix:path.sock` (created 0600 — only the user running web-safe-block can connect; a relative path is relative to the config file's directory) or a loopback TCP address. A TCP monitor requires a monitor pass phrase (see `set-monitor-passphrase`). The directory must exist; a stale socket file left by a previous run is replaced. |
| `monitor_queue_len` | `100`                     | How many unreported events are kept (also bounded to about 4 MiB total). |
| `max_header_size`   | `16384`                   | Largest request-header block (start line + headers) a client may send; larger ones get 431 and the connection is closed. Between 1024 and `max_buf_size`. |
| `max_buf_size`      | `16384`                   | Largest read buffer a client connection may grow. At least 8192. |
| `max_connections`   | `100`                     | At most this many client connections are served at once; further ones wait in the listen backlog. |
| `upstream_max_buf_size` | `65536`               | Largest read buffer an upstream connection may grow (approximate — a single read can overshoot it); a response whose header block is far larger than this gets the client a 502. At least 8192. |

#### `write-config`

Writes a config file with all the default values above, with comments, to `./config.toml` or the `-c` path. It refuses to overwrite an existing file. The file is created mode `0600`; a config accessible to group or other users produces a stderr warning on every command that loads it (never a chmod).

#### `add-user`

Reads lines from stdin into the users database, creating it if needed. Each line is split on whitespace: the first word is the user name and the rest is the pass phrase. Lines are capped at 1024 bytes excluding the line terminator (LF or CRLF) — a longer line is skipped (and the rest of it discarded) without stopping the rest of the input. Users are committed in batches of 64 (one immediate transaction per batch, no write lock held while hashing or reading), so a failure part-way leaves earlier batches added and reports how many.

- Pass phrases are normalized: all whitespace is removed and the phrase is lower-cased. `Open Sesame` and `opensesame` are the same phrase.
- New pass phrases must have at least 20 non-whitespace characters, at least one ASCII digit, and at least one ASCII punctuation character. Lines with weaker phrases are reported and skipped.
- The database stores a standard Argon2 PHC string — `$argon2id$v=19$m=12288,t=3,p=1$...`, a random salt and the hash of the normalized phrase with the cost parameters encoded — not the phrase itself. Because the parameters are stored with each hash, raising the cost parameters in a future release does not break existing users; new phrases simply get the stronger parameters. Stored parameters are still bounded on read (at most 64 MiB of memory, 16 passes, 4 lanes), so a corrupt row cannot turn one verification into a gigabyte-scale allocation. Each line therefore takes a noticeable fraction of a second to add.
- User names must be 1–64 printable ASCII characters (`!`–`~`), must not start with `-`, and must be unique (case-insensitive), including against users already in the database. Pass phrases do not need to be unique.
- Blank lines are ignored. Bad lines (no phrase, weak phrase, or a name that duplicates an existing user or an earlier line — case-insensitively) are reported on stderr and skipped. The other lines are still added, and the command exits with status 1 if anything was skipped.

Speed: one hash took about 16 ms in a release build on the development machine. That's quicker than password hashes are usually tuned for, so it's worth timing on your actual server. If it's also fast there, you can raise the passes (ARGON2_T_COST in `src/users.rs`) rather than the memory.

#### `remove-user`

`web-safe-block remove-user <user-name>` deletes that user and their sessions from the users database. It exits with an error if the database is missing or there is no such user. The user's pass phrase stops working immediately; a running `serve` drops their live sessions within 60 seconds. To end them immediately, restart `serve`.

#### `list-users`

`web-safe-block list-users` prints one user name per line, sorted by name. It exits with an error if the users database is missing or empty.

#### `generate-edge-secret`

`web-safe-block generate-edge-secret` generates a fresh random edge secret — 256 bits as 64 lowercase hex characters — prints it once on stdout, then stores only its SHA-256 digest in `edge_secret` next to the config file, written atomically with mode `0600`. The print happens first: if the file write fails, nothing was stored and the printed secret must not be used. Copy the printed secret into your CDN edge configuration (see [Running behind Cloudflare Tunnel](#running-behind-cloudflare-tunnel)) right away: it cannot be recovered from the digest file later. There is no strength rule and no input — a generated secret needs neither. Rotate by re-running the command (the old secret stops working) and restarting `serve`; deleting the file likewise takes effect only after a restart.

Verification is a single SHA-256 plus a constant-time comparison — microseconds for right and wrong values alike, so an attacker spraying wrong headers at a directly reachable listener cannot make the server pay a password-hashing cost per guess, and there is no bootstrap window after a restart. That is safe here precisely because the secret is machine-generated: at 256 bits, offline guessing of a leaked digest is impossible regardless of hash speed. (User and monitor pass phrases are operator-chosen, so those keep Argon2id.) ASCII whitespace in the header is stripped before hashing — a copy/paste stray space does not matter; case is significant. `serve` loads and validates the file once at startup, then keeps it for the life of the process. A missing file selects the loopback-trust rule; a malformed, unreadable or dangling-symlink file is a startup error, never a silently-disabled check. See [Client IP](#client-ip).

#### `set-monitor-passphrase`

`web-safe-block set-monitor-passphrase` reads one pass-phrase line from stdin — never an argument, so it stays out of shell history — capped at 1024 bytes excluding the LF or CRLF terminator. On a terminal it prompts with echo off and asks for the phrase a second time, failing on a mismatch; piped input is read once. It stores a standard Argon2 PHC string — the same parameters as user pass phrases — in `monitor-passphrase` next to the config file, written atomically with mode `0600`. The phrase is normalized: all whitespace is removed and it is lower-cased. After whitespace removal it needs at least 32 characters, at least one ASCII digit, and at least one ASCII punctuation character. Verification normalizes the monitor client's submitted phrase the same way. It exits with an error if the phrase is too weak.

`serve` reads this file once at startup: a malformed file is a startup error, a TCP `monitor_addr` refuses to start without it, and a unix-socket monitor enforces it only when the file exists. Rotate by re-running the command and restarting `serve`; on a unix-socket monitor, deleting the file disables the phrase. See [Monitor endpoint](#monitor-endpoint).

#### `monitor`

`web-safe-block monitor` connects to `monitor_addr` — unix socket or TCP — and copies the event stream to stdout, one JSON object per line, until the server closes it. When the server asks for a pass phrase it is read from the terminal with echo off (or from piped stdin in scripts), never from a command argument; an authentication refusal goes to stderr and exits 1. On a TCP monitor, `nc` still works (see the example below).

#### `serve`

Runs the proxy. It exits with an error if the users database is missing or has no users, and it exits nonzero if the monitor accept loop dies — the gate shuts down rather than run without access reporting, so a `Restart=on-failure` supervisor brings it back. Users added while the server is running can log in right away. Logins are logged to stdout with the user name. Every log line emitted while serving is stamped `2026-12-01T12:00:00Z web-safe-block: …` (RFC 3339 UTC); CLI command output — usage, config errors, `add-user` reports — is not stamped.

Visit `/__wsb/logout` to get a log-out button, or POST to it to end the session. Cross-site POSTs to `/__wsb/` endpoints are rejected. So are POSTs that carry neither `Sec-Fetch-Site` nor `Origin`; scripted clients (e.g. curl) must send `Sec-Fetch-Site: same-origin` or `none`, or an `Origin` matching the Host. A `GET /__wsb/login` (e.g. a bookmarked or reloaded page) redirects to `/`, which shows the login form until you are authenticated. The root page — including the `front_page_message` paragraph — is rendered once at startup and answered `Cache-Control: public, max-age=3600` with `Vary: Cookie`; other paths render it per request and stay `no-store`. Login form bodies are limited to 4 KiB.

#### `version`

`web-safe-block version` (also `-V` or `--version`) prints the program version and does not read a config file. The version comes from `version` in `Cargo.toml`; increment it there for new releases.

#### Backups

`users.db` runs in WAL mode, so `users.db-wal` and `users.db-shm` sit next to it and are part of the database (created with the db's permissions — keep them private). `serve` also creates a `users.db.serve-lock` file next to it (mode `0600`, never deleted) and holds an flock on it for its lifetime — a second `serve` on the same `users.db` refuses to start. Symlinks in `users_db` are resolved first, so the lock file sits next to the real database and every alias of it shares one lock; a pre-existing lock file must be `0600` and owned by the serve user, or `serve` refuses to start. The db must live on a local filesystem (no NFS/SMB). Back it up with Litestream or `sqlite3 users.db ".backup out.db"` — never a plain `cp` of `users.db` alone, which can copy a mid-write snapshot. Litestream must run as a user that can read and write these `0600` files.

#### Monitor endpoint

`serve` also listens on `monitor_addr` and reports every request that reaches the public HTTP router as one JSON object per line. Access is controlled before anything is served:

- With a TCP `monitor_addr` a **monitor pass phrase is required** — `serve` will not start without the `monitor-passphrase` file (see `set-monitor-passphrase`). On connect the server sends `{"kind":"auth_required"}` and expects the phrase on one line (at most 1024 bytes excluding the LF or CRLF terminator) within 15 seconds; the Argon2 check runs under the same slot as login hashing. Only a correct phrase reaches the event stream — an unauthenticated connection never holds the monitor slot. Every line — a wrong phrase, an EOF or non-UTF-8 line, a timeout or an over-long line — spends a failure slot and gets `{"error":"authentication failed"}` after a fixed 1s delay, counted in `monitor_auth_failed`. At most 20 failed attempts are allowed per 15 minutes across all connections — past that, even a correct phrase gets `{"error":"too many failed monitor logins; try again later"}`: the phrase is not hashed, but the refusal still waits the fixed 1s delay and still counts in `monitor_auth_failed`. Any local process can lock out a real monitor this way, which is one more reason to prefer the unix socket. At most 4 connections may sit in the pass-phrase step at once; further ones get `{"error":"too many pending monitor connections"}` and are closed.
- With a unix-socket `monitor_addr` the socket's `0600` permissions already restrict it to the gate's own OS user; a `monitor-passphrase` file is then optional but enforced when present. Delete the file to disable the phrase on a unix socket (a TCP monitor cannot run without one).
- **Prefer the unix socket on a shared machine.** The pass phrase fixes both exposures the plain TCP monitor had — a local process can no longer read the event stream, and it can no longer hold the slot — but it cannot prevent a local process from occupying the 4 pending-auth slots, reconnecting every 15s and delaying your monitor connection (delaying, not reading). TCP provides no peer identity to do better; on a unix socket file permissions prevent even that.

```sh
$ web-safe-block monitor
{"kind":"daily_counts","day":"2026-11-23","since":"2026-11-23T09:14:02Z","final":false,"counts":{"login_succeeded":1,"login_failed":0,"unauth_non_root":3,"rate_limited":0,"login_throttled":0,"login_busy":0,"forbidden":0,"edge_auth_failed":0,"reserved":0,"other":0,"login_error":0,"logout_error":0,"monitor_auth_failed":0,"dropped_unseen":2}}
{"seq":4,"time":"2026-11-16T18:40:01Z","kind":"login_succeeded","status":303,"ip":"203.0.113.9","method":"POST","path":"/__wsb/login","user":"chris","user_agent":"Mozilla/5.0 ..."}
```

(On TCP, `{ printf 'monitor pass phrase: ' >&2; read -rs p; echo >&2; printf '%s\n' "$p"; cat; } | nc 127.0.0.1 8081` does the same — the server sends `{"kind":"auth_required"}` first; `cat` keeps stdin open so the connection isn't half-closed.)

- `kind` is one of:
  - `login_page`: unauthenticated request shown the form, or a `GET /__wsb/login` redirected to `/`.
  - `login_failed`, `login_succeeded`, `login_error` (user lookup or session save failed), `login_busy` (32 login attempts already waiting for or using the serialized hash; answered 503), `rate_limited` (over the per-IP failure budget; 429), `login_throttled` (the global failure budget is spent; 429), `logout_page`, `logout`, `logout_error` (the session could not be durably revoked and remains valid), `forbidden` (cross-site POST rejected), `edge_auth_failed` (a request refused for a missing, wrong or duplicated edge-secret header while `edge_secret` is in force — counted separately so a misconfigured edge or a header-guessing scan is visible).
  - `proxied`: authenticated request forwarded upstream; `status` is the upstream's or a gate-generated 400/408/502/503/504, with 499 meaning the client closed before the upstream answered.
  - `upgrade`: authenticated request with an `Upgrade` header or a `CONNECT` request; answered 501.
  - `reserved`: an unknown `/__wsb/` path, or any other path with a `__wsb` segment (see below).
  - `robots`: a `GET /robots.txt` request; counts in no daily counter.
  - `other`: e.g. wrong method or a malformed form.
- `ip` is `CF-Connecting-IP` if exactly one parseable value is present and trusted (see [Client IP](#client-ip) — a matching `X-WSB-Edge-Auth` when `edge_secret` exists, else a loopback peer), otherwise the peer address. `user` is set for `login_succeeded`, `proxied` and `upgrade`, and for `logout_page`, `logout` and `logout_error` when a live session cookie was presented. `path` is the URL path only — the query string is never reported (a trailing `?` marks only that one was present). `truncated` is true when `path` (1024 bytes), `user_agent` (512 bytes) or `method` (32 bytes) was cut to its cap.
- The request handlers add events to a bounded in-memory queue without blocking. A separate thread sends them to the monitor — at most 100 events per write. Each write is followed by a short (100 ms) check for a closed connection before those events are marked consumed — a successful write alone is not proof the monitor read them — so a monitor that disconnects leaves them queued for the next one. This caps delivery at about 1,000 events per second. The queue also has a ~4 MiB total byte budget.
- When the queue is full, the oldest events are overwritten.
  - With no monitor connected, each overwrite is counted in the day's `dropped_unseen` counter (below). A monitor that connects later first receives the `daily_counts` lines, then whatever is still queued.
  - If events are overwritten before a connected monitor gets them, it receives `{"kind":"dropped","count":N}`.
- On connect, before any queued events, the monitor gets one `daily_counts` line per retained UTC day (oldest first, at most 7 days) — security counters kept in memory only, so a restart resets them (`since` is the process start time for the day it started, midnight for later days). While a monitor stays connected, each day that ends at 00:00 UTC is sent again with `"final":true`. Fields, in order: `login_succeeded`, `login_failed`, `unauth_non_root` (unauthenticated requests for a path other than `/` outside the reserved `__wsb` namespace — probes looking for the app), `rate_limited`, `login_throttled` (the global failure budget is spent), `login_busy`, `forbidden`, `edge_auth_failed`, `reserved`, `other`, `login_error`, `logout_error`, `monitor_auth_failed`, `dropped_unseen`.
- Only one monitor can be connected at a time. A second connection that passes any required authentication gets `{"error":"another monitor is already connected"}` and is closed.
- If the monitor client stops sending (e.g. `nc -U monitor.sock < /dev/null`), it gets a `{"kind":"heartbeat",...}` line every 10s while idle; this is how the server finds out when it has gone away.
- `monitor_addr` is a unix socket by default (`unix:monitor.sock` next to the config file); `web-safe-block monitor` reaches it, as do `nc -U <path>` and `socat - UNIX-CONNECT:…`. The socket is created mode `0600` inside an existing directory, so only the OS user running web-safe-block can connect. Next to it sits a lock directory `.<name>` (e.g. `.monitor.sock`) that the running instance holds a file lock on — this is how a second `serve` is refused before it can touch a live socket. The lock directory must be private and owned by the gate's own user: a pre-existing one with anything but mode `0700`, or owned by another uid, is refused (fix its permissions or remove it). A stale socket file from a previous run is replaced after a liveness probe (a connect that must answer within 2s — a socket another process still answers, or one that stalls the probe, is an error, as is a non-socket at the path). A parent directory writable by other users earns a startup warning. The path has a hard length limit (the kernel's `sun_path`, about 104 bytes on macOS and 108 on Linux, minus 4 for the lock-dir temp name); longer configured paths are refused at startup. On clean shutdown the socket and the lock directory are removed. Put the socket in a private directory such as `/run/web-safe-block/` (e.g. systemd `RuntimeDirectory=web-safe-block`) — the `0600` mode only protects the socket itself; the guarantees above need the directory to keep other users from replacing it.

### Security notes

- Keep the protected server local-only — bound to `127.0.0.1` or listening on a unix socket — so outside clients can reach it only through web-safe-block.
- The session cookie is `HttpOnly`, `SameSite=Lax`, named `__Host-wsb_session` when `cookie_secure` is on (the `__Host-` prefix makes browsers require `Secure`, `Path=/` and no `Domain`, so a sibling subdomain cannot toss a same-named cookie at our host — session fixation into the attacker's account) and `wsb_session` when it is off. Only the configured name is honoured; the other is ignored as a credential. Both names are stripped from requests before they are forwarded, and any `Set-Cookie` for either coming from the backend is dropped. Upstream responses passed through the gate are always marked `Cache-Control: private` (`public`, `s-maxage`, `proxy-revalidate` and CDN override headers are removed) so shared caches cannot serve them to another client. Do NOT configure edge rules that override origin cache-control for this hostname (e.g. Cloudflare Cache Rules with "Ignore cache-control header" or an Edge TTL override); use a cache bypass rule if in doubt.
- Login attempts are limited twice. Per client: 10 failures per 15 minutes (keyed on the client IP — see [Client IP](#client-ip); IPv6 clients are keyed on their /64 network). Globally: 100 failed logins per 15 minutes across **all** clients — once spent, every new login attempt gets a 429 `login_throttled` page until the window drains, though existing sessions are unaffected. The global budget is what makes forged client IPs pointless: an attacker with unlimited IPs can block *new* logins for everyone (~100 failures per 15 minutes does it), but cannot exceed ~9,600 guesses per day however many addresses it has. Visitors sharing one NAT or carrier-grade address share that per-IP budget; this is accepted. The 1s delay on each failure exists to slow serial guessing, not to cap throughput. At most 32 login attempts may be waiting for or using the serialized Argon2 hash at once — extras get a 503 "Server busy" page instead of queueing.
- Sessions are kept in `users.db` as SHA-256 hashes of the cookie token (the raw token is never stored) and survive a restart; a fast in-memory map fronts the table. At most 3 live sessions per user (the oldest, by a persisted creation stamp, is dropped) and 10,000 in total are kept; the caps are re-enforced on every reload, so rows written by another process or an older binary are pruned back to them. Only one `serve` may use a given `users.db` at a time — enforced via the `.serve-lock` file next to the resolved (symlink-followed) db path, which must be `0600` and owned by the serve user — so "another process" means `remove-user` and other administrative commands plus restarts: the periodic reload exists for those, not for active/active instances. The database carries a schema version stamp (`PRAGMA user_version`); a users.db created by an incompatible schema version is rejected rather than migrated, so old sessions do not carry over.
- Incoming forwarding headers are all discarded before proxying: every `X-Forwarded-*` header, plus `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `CF-Pseudo-IPv4`, `True-Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`, `X-Original-Forwarded-For`, `Client-IP`, `X-Originating-IP`, `X-Remote-IP`, `X-Remote-Addr`, `X-Envoy-External-Address`, `X-URL-Scheme`, `Front-End-Https`, `X-Host`, `X-Original-Host`, `CF-Visitor`, `X-Original-URL`, `X-Rewrite-URL` and `X-WSB-Edge-Auth` (the edge credential never reaches the upstream). (CF-Connecting-IP is read for the client IP first, but never forwarded — the upstream must use the gate's header.) The upstream then gets `X-Forwarded-For` (the client IP), `X-Forwarded-Proto` (`https` if `cookie_secure`, else `http`) and `X-Forwarded-Host`. `Expect` is dropped too — any `100-continue` negotiation is between the client and the gate, which has already answered it.
- Every request must carry exactly one well-formed `Host` header — a missing, duplicated or malformed one, or one that disagrees with an absolute-form request URI, is answered 400.
- Client connections have 30 seconds to send their request headers, a request's header block is capped at `max_header_size` (16 KiB default; over it the answer is 431 and the connection closes — a client that sent well past the cap may see a connection reset instead, because the unread rest of its request makes the close a TCP reset), a read buffer may grow to `max_buf_size` (16 KiB default), and a write to the client may stall for at most 60 seconds — a client that stops reading loses its connection (and its upstream slot). The login form body must arrive within 15 seconds of its headers (408); at most `max_connections` (100 default) client connections are served at once (further ones wait in the listen backlog), and on shutdown in-flight connections get 15 seconds to finish before they are closed. Upstream requests time out after 10s to connect and 60s waiting for response headers (504); a write to the upstream — such as a request body it has stopped draining — may stall for at most 60s before its connection fails (`upstream_write_stall_timeout`, a `Limits` field only, not a config key); a response body that stalls for 60s is cut off with an error. At most 256 requests are in flight upstream at once — further requests are answered 503 — with up to 32 idle pooled connections per host (kept 30s) on top of that. Each upstream connection's read buffer may grow to `upstream_max_buf_size` (64 KiB default) — a response header block that doesn't fit is cut off with a 502 — worst-case upstream-side buffer memory is about `max_connections` × `upstream_max_buf_size` (100 × 64 KiB ≈ 6.4 MiB by default, plus up to 32 idle pooled connections per host). The cap is approximate: a single read can land beyond it (up to roughly 2× in tests), so a header block modestly over the cap may still be accepted — a block far over it is reliably a 502, and a response with more than ~100 header lines gets a 502 too (hyper's header-count cap). The response-header timeout (60s) starts when the upload *ends*, not when the request starts — an upload streaming steadily to an upstream that reads the whole body first may take longer than that; a client upload that stalls for 60s without sending a body frame is cut off with a 408 and its connection closes. (A client dripping one byte per idle period can therefore hold an upstream permit indefinitely; `upstream_exchange_max` is the opt-in total bound, a `Limits` field only.) An upstream that replies early ends the rest of the upload and closes that connection. A streaming response is unlimited — its permit and connections are held as long as the upstream sends at least one frame per 60s — unless `upstream_exchange_max` is set (a `Limits` field only, not a config key for now). Trailers are not supported: they are dropped in both directions.
- Login is by user name (case-insensitive) plus pass phrase. Pass phrases are stored as Argon2id hashes (12 MiB, 3 passes, 1 lane) with a random per-user salt, so identical phrases don't produce identical hashes and precomputed tables don't apply. The slow hash makes offline guessing of a leaked `users.db` far more expensive, though weak phrases can still be guessed, so the strength rules still apply; keep `users.db` private. Logins are hashed one at a time and each briefly uses ~12 MiB; the hash permit is held until the hash actually finishes, even if the client disconnects first.
- When the `users` table exists, a `users.db` whose `PRAGMA user_version` stamp doesn't match the current schema version is rejected by every command that opens it, and so is one whose structure doesn't match the current schema — when present, the `users` and `sessions` tables must each have exactly the expected columns (names, declared types, NOT NULL; extras reject), `users.user_name` must be `UNIQUE COLLATE NOCASE`, `sessions.cookie_string` must be `UNIQUE`, and `sessions` must carry its `REFERENCES users(user_name) ON DELETE CASCADE` foreign key (a missing `sessions` table is fine — it is created on write paths; `add-user` can create both tables in a new database). Move a rejected db aside and re-add the users with `add-user`. New databases are created mode `0600`; an existing db (or its `-wal`/`-shm` sidecars) accessible to group or other users produces a stderr warning (never a chmod). A rejected database is never converted to WAL.
- WebSockets and other protocol upgrades are not supported; authenticated requests with an `Upgrade` header, and CONNECT requests, are answered 501 and never forwarded.
- Any path segment that — after repeated percent-decoding and ASCII lower-casing — equals `__wsb` is reserved and never forwarded, wherever it appears (`/__wsb/…`, `/__WSB/login`, `/a/__wsb/x`, `/%5f%5Fwsb/x`, `/a\__wsb`). Encoded separators count too: decoding runs on the whole path, so `%2f`/`%5c` become real separators and reveal a `__wsb` segment (`/x%2f__wsb`), and decoding repeats (up to 4 rounds, catching `/%255f%255fwsb`) because the untrusted upstream may decode or normalize more than once — a path needing more rounds is treated as reserved. Lookalikes like `/__wsbx` are ordinary paths.
- `/robots.txt` is answered by the gate itself (`Disallow: /` for every agent, cached a day) and never forwarded — the app's own robots.txt is shadowed, which is what you want.
- Cookies are not port-scoped: other services on the same hostname will also receive the session cookie.

#### Unix socket upstream

`upstream` also accepts a unix domain socket: `unix:/absolute/path.sock`. The path must be absolute (`unix:run/app.sock` and `unix://run/app.sock` are rejected). The socket is not checked at startup — the app may start after the gate; if the socket is missing when a request comes in, the visitor gets a 502 and the error is logged to stderr. The user web-safe-block runs as needs read+write permission on the socket file.

Why use it: a loopback TCP port can be reached by **any** local process, bypassing the gate entirely. A socket with mode `0660` owned by a group shared only by the app and web-safe-block cannot be opened by other local users. Requests are sent with the visitor's `Host` header and the same `X-Forwarded-*` headers as over http.

#### Run the protected app as a separate user

The app is the thing you don't trust — if it runs as the same OS user as web-safe-block, every local protection above is already lost. It can read `config.toml`, `users.db` (including the `-wal`/`-shm` sidecars) and `monitor-passphrase` and `edge_secret` (whose user/monitor hashes it can guess offline — the edge digest only if the secret was weak, which a generated one is not) — file permissions mean nothing against your own uid. It can open the `0600` unix-socket monitor or a TCP one and watch who logs in, occupy the monitor's pending-auth slots, talk to anything else the gate's user can reach (including a unix upstream's peer), and attach a debugger to the gate. Run it under its own user:

- Create two system users, e.g. `useradd --system --no-create-home wsb` and `useradd --system --no-create-home app`.
- Run web-safe-block as `wsb`, with `config.toml`, `users.db`, `monitor-passphrase` and `edge_secret` owned by `wsb` mode `0600` (and prefer a unix-socket monitor — see above).
- Run the app as `app`. For a unix upstream, have the app create its socket mode `0660` in a group shared only with `wsb` (or add `wsb` to the app's socket group); a loopback TCP upstream on a shared machine is reachable by every local user regardless.

#### Client IP

The client IP is used for the login rate limit, the monitor's `ip` field and the `X-Forwarded-For` header sent upstream. Behind Cloudflare Tunnel every connection comes from `cloudflared` on `127.0.0.1`, so the real visitor address has to come from the `CF-Connecting-IP` header that Cloudflare sets.

How honest that header is depends on whether `edge_secret` exists next to the config file:

- **`edge_secret` present (recommended).** The edge stamps `X-WSB-Edge-Auth: <secret>` on every request (see [Running behind Cloudflare Tunnel](#running-behind-cloudflare-tunnel)). `CF-Connecting-IP` is believed only when the request carries **exactly one** header whose value matches the generated secret. Requests without it — missing, wrong or duplicated — are refused with 403 and counted as `edge_auth_failed`, on every path including `/robots.txt` and `/__wsb/*`. Verification is one SHA-256 and a constant-time comparison, so a flood of wrong headers costs the server almost nothing. The TCP peer no longer matters, so a cloudflared in Docker or on another host works. The header is stripped before forwarding, so the protected app never learns the secret. Note this mode means you can no longer reach the gate directly for local testing — every request needs the header.
- **No `edge_secret` file (the default).** `CF-Connecting-IP` is believed when the TCP connection comes from a **loopback address** (`127.0.0.0/8`, `::1`, or `::ffff:127.x.x.x`) — i.e. from `cloudflared` on the same machine. A connection from any other address is identified by its own address and its `CF-Connecting-IP` is ignored. But this only checks the *transport* peer: **any local process — including the protected app — can connect from loopback and forge a fresh `CF-Connecting-IP` per request**, each one a new 10-per-15-minutes login budget and a fake IP in the monitor and `X-Forwarded-For`. `serve` prints a warning about this at startup while the file is absent.

More than one `CF-Connecting-IP` value is ambiguous and fails closed: the peer address is used. IPv6 values are canonicalized, so `::ffff:203.0.113.7` counts against `203.0.113.7`'s budget.

Consequences:

- Without an `edge_secret` file, run `cloudflared` on the same machine as web-safe-block. A tunnel on another host or in a Docker container (peer e.g. `172.17.0.1`) is not loopback: every visitor would share that one address — one rate-limit budget, one IP in the logs. With `edge_secret` present this restriction is gone.
- On Linux, a firewall owner-match can limit who may reach `listen_addr` as an extra layer, e.g. `iptables -A OUTPUT -o lo -p tcp --dport 8080 -m owner ! --uid-owner cloudflared -j REJECT` (this assumes cloudflared has its own user; it does not authenticate requests, it just refuses other local users' connections).
- `serve` also warns if `listen_addr` is not a loopback address: without an `edge_secret` file such clients are rate-limited by their own address; with one, requests lacking the header are refused but the port is still reachable directly. Keep the default `127.0.0.1:8080` unless you have a reason not to.

#### Running behind Cloudflare Tunnel

The tunnel connects *outward* from your server to Cloudflare, so no inbound port needs to be open — only SSH, if you use it. With [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) installed on the same machine:

```sh
cloudflared tunnel login                         # pick your domain in the browser
cloudflared tunnel create wsb                    # prints a tunnel UUID, writes ~/.cloudflared/<UUID>.json
cloudflared tunnel route dns wsb magazine.example.com
```

`~/.cloudflared/config.yml`:

```yaml
tunnel: <UUID>
credentials-file: /home/<you>/.cloudflared/<UUID>.json
ingress:
  - hostname: magazine.example.com
    service: http://127.0.0.1:8080      # web-safe-block's listen_addr
  - service: http_status:404
```

Try it with `cloudflared tunnel run wsb`, then install it as a service with `sudo cloudflared service install` (which copies the config to `/etc/cloudflared/`). A dashboard-managed tunnel works the same way: set the public hostname's service to `http://127.0.0.1:8080`.

Checklist:

- `listen_addr = "127.0.0.1:8080"` and the protected app bound to `127.0.0.1:3000`.
- No firewall rule letting 8080 or 3000 in from outside.
- `cookie_secure = true` — visitors reach the site over https at Cloudflare.
- A Cloudflare **Request Header Transform Rule** (Rules → Transform Rules → Modify Request Header): for the gate's hostname, "Set static" the header `X-WSB-Edge-Auth` to the secret printed by `web-safe-block generate-edge-secret`. Copy it exactly as printed — stray whitespace is tolerated, but case is significant. A "set" rule overwrites whatever the visitor sent, so the header can't be forged — it is how the gate knows a request really came through Cloudflare (see [Client IP](#client-ip)).
- No Cloudflare cache rule that overrides origin cache-control for this hostname (see above).

#### Threat model and rotation

A leaked `users.db` gives an attacker salted Argon2id hashes — offline guessing of weak phrases is possible, hence the strength rules — plus session hashes, which are *not* usable as cookies (the cookie is the raw token; only its SHA-256 is stored). To rotate a user, `remove-user name` then `add-user` with a new phrase: the phrase stops working immediately and a running `serve` drops their live sessions within 60 seconds (restart `serve` to drop them at once). If the db leaks, rotate every user.

### Writing an app for web-safe-block

An app behind `web-safe-block` is an ordinary local HTTP/1.1 service, with a few constraints and pitfalls worth designing around.

#### Listener and isolation

- **Speak plain HTTP/1.1 on loopback or a Unix socket.** Bind to `127.0.0.1:<port>` or (preferred on shared machines) a Unix domain socket at an absolute path (`unix:/absolute/path.sock`, mode `0660` in a group shared only with the gate's OS user). Do not terminate TLS in the app — TLS is terminated in front of `web-safe-block`.
- **Serve from the root path.** `upstream` takes `http://host[:port]` (with no path prefix) or `unix:/absolute/path.sock`, and requests are forwarded with their original path intact.
- **Run as a separate OS user** from `web-safe-block` — see [Run the protected app as a separate user](#run-the-protected-app-as-a-separate-user).

#### CSRF protection, `Referrer-Policy`, and `Origin`

`web-safe-block` only checks cross-site requests on its own `/__wsb/*` endpoints; your app is still responsible for CSRF protection on its own state-changing endpoints.

A common pitfall when hardening an app's headers is combining `Referrer-Policy: no-referrer` with an `Origin` check:

- Setting `Referrer-Policy: no-referrer` causes Chromium-based browsers (per the Fetch Standard) to send `Origin: null` even on **same-origin** `<form method="post">` submissions.
- If your CSRF middleware checks `Origin` unconditionally — or checks `Sec-Fetch-Site` without returning early and falls through to `Origin` — `Origin: null` will not match your allowed origin and every same-origin form POST will fail with `403 Forbidden`.

To avoid this:

- Prefer `Referrer-Policy: same-origin` (or `strict-origin-when-cross-origin`) over `no-referrer` if your app validates `Origin` or `Referer`.
- In CSRF middleware, check `Sec-Fetch-Site` first and **short-circuit (allow)** when it is `same-origin` or `none`, falling back to `Origin` / `Referer` only when `Sec-Fetch-Site` is absent.
- When comparing `Origin` against the request's expected scheme and host, use `X-Forwarded-Proto` (which is `https` when `cookie_secure = true`) and `Host` / `X-Forwarded-Host` rather than your app's local `http://127.0.0.1` listener address.

#### Headers, identity, and cookies

- **Forwarding headers:** `web-safe-block` strips all incoming proxy/CDN forwarding headers (including `CF-Connecting-IP`, `Forwarded`, `X-Real-IP`, every `X-Forwarded-*`, and `X-WSB-Edge-Auth`) and sets `X-Forwarded-For` (client IP), `X-Forwarded-Proto` (`https` when `cookie_secure = true`, else `http`), and `X-Forwarded-Host`. The visitor's `Host` header is forwarded untouched, including over Unix sockets. Use these when building absolute URLs or redirects; do not read `CF-Connecting-IP` or `X-Real-IP`.
- **No user identity header:** `web-safe-block` is an access gate, not an identity proxy — it does not pass the logged-in user name to the upstream. If your app needs per-user accounts or roles, manage them in the app itself.
- **Cookies:** Your app may use its own cookies, except `wsb_session` and `__Host-wsb_session` (both are stripped from incoming requests and dropped from upstream `Set-Cookie` headers). Mark your app's cookies `Secure` when serving behind HTTPS (`cookie_secure = true`), even though the app itself receives plain HTTP from the gate.
- **Hop-by-hop and `Expect`:** Hop-by-hop headers and `Expect: 100-continue` are stripped by the gate.

#### Reserved paths and logout

- Do not use `/robots.txt` (answered by the gate with `Disallow: /` and never forwarded) or any path with a `__wsb` segment (`/__wsb/...`, `/a/__wsb/b`, case-insensitively and after percent-decoding — answered `404` and never forwarded).
- To add a log-out control inside your app, link to `/__wsb/logout` (which displays a log-out button) or submit a same-origin `<form method="post" action="/__wsb/logout">`.

#### Unauthenticated and expired sessions (`fetch` / XHR)

When a visitor has no valid session (including after a session expires or is revoked), `web-safe-block` answers **every** path with `401 Unauthorized` and an HTML login page — not JSON and not a `302` redirect.

- Normal browser page navigations show the login form and redirect back to the requested path (`next`) after sign-in.
- If your app makes background `fetch()` / XHR calls, check for `401` (or an unexpected `text/html` response) and reload or navigate the user to sign in again, rather than letting a JSON parser fail on the HTML login page.

#### Caching, protocol limits, and timeouts

- **Caching:** Every proxied response has its `Cache-Control` rewritten to include `private`, with `public`, `s-maxage`, `proxy-revalidate`, and CDN override headers (`CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Surrogate-Control`) removed. Browser-private caching (`max-age`, `ETag`, `Last-Modified`, `no-store`) still works normally.
- **No WebSockets or protocol upgrades:** Requests with an `Upgrade` header or `CONNECT` receive `501 Not Implemented` and are never forwarded. Use regular HTTP, polling, or Server-Sent Events (SSE) instead.
- **No HTTP trailers or `OPTIONS *`:** Trailers are dropped in both directions; `OPTIONS *` returns `400 Bad Request`.
- **Timeouts:** Upstream connects time out at 10s, response headers are due within 60s after the request body finishes uploading (`504`), and idle request/response streams time out after 60s (`408` on upload stall; response stream cut off on download stall). For SSE or other long-lived responses, send a keep-alive chunk or comment more often than every 60s. Drain request bodies promptly (writes to the upstream also have a 60s stall timeout).
- **Size and concurrency caps:** Keep response header blocks well under `upstream_max_buf_size` (64 KiB default) and under ~100 header lines (otherwise `502`). Request headers are capped at `max_header_size` (16 KiB default, `431`). At most 256 upstream requests may be in flight concurrently (`503` above that), and `web-safe-block` pools HTTP/1.1 keep-alive connections (up to 32 idle per host for 30s).

#### Debugging gate vs. app errors

Use `web-safe-block monitor` to tell whether a failure came from the gate or your app:

- `"kind":"proxied","status":403` means `web-safe-block` authenticated and forwarded the request and **your app** returned `403`.
- `"kind":"forbidden"` means the gate rejected a cross-site POST to `/__wsb/*`.
- `"kind":"edge_auth_failed"` means `edge_secret` is enabled and the request lacked a matching `X-WSB-Edge-Auth` header.
