## Notes from the seventh review code implementation

This follows `Notes/review-7-plan.md`, done in the plan's order (6 → 1 → 2 → 4 → 5+3 → 7 → 8 → 10 → 9).

Decisions:

- **Item 6 — monitor pass phrase.**
  - `set-monitor-passphrase` reads one stdin line and writes `monitor-passphrase` next to the config file. The file holds `argon2id:<salt-hex>:<hash-hex>`, with the same Argon2id parameters, normalization and strength rules as user phrases. It is written as a 0600 temp file and then renamed into place.
  - A TCP `monitor_addr` refuses to start without the file. A unix-socket monitor enforces it only if the file exists.
  - Protocol: the server sends `{"kind":"auth_required"}`, then expects one line of at most 1024 bytes within 15 s. A failure gets a 1 s delay, `{"error":"authentication failed"}`, and a count in the new `monitor_auth_failed` daily counter.
  - At most 4 connections can wait for authentication at once. The monitor slot is taken only after a correct phrase.
  - The check runs under the login Argon2 slot, which now lives in `Config::hash_slot`.
  - `spawn_monitor` returns `io::Result` instead of panicking. Monitor accept errors are logged, throttled.
- **Item 1 — `edge_secret`.** This is a new required setting; `""` keeps the old loopback trust and prints a startup warning.
  - When it is set, every request must carry exactly one matching `X-WSB-Edge-Auth` header, or it gets a 403 (counted as `forbidden`). The header comes from a Cloudflare Transform Rule.
  - With a matching header, the peer address no longer matters, so cloudflared doesn't have to run on the same machine.
  - The header is stripped before forwarding.
  - ADR 0003 has been amended.
- **Item 2 — global failed-login budget.** At most 100 failed logins per 15 minutes across all clients (`Limits`, not a config key). Beyond that, every new login attempt gets a 429 and is counted as `login_throttled`.
  - Successes and errors refund their exact reservation.
  - The gate prints one line when the budget runs out and one when it recovers.
- **Item 4 — `upstream_max_buf_size`.** New required setting, default 65536, minimum 8192. The code also clamps it to at least 8192, because hyper panics below that.
- **Items 5 + 3 — body wrappers.**
  - Trailers are dropped in both directions.
  - When the upstream response finishes or is dropped, the rest of the upload is aborted. This fixes the S3b finding: after an early reply, the upload used to be forwarded indefinitely on an upstream connection no permit counted.
  - `Limits::upstream_exchange_max` (default `None`) caps a whole exchange. It is available to library callers only; it is not a config key.
  - The item 3 experiment scenarios became asserting tests in `tests/proxy.rs`. The S3b test was confirmed to fail without the fix. `tests/item3_probe.rs` was removed.
- **Item 7 — reserved paths.** The path is checked raw, then decoded and re-checked up to 4 times; separators are matched after each decode, so `%2f` and `%5c` count as separators. If a 4th decode still changes the path, it is treated as reserved.
- **Item 8 — schema check.** The check covers:
  - the exact column set, with declared types and NOT NULL;
  - `users.user_name` UNIQUE NOCASE;
  - `sessions.cookie_string` UNIQUE;
  - the `sessions → users(user_name) ON DELETE CASCADE` foreign key.

  It runs before WAL conversion, and on the read-only `list-users` path too. The old "predates the current schema" message is kept for the two historical cases.
- **Item 9 — `add-user`.** Lines are capped at 1024 bytes; longer lines are skipped and the rest of the line is discarded. Users are committed in batches of 64; after an error, the command reports how many were added before it.
- **Item 10 — small fixes:**
  - The Host port must be all digits.
  - The query marker `?` survives truncation.
  - Arguments are read with `args_os`.
  - The extra pass-phrase copy is gone, and the copies we own are wiped with `zeroize` (already in the lock file; no new crates).
  - Request-path error logs are throttled.
  - The unix-monitor lock directory must be private (mode check).
  - The parent directory gets a warning if other users can write to it.
  - The liveness probe gives up after 2 s and treats the socket as in use.
  - The unix-monitor tests now drop the guard before removing directories.
- Config files must add `edge_secret` and `upstream_max_buf_size`. A TCP monitor also needs `set-monitor-passphrase`.

Left alone on purpose:

- `http1_max_buf_size` is approximate. hyper only errors when a header parse fails and the buffer is already at the cap, and one read can land well beyond the cap (about 2× in tests). So a header block a little over the cap can still get through, while one far over it gets a 502. The test uses about 1 MiB to be deterministic. Memory use isn't asserted.
- Uploads to an upstream that waits for the whole body must finish within the 60 s response timeout (plan option B + A, not done).
- No uid check on the unix-monitor lock directory: `libc` isn't a direct dependency, and the mode check covers the realistic case. The full-backlog probe case is tested with a fake connect, not a real full backlog.
- `zeroize` can't reach the request bytes that axum/hyper buffer (the login body and form).
- If a read error happens while reading `add-user` stdin, the command reports the line as unreadable and stops reading the batch.
- Per-user login backoff (plan option C), multiple monitor clients, a unix-socket listener for cloudflared, a unix-socket default monitor, and a built-in monitor client command.
- Still deferred from review 6: `reload_sessions` cap re-checks, refunds of the per-IP budget popping the newest entry, splitting `monitor.rs` and `tests/proxy.rs`, structured logging, mutex poisoning, a test for `max_login_waiters` saturation, and macOS hard-link and non-Unix build checks.
- Checks were run on Linux (rustc 1.100.1). The atlas was regenerated with `node Notes/atlas/build.mjs`, because bun isn't installed here.
