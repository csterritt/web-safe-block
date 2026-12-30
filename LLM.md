# Writing a Web Application Behind `web-safe-block`

This document is a specification for AI coding agents building or adapting a web application to run behind `web-safe-block`.

## 1. Architecture & Mental Model

- **`web-safe-block` is an HTTP/1.1 access gate**, not an identity proxy and not a TLS terminator.
- Traffic flow: `Browser -> HTTPS / TLS Terminator (e.g. Cloudflare Tunnel) -> HTTP -> web-safe-block -> HTTP/1.1 (loopback TCP or Unix socket) -> Your App`.
- Unauthenticated requests never reach your app; `web-safe-block` answers them with `401 Unauthorized` and an HTML login page.
- Authenticated requests are forwarded to your app with their original path and query string intact.

## 2. Listener & Process Isolation

- **Speak plain HTTP/1.1.** Do **not** terminate TLS in the app.
- **Bind locally only:**
  - Loopback TCP: `127.0.0.1:<port>` (default `web-safe-block` upstream is `http://127.0.0.1:3000`). Do not bind `0.0.0.0` or expose the app port externally.
  - Unix domain socket (preferred on shared machines): listen at an absolute path (configured as `unix:/absolute/path.sock`), mode `0660`, in a group shared only with `web-safe-block`'s OS user.
- **Serve from the root path (`/`).** `web-safe-block`'s `upstream` setting does not support a path prefix and does not strip or rewrite request paths.
- **Support HTTP/1.1 keep-alive.** `web-safe-block` pools up to 32 idle connections per host for 30s.
- **Run as a separate OS user** from `web-safe-block`. The app is treated as untrusted relative to the gate and must not share a UID with `web-safe-block` or access its files (`config.toml`, `users.db`, `edge_secret`, `monitor-passphrase`, `monitor.sock`).

## 3. Reserved Paths (Do Not Use)

| Path | Gate Behavior |
|---|---|
| `/robots.txt` | Answered directly by `web-safe-block` (`200 OK`, `User-agent: *\nDisallow: /\n`, cached 24h; `405` for non-GET/HEAD). Never forwarded. |
| `/__wsb/login` | Gate login endpoint (`GET` redirects `303` to `/`; `POST` authenticates). Never forwarded. |
| `/__wsb/logout` | Gate logout endpoint (`GET` shows a log-out button; `POST` revokes session and redirects `303` to `/`). Never forwarded. |
| Any path with a `__wsb` segment | Answered `404 Not Found` and never forwarded. Matches case-insensitively, across `/` and `\`, and after up to 4 rounds of percent-decoding (e.g. `/__wsb/foo`, `/a/__WSB/b`, `/%5f%5fwsb/x`). Lookalikes such as `/__wsbx` are forwarded normally. |

## 4. Authentication, Identity, and Logout

- **No user identity is forwarded.** `web-safe-block` does **not** set `X-Forwarded-User`, `Remote-User`, or any equivalent header. If your app needs per-user accounts, profiles, or roles, manage them inside the app.
- **Adding a log-out control in your app:**
  - Link to `/__wsb/logout` (renders a confirmation button), **or**
  - Submit a same-origin `<form method="post" action="/__wsb/logout">`.
  - Note: `POST /__wsb/logout` rejects cross-site requests and requests lacking both `Sec-Fetch-Site` and `Origin` with `403 Forbidden`.
- **Handling expired or revoked sessions in `fetch()` / XHR / SPAs:**
  - When a session is missing, expired, or revoked, `web-safe-block` responds to **every** path — including JSON API endpoints — with `401 Unauthorized` and `Content-Type: text/html; charset=utf-8` (the HTML login form), **not** JSON and **not** a `302` redirect.
  - Full-page browser navigations work automatically: the login form submits `next` and redirects back (`303 See Other`) to the requested path after sign-in.
  - Background `fetch()` / XHR calls **MUST** detect `response.status === 401` (or an unexpected `text/html` `Content-Type` when expecting JSON) and trigger a top-level reload/navigation (e.g. `window.location.reload()`) rather than calling `response.json()` and failing.

## 5. HTTP Headers Contract

### Request headers your app receives

| Header | Behavior |
|---|---|
| `Host` | Original visitor `Host` header, preserved untouched (including over Unix sockets). Guaranteed to be a single syntactically valid authority. |
| `X-Forwarded-For` | Set by `web-safe-block` to the single canonicalized client IP (IPv4-mapped IPv6 addresses are folded to plain IPv4). |
| `X-Forwarded-Proto` | Set by `web-safe-block` to `https` when `cookie_secure = true` (production), or `http` when `cookie_secure = false`. |
| `X-Forwarded-Host` | Set by `web-safe-block` to the visitor's `Host` header. |

Use `X-Forwarded-Proto` and `Host` / `X-Forwarded-Host` when constructing absolute URLs, redirects, or allowed origins.

### Request headers stripped before forwarding (never rely on these)

- **All incoming forwarding/CDN headers:** every `X-Forwarded-*` (rebuilt by the gate), `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `CF-Pseudo-IPv4`, `True-Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`, `X-Original-Forwarded-For`, `Client-IP`, `X-Originating-IP`, `X-Remote-IP`, `X-Remote-Addr`, `X-Envoy-External-Address`, `X-URL-Scheme`, `Front-End-Https`, `X-Host`, `X-Original-Host`, `CF-Visitor`, `X-Original-URL`, `X-Rewrite-URL`, and `X-WSB-Edge-Auth`. Do **not** read `CF-Connecting-IP` or `X-Real-IP` — they are always stripped.
- **Gate session cookies:** `wsb_session` and `__Host-wsb_session` are stripped from `Cookie` (other app cookies in `Cookie` are preserved).
- **Hop-by-hop headers and `Expect`:** `Connection` (and headers it lists), `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`, `Proxy-Authorization`, `Proxy-Authenticate`, and `Expect` (`100-continue` is already handled between client and gate).

### Response headers modified or stripped by the gate

- **`Set-Cookie`:** Any `Set-Cookie` setting `wsb_session` or `__Host-wsb_session` is dropped. All other `Set-Cookie` headers pass through.
- **`Cache-Control`:** Rewritten to always include `private`. `public`, `s-maxage`, and `proxy-revalidate` directives are removed. Browser-private directives (`max-age`, `no-store`, `no-cache`, `must-revalidate`) and validators (`ETag`, `Last-Modified`) pass through normally.
- **CDN override headers:** `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, and `Surrogate-Control` are removed.
- **Hop-by-hop headers:** Stripped.

## 6. Cookies

- Your app may set and read its own cookies under any name **except** `wsb_session` and `__Host-wsb_session`.
- Set the `Secure` attribute on your app's cookies when `X-Forwarded-Proto` is `https` (the production default `cookie_secure = true`), even though your app receives plain HTTP from `web-safe-block`.
- Cookies are not port-scoped: other services on the same hostname will also receive cookies scoped to that host.

## 7. CSRF Protection, `Referrer-Policy`, and `Origin` (Common Pitfall)

`web-safe-block` only enforces cross-site protection on its own `/__wsb/*` routes. **Your app is responsible for CSRF protection on its own state-changing endpoints.**

### Pitfall: `Referrer-Policy: no-referrer` + `Origin` checks

Setting `Referrer-Policy: no-referrer` causes Chromium-based browsers (per the Fetch Standard) to send `Origin: null` even on **same-origin** `<form method="post">` submissions. If your CSRF middleware checks `Origin` unconditionally — or checks `Sec-Fetch-Site` without short-circuiting and falls through to `Origin` — every same-origin form POST will fail with `403 Forbidden`.

### Required pattern

1. **Prefer `Referrer-Policy: same-origin`** (or `strict-origin-when-cross-origin`) instead of `no-referrer` if your app validates `Origin` or `Referer`.
2. **Check `Sec-Fetch-Site` first and short-circuit allow** when it is `same-origin` or `none`. Only fall back to `Origin` / `Referer` when `Sec-Fetch-Site` is absent.
3. **Derive the expected origin from proxy headers:** compare `Origin` against `X-Forwarded-Proto` + `Host` (or `X-Forwarded-Host`), **not** your local `http://127.0.0.1:<port>` listener address.

## 8. Protocol Restrictions, Timeouts, and Size Limits

### Unsupported features

- **No WebSockets or protocol upgrades:** Requests with an `Upgrade` header or `CONNECT` method receive `501 Not Implemented` and are never forwarded. Use regular HTTP, polling, or Server-Sent Events (SSE) instead.
- **No HTTP trailers:** Trailer frames are dropped in both directions.
- **No `OPTIONS *`:** Asterisk-form requests receive `400 Bad Request`.

### Timeouts and limits (defaults)

| Constraint | Default | Gate Behavior When Exceeded |
|---|---|---|
| Upstream connect timeout | `10s` | `502 Bad Gateway` |
| Upstream response-header timeout | `60s` (starts after request body finishes uploading) | `504 Gateway Timeout` |
| Request body upload idle timeout | `60s` | `408 Request Timeout` (client stalled) |
| Upstream write stall timeout | `60s` | Connection fails (`502` / aborted); drain request bodies promptly |
| Response body idle timeout | `60s` | Response stream cut off with error |
| Client write stall timeout | `60s` | Client connection closed |
| Request header block (`max_header_size`) | `16 KiB` | `431 Request Header Fields Too Large` |
| Response header block (`upstream_max_buf_size`) | `64 KiB` (approx.) and `~100` header lines | `502 Bad Gateway` |
| Concurrent upstream requests | `256` | `503 Service Unavailable` |
| Concurrent client connections (`max_connections`) | `100` | Queued in listen backlog |
| Shutdown grace period | `15s` | In-flight connections closed |

### Streaming / SSE guidance

- Because the response body idle timeout is `60s`, any SSE or long-lived streaming endpoint **MUST** emit a keep-alive comment (e.g. `: keep-alive\n\n`) or data chunk more frequently than every `60s` (for example, every `20–30s`).
- Drain request bodies promptly on uploads so writes to the upstream do not hit the `60s` write stall timeout.
- Keep response header blocks well below `64 KiB` and fewer than `100` header lines.

## 9. Local Testing & Debugging

### Distinguishing gate errors from app errors

Run `web-safe-block monitor` (one JSON event per line) to see where a failure originated:

- `"kind":"proxied","status":403` — `web-safe-block` authenticated and forwarded the request; **your app** returned `403` (e.g. app CSRF middleware).
- `"kind":"proxied","status":499` — client disconnected before your app responded.
- `"kind":"forbidden"` — **gate** rejected a cross-site POST to `/__wsb/*`.
- `"kind":"edge_auth_failed"` — **gate** rejected a request missing or failing `X-WSB-Edge-Auth` (when `edge_secret` is configured).
- `"kind":"upgrade","status":501` — **gate** rejected a WebSocket / `Upgrade` / `CONNECT` request.
- `"kind":"reserved","status":404` — **gate** blocked a reserved `__wsb` path segment.

### Scripted / local HTTP testing notes

- If an `edge_secret` file exists next to `config.toml`, every request to `web-safe-block` (even on localhost) requires `X-WSB-Edge-Auth: <secret>` or receives `403`.
- For plain-HTTP local testing on a non-localhost host, `cookie_secure = false` uses `wsb_session` without `Secure` and sends `X-Forwarded-Proto: http`.
- Scripted `POST` requests (e.g. `curl`) to `/__wsb/login` or `/__wsb/logout` must include `Sec-Fetch-Site: same-origin` (or `none`) or an `Origin` matching `Host`.

## 10. Pre-Flight Checklist for App Implementation

- [ ] Listens on plain HTTP/1.1 (`127.0.0.1:<port>` or `unix:/absolute/path.sock` mode `0660`), with no TLS termination.
- [ ] Serves from `/` and does not define `/robots.txt` or any route containing a `__wsb` path segment.
- [ ] Does not depend on any upstream user-identity header from `web-safe-block`.
- [ ] Does not use cookie names `wsb_session` or `__Host-wsb_session`; marks app cookies `Secure` when `X-Forwarded-Proto: https`.
- [ ] Reads client IP from `X-Forwarded-For` and external scheme/host from `X-Forwarded-Proto` + `Host`/`X-Forwarded-Host` (never `CF-Connecting-IP` or `X-Real-IP`).
- [ ] Implements CSRF protection on state-changing routes: short-circuits allow on `Sec-Fetch-Site: same-origin` / `none`, avoids `Referrer-Policy: no-referrer` if validating `Origin`, and checks `Origin` against `X-Forwarded-Proto` + `Host`.
- [ ] Client-side `fetch()` / XHR code handles `401` (HTML login page) by reloading or navigating to re-authenticate.
- [ ] Does not use WebSockets, `Upgrade`, HTTP trailers, or `OPTIONS *`; any SSE/streaming response sends keep-alives more often than every 60s.
- [ ] Response headers stay well under `64 KiB` and `100` lines; request bodies are drained promptly.
