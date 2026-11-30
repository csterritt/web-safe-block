# ADR 0003 — CF-Connecting-IP is trusted only from a loopback peer

Status: accepted (2026-11); amended 2026-11-21 (Q-T1, option A); amended 2026-11-29 (review-7 item 1: shared-secret edge header); amended 2026-11-29 (review-7 item 1: shared-secret edge header)

## Decision

The client IP for rate limiting, event logs and `X-Forwarded-For` is `CF-Connecting-IP` **only when the TCP peer is a loopback address** (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback) and the header parses as an IP; otherwise it is the TCP peer address. `serve` prints a warning at startup when `listen_addr` is not a loopback address. No config setting was added.

## Why

Behind Cloudflare Tunnel the TCP peer is always the local `cloudflared` process, so the peer address alone can't distinguish visitors. The header is the only source of the real client IP — and it's only honest if it came through the tunnel. Originally (2026-11) this was guarded by deployment alone: `listen_addr` must never be reachable except via the tunnel. If it ever was, a direct client could send a fresh fake `CF-Connecting-IP` per request, getting a new 10-per-15-minutes login budget each time and forging event IPs. Checking the peer makes the code enforce what the deployment rule assumed.

## Consequences

- `cloudflared` must run on the same machine. A tunnel on another host or in a Docker container (non-loopback peer) makes every visitor share that peer's address: one rate-limit budget, one IP in the logs.
- Any local process can still set the header; local users are trusted.
- Exposing `listen_addr` is no longer a rate-limit bypass, but it is still not recommended (warned at startup).
- Related hardening already landed: inbound `Forwarded`, `X-Forwarded-*`, `X-Real-IP` are discarded and rebuilt from verified values before forwarding (review-1 finding 1).

## Amendment 2026-11-29 (review-7 item 1)

The "local users are trusted" assumption was wrong: the protected app is a local process the operator explicitly does not trust, and it (or anything it can be tricked into requesting) can connect from loopback and forge a fresh `CF-Connecting-IP` per login attempt — a new 10-per-15-minutes budget each time — and write fake IPs into the monitor and `X-Forwarded-For`. Loopback can never *authenticate* cloudflared.

New setting `edge_secret` (required; `""` keeps the loopback rule above unchanged). When set, `CF-Connecting-IP` is believed only when the request carries exactly one `x-wsb-edge-auth` header whose value matches the secret (constant-time compare) — the peer address no longer matters, so a non-loopback cloudflared (Docker, another host) works too. A Cloudflare Request Header Transform Rule ("Set static") stamps the header at the edge and overwrites any client-sent value. Every request lacking a match — any path, including /robots.txt and /__wsb/* — is refused 403 `forbidden`; there is deliberately no fallback to the peer (a fallback would stamp `X-Forwarded-For: 127.0.0.1`, which many upstreams treat as privileged). `x-wsb-edge-auth` is stripped before forwarding so the app never learns the secret, and `serve` warns at startup while the secret is empty.

## Alternatives considered

- Trust the header from any peer, deployment-guarded (the original decision): one misconfigured bind or firewall rule silently disables the rate limit.
- A `trusted_proxies` CIDR setting (option B): supports remote/Docker tunnels, but adds a required setting under the strict-config rule (ADR 0004), forcing every existing `config.toml` to be edited. Superseded by `edge_secret`, which authenticates the request rather than the peer.
- A shared-secret header from the tunnel (previously dismissed as "more moving parts for the same guarantee"): that reasoning was wrong — the guarantee is *not* the same, because a loopback check cannot authenticate cloudflared. Adopted in the 2026-11-29 amendment.
- Gate listens on a unix socket that cloudflared connects to (`service: unix:/path.sock` ingress, socket mode 0660 in a shared group): technically the strongest, authenticating the peer through file permissions, but a large refactor (TcpListener/`ConnectInfo<SocketAddr>` throughout) and Unix-only. Deferred as the long-term alternative.
- Firewall owner-match on loopback (e.g. `iptables -m owner`): operator-side defence needing no code, documented as an optional extra layer; OS-specific and easy to get wrong, so not the fix.
