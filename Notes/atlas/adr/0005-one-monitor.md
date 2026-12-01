# ADR 0005 — One monitor client, bounded queue

Status: accepted (2026-11)

## Decision

The monitor is a loopback-only TCP port serving JSON-lines events to exactly one client at a time; additional connections get a busy error and close. The event queue is bounded (`monitor_queue_len`, default 100) and overwrites the oldest events when full — reported to a connected monitor as `{"kind":"dropped","count":N}`. Events are marked consumed only after being written to the socket.

## Why

The monitor is a debugging peephole, not a metrics pipeline. One client keeps ordering trivially simple (a single seq stream), and the bounded queue means request handling never blocks on observability — the failure mode is losing history, not slowing the gate.

## Trade-off accepted

- Only one watcher at a time (no fan-out).
- Events dropped while nobody is watching vanish silently; open question Q-Q1 asks whether that count should be surfaced to the next monitor. (Resolved 2026-11-23: they are counted in the per-day `dropped_unseen` counter sent as `daily_counts` on connect.)
- Loopback is the only access control; open question Q-M1 asks whether any local process should be able to watch. (Resolved 2026-11-23: `monitor_addr` may be `unix:/absolute/path.sock`, created mode 0600, so only the gate's own OS user can watch or hold the slot. Amended 2026-11-29: a TCP monitor now *requires* a pass phrase — an `argon2id:` hash stored in `monitor-passphrase` next to the config file, set with `set-monitor-passphrase`. A client answers `auth_required` with the phrase on one line (≤ 1024 bytes, 15 s deadline) before it may hold the slot; failures get a 1 s delay, `authentication failed`, and the `monitor_auth_failed` daily counter. At most 4 connections may sit in the auth step at once. A unix-socket monitor enforces the phrase only when the file exists. Residual: a local process can still occupy the pending-auth slots, delaying — not reading — the stream.)

## Amendment 2026-12-01 (review 9 follow-up)

The default `monitor_addr` is now `unix:monitor.sock` — a unix socket resolved against the config file's directory, like `users_db` — rather than the loopback TCP port, so a fresh deploy has no TCP exposure at all. `web-safe-block monitor` is the client: it connects to `monitor_addr` (unix or TCP), answers the `auth_required` challenge by reading the phrase from the TTY with echo off (or from piped stdin in scripts), and copies the event stream to stdout until EOF.
