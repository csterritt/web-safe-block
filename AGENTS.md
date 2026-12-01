# Agent notes

- This project uses `jj` instead of `git`. Please use `jj` commands when working with the repository.
- Build/test on macOS: plain `cargo test` works (system `/usr/bin/cc`); `gcc-16` is not installed.
- Checks: `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Atlas: edit `Notes/atlas/data.mjs`, then `bun Notes/atlas/build.mjs` (never hand-edit `atlas.html`/`SYSTEM.md`); preview with `cd Notes/atlas && python3 -m http.server 8777`.
- If `bun` is not installed, `node Notes/atlas/build.mjs` works too (build.mjs only uses `node:fs`). On a fresh Linux box `rustup default stable` may be needed before `cargo` works.
- The project is Unix-only (Linux, macOS). Serve-time log lines go through `util::log_err`/`log_out` (RFC 3339 timestamped); CLI command output stays untimestamped.
