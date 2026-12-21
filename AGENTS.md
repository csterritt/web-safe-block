# Agent notes

- This project uses `jj` instead of `git`. Please use `jj` commands when working with the repository.
- Build/test on macOS: plain `cargo test` works (system `/usr/bin/cc`); `gcc-16` is not installed.
- Checks: `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, `cargo test`.
- Optional unused-dependency check: `cargo machete --skip-target-dir .` (install once with `cargo install cargo-machete --locked`; treat findings as candidates and do not use `--fix` without reviewing them). Use `--with-metadata` for renamed-crate false positives, but inspect stderr: v0.10.1 can print per-manifest metadata errors yet still exit 0.
- Atlas: edit `Notes/atlas/data.mjs`, then `bun Notes/atlas/build.mjs` (never hand-edit `atlas.html`/`SYSTEM.md`); preview with `cd Notes/atlas && python3 -m http.server 8777`.
- If `bun` is not installed, `node Notes/atlas/build.mjs` works too (build.mjs only uses `node:fs`). On a fresh Linux box `rustup default stable` may be needed before `cargo` works. In this Linux sandbox the stable toolchain is under `/opt/rustup`, but non-login shells do not load `/etc/profile.d/sbx-v3-rust.sh`; use `RUSTUP_HOME=/opt/rustup` and a writable `CARGO_HOME` (for example `$PWD/target/linux-amd64/cargo-home`, since `/opt/cargo` is root-owned) when running cargo.
- The project is Unix-only (Linux, macOS). Serve-time log lines go through `util::log_err`/`log_out` (RFC 3339 timestamped); CLI command output stays untimestamped.
- Kanzo: this project uses only the `web-safe-block` project on the kanzo board. Always pass `project: "web-safe-block"` and never list, take, or modify tasks in any other project on that server.
- In that Linux sandbox there may be no default toolchain either; add `RUSTUP_TOOLCHAIN=stable-aarch64-unknown-linux-gnu`. `jj` may not be installed there (a `.git` is colocated, so `git status`/`git diff` work read-only).
