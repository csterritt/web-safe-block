/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use web_safe_block::monitor::{self, EventQueue, MonitorAddr};
use web_safe_block::monitor_auth::MonitorAuth;
use web_safe_block::settings::{self, CONFIG_FILE, Settings};
use web_safe_block::users::{self, UserStore};

const USAGE: &str = "usage: web-safe-block [-c path-to-config] <command> [name]

commands:
  write-config            write a config file with default values (refuses to overwrite)
  add-user                read 'user-name pass phrase words...' lines from stdin into the users database
  remove-user NAME        remove NAME from the users database
  list-users              show all user names
  set-monitor-passphrase  read one pass phrase line from stdin and store its hash for the monitor
  generate-edge-secret    generate a random CDN edge secret, print it once, and store its digest
  monitor                 connect to monitor_addr and stream its JSON event lines to stdout
  serve                   run the proxy and the local monitor port
  version                 show the program version

The config file defaults to ./config.toml.";

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if wants_help(&args) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.len() == 1 && (args[0] == "-V" || args[0] == "--version") {
        return print_version();
    }
    let Some((config_path, command, name)) = parse_args(args.into_iter()) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    // CLI warnings stay untimestamped; serve keeps the log-line prefix.
    if command != "serve" {
        web_safe_block::set_plain_warnings(true);
    }
    match (command.as_str(), name.as_deref()) {
        ("write-config", None) => write_config(&config_path),
        ("add-user", None) => with_settings(&config_path, add_user),
        ("remove-user", Some(name)) => with_settings(&config_path, |s| remove_user(s, name)),
        ("list-users", None) => with_settings(&config_path, list_users),
        ("set-monitor-passphrase", None) => with_settings(&config_path, set_monitor_passphrase),
        ("generate-edge-secret", None) => with_settings(&config_path, generate_edge_secret),
        ("monitor", None) => with_settings(&config_path, monitor_client),
        ("serve", None) => with_settings(&config_path, |s| serve(s, &config_path)),
        ("version", None) => print_version(),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Accepts a command, at most one positional argument, and `-c path`
/// anywhere. Positional arguments (the command and NAME) must be valid
/// UTF-8; a non-UTF-8 `-c` path is fine.
fn parse_args(
    args: impl Iterator<Item = std::ffi::OsString>,
) -> Option<(PathBuf, String, Option<String>)> {
    let (mut config, mut positional) = (None, Vec::new());
    let mut args = args;
    while let Some(arg) = args.next() {
        if arg == "-c" {
            if config.replace(PathBuf::from(args.next()?)).is_some() {
                return None;
            }
        } else {
            positional.push(arg.into_string().ok()?);
        }
    }
    if positional.len() > 2 {
        return None;
    }
    let mut positional = positional.into_iter();
    Some((
        config.unwrap_or_else(|| PathBuf::from(CONFIG_FILE)),
        positional.next()?,
        positional.next(),
    ))
}

/// Whether the args ask for help. The value after `-c` is a path, never
/// a flag, so `-c -h serve` names a config file literally called `-h`.
fn wants_help(args: &[std::ffi::OsString]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "-c" {
            args.next();
        } else if arg == "-h" || arg == "--help" {
            return true;
        }
    }
    false
}

fn print_version() -> ExitCode {
    println!("web-safe-block {}", env!("CARGO_PKG_VERSION"));
    ExitCode::SUCCESS
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("web-safe-block: {msg}");
    ExitCode::FAILURE
}

fn with_settings(path: &Path, run: impl FnOnce(Settings) -> ExitCode) -> ExitCode {
    match settings::load(path) {
        Ok(s) => run(s),
        Err(e) => fail(e),
    }
}

fn write_config(path: &Path) -> ExitCode {
    match settings::write_default(path) {
        Ok(()) => {
            eprintln!("web-safe-block: wrote default config to {}", path.display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn add_user(settings: Settings) -> ExitCode {
    let conn = match users::open_for_add(&settings.users_db) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    match users::add_users(&conn, std::io::stdin().lock(), &mut std::io::stderr()) {
        Ok((added, skipped)) => {
            eprintln!("web-safe-block: added {added} user(s), skipped {skipped} line(s)");
            if skipped > 0 {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => fail(format!("database error: {e}")),
    }
}

fn remove_user(settings: Settings, name: &str) -> ExitCode {
    let db = &settings.users_db;
    let conn = match users::open_for_remove(db) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    match users::remove_user(&conn, name) {
        Ok(true) => {
            eprintln!(
                "web-safe-block: removed user '{name}'; a running serve drops their sessions within 60 seconds"
            );
            ExitCode::SUCCESS
        }
        Ok(false) => fail(format!("no user named '{name}'")),
        Err(e) => fail(format!("database error: {e}")),
    }
}

fn list_users(settings: Settings) -> ExitCode {
    let conn = match users::open_read_only(&settings.users_db) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    match users::list_users(&conn) {
        Ok(users) => {
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            for name in users {
                // A closed consumer (e.g. `| head -1`) is a quiet
                // failure, not a panic.
                if writeln!(out, "{name}").is_err() {
                    return ExitCode::FAILURE;
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("database error: {e}")),
    }
}

/// Read the first line of stdin (at most 1024 bytes excluding its LF or
/// CRLF terminator).
fn read_stdin_line() -> Result<zeroize::Zeroizing<String>, String> {
    let mut stdin = std::io::stdin().lock();
    read_line_from(&mut stdin)
}

/// Read the first line from `r` (at most 1024 bytes excluding its LF or
/// CRLF terminator).
fn read_line_from(r: &mut impl std::io::Read) -> Result<zeroize::Zeroizing<String>, String> {
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(1026));
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if buf.len() > 1025 => {
                return Err("pass phrase line longer than 1024 bytes".into());
            }
            Ok(_) => buf.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read stdin: {e}")),
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.len() > 1024 {
        return Err("pass phrase line longer than 1024 bytes".into());
    }
    let line = String::from_utf8(std::mem::take(&mut *buf)).map_err(|e| {
        // The copy in the error holds the secret bytes: zeroize it.
        drop(zeroize::Zeroizing::new(e.into_bytes()));
        "pass phrase line is not UTF-8".to_string()
    })?;
    if line.is_empty() {
        return Err("empty pass phrase".into());
    }
    Ok(zeroize::Zeroizing::new(line))
}

fn set_monitor_passphrase(settings: Settings) -> ExitCode {
    let phrase = match read_monitor_phrase("monitor pass phrase: ") {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    // A typo at an interactive prompt would lock every monitor client
    // out until noticed; make the operator type it twice. A piped
    // phrase is taken as given.
    if unsafe { libc::isatty(0) } != 0 {
        match read_monitor_phrase("repeat monitor pass phrase: ") {
            Ok(p) if *p == *phrase => {}
            Ok(_) => return fail("pass phrases do not match"),
            Err(e) => return fail(e),
        }
    }
    match web_safe_block::monitor_auth::write_passphrase_file(
        &settings.monitor_passphrase_path,
        &phrase,
    ) {
        Ok(()) => {
            eprintln!(
                "web-safe-block: wrote monitor pass phrase hash to {}; restart serve to use it",
                settings.monitor_passphrase_path.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// Generate a fresh random edge secret, print it once, and store only
/// its digest: the operator copies the secret into the CDN edge
/// configuration (Cloudflare Transform Rule) as the X-WSB-Edge-Auth
/// header value. Print comes first — a secret that was stored but never
/// shown would have to be rotated blind. Only the SHA-256 digest is kept
/// on disk, so the secret cannot be recovered from the file later — but
/// at 256 bits it does not need protection from offline guessing the way
/// a human-chosen phrase would.
fn generate_edge_secret(settings: Settings) -> ExitCode {
    use std::io::Write;
    let secret = web_safe_block::edge_auth::generate_secret();
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{secret}")
        .and_then(|()| out.flush())
        .is_err()
    {
        return fail("cannot print the edge secret; nothing was stored");
    }
    drop(out);
    match web_safe_block::edge_auth::write_secret_file(&settings.edge_secret_path, &secret) {
        Ok(()) => {
            eprintln!(
                "web-safe-block: wrote edge secret digest to {}; restart serve to use it.\n\
                 The secret above is shown once: copy it into your CDN edge configuration\n\
                 as the X-WSB-Edge-Auth header value now.",
                settings.edge_secret_path.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!(
            "{e}; the printed secret was NOT saved and must not be used"
        )),
    }
}

/// Connect to `monitor_addr` (unix or TCP) and copy its JSON event lines
/// to stdout. Answers the `auth_required` challenge when the server sends
/// one: the phrase comes from the TTY with echo off when stdin is a
/// terminal, else from stdin. The write half is never shut down — the
/// server would read that as the client leaving.
fn monitor_client(settings: Settings) -> ExitCode {
    match &settings.monitor_addr {
        MonitorAddr::Tcp(addr) => match std::net::TcpStream::connect(addr) {
            Ok(s) => stream_monitor(s),
            Err(e) => fail(format!("cannot connect to monitor {addr}: {e}")),
        },
        MonitorAddr::Unix(path) => match std::os::unix::net::UnixStream::connect(path) {
            Ok(s) => stream_monitor(s),
            Err(e) => fail(format!("cannot connect to monitor {}: {e}", path.display())),
        },
    }
}

fn stream_monitor(mut s: impl std::io::Read + std::io::Write) -> ExitCode {
    use std::io::{BufRead, BufReader, Write};
    let mut r = BufReader::new(&mut s);
    let mut line = String::new();
    loop {
        match r.read_line(&mut line) {
            Ok(0) => return fail("monitor closed the connection"),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return fail(format!("cannot read from monitor: {e}")),
        }
    }
    if line.trim_end() == "{\"kind\":\"auth_required\"}" {
        let phrase = match read_monitor_phrase("monitor pass phrase: ") {
            Ok(p) => p,
            Err(e) => return fail(e),
        };
        if r.get_mut()
            .write_all(phrase.as_bytes())
            .and_then(|()| r.get_mut().write_all(b"\n"))
            .is_err()
        {
            return fail("cannot send pass phrase to monitor");
        }
        line.clear();
    }
    // Stream every line to stdout, verbatim. An {"error":…} line before
    // any data is an authentication refusal, not an event.
    let mut seen_data = false;
    loop {
        if line.is_empty() {
            match r.read_line(&mut line) {
                // EOF before the first event line is an aborted session
                // (server closed mid-authentication), not a clean close.
                Ok(0) if !seen_data => return fail("monitor closed the connection"),
                Ok(0) => return ExitCode::SUCCESS,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return fail(format!("cannot read from monitor: {e}")),
            }
        }
        if !seen_data && line.trim_start().starts_with("{\"error\"") {
            eprint!("{line}");
            return ExitCode::FAILURE;
        }
        seen_data = true;
        let mut out = std::io::stdout().lock();
        if out
            .write_all(line.as_bytes())
            .and_then(|()| out.flush())
            .is_err()
        {
            return ExitCode::FAILURE;
        }
        line.clear();
    }
}

/// A pass phrase prompted with `prompt` on stderr and read from the TTY
/// with echo off when stdin is a terminal; read one line from stdin
/// otherwise (piped scripts).
fn read_monitor_phrase(prompt: &str) -> Result<zeroize::Zeroizing<String>, String> {
    if unsafe { libc::isatty(0) } == 0 {
        return read_stdin_line();
    }
    /// Restores the TTY's termios, then the previous signal handlers, on
    /// drop (echo back on; no prompt handler stays installed).
    struct EchoOff(libc::termios);
    impl Drop for EchoOff {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &self.0);
            }
            prompt_signals::restore();
        }
    }
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(0, &mut t) } != 0 {
        return Err("cannot read terminal settings".into());
    }
    // Fatal signals terminate the process without running destructors, so
    // while echo is off each of SIGINT/SIGTERM/SIGHUP/SIGQUIT gets a
    // handler that restores the termios and re-raises under the saved
    // disposition — the exit is unchanged (Ctrl-C still exits
    // 128+SIGINT), only the terminal survives. Handlers are installed
    // before echo is disabled, so there is no unprotected window, and the
    // EchoOff guard restores them, so none outlives the prompt.
    prompt_signals::install(&t);
    let mut no_echo = t;
    no_echo.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(0, libc::TCSANOW, &no_echo) } != 0 {
        prompt_signals::restore();
        return Err("cannot disable terminal echo".into());
    }
    let _echo = EchoOff(t);
    eprint!("{prompt}");
    let phrase = read_stdin_line();
    eprintln!();
    phrase
}

/// Signal handling scoped to the pass-phrase prompt: while echo is off a
/// fatal signal restores the TTY termios before dying with its previous
/// disposition. The captured state lives in statics that are fully
/// written before any handler is installed, and nothing stays installed
/// after the prompt. Prompting is single-threaded (the CLI has no other
/// threads at that point), so a per-thread pthread_sigmask around
/// install/restore closes the window where a signal could meet a
/// half-installed handler.
mod prompt_signals {
    use std::cell::UnsafeCell;

    /// Signals intercepted while the prompt has echo off.
    const SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

    /// A static cell shared with the signal handler. Values are written
    /// with SIGNALS blocked, before their handlers can run, and only
    /// read by the handler (and `restore`, again with SIGNALS blocked).
    struct Slot<T>(UnsafeCell<T>);
    unsafe impl<T> Sync for Slot<T> {}

    /// The termios the handler restores; written before install, read
    /// only by the handler afterwards.
    static ORIG_TERMIOS: Slot<Option<libc::termios>> = Slot(UnsafeCell::new(None));

    /// The previous disposition of each intercepted signal, indexed like
    /// SIGNALS; None where no handler was installed (e.g. SIG_IGN).
    static PREV: [Slot<Option<libc::sigaction>>; SIGNALS.len()] =
        [const { Slot(UnsafeCell::new(None)) }; 4];

    /// The thread's errno cell (Linux and macOS spell it differently).
    #[cfg(target_os = "macos")]
    unsafe fn errno() -> *mut libc::c_int {
        unsafe { libc::__error() }
    }
    #[cfg(target_os = "linux")]
    unsafe fn errno() -> *mut libc::c_int {
        unsafe { libc::__errno_location() }
    }

    /// Restore the saved termios, put back the signal's previous
    /// disposition and re-raise it: the signal is blocked inside the
    /// handler, so it is delivered with the old disposition on return and
    /// the process dies exactly as it would have without a handler.
    ///
    /// Async-signal safety: tcsetattr, sigaction and raise are all on the
    /// POSIX async-signal-safe list, the statics are only read here, and
    /// errno is saved on entry and restored before the final raise so a
    /// previous custom handler that returns never sees a clobbered errno.
    extern "C" fn handle(sig: libc::c_int) {
        unsafe {
            let saved_errno = *errno();
            if let Some(t) = &*ORIG_TERMIOS.0.get() {
                libc::tcsetattr(0, libc::TCSANOW, t);
            }
            // Never re-raise into this handler: with no saved disposition
            // (restore() already ran for this signal), fall back to the
            // default action.
            let prev = SIGNALS
                .iter()
                .position(|&s| s == sig)
                .and_then(|i| (*PREV[i].0.get()).as_ref());
            match prev {
                Some(prev) => libc::sigaction(sig, prev, std::ptr::null_mut()),
                None => {
                    libc::signal(sig, libc::SIG_DFL);
                    0
                }
            };
            *errno() = saved_errno;
            libc::raise(sig);
        }
    }

    /// The set of all four SIGNALS: blocked during install/restore and
    /// in sa_mask, so handle() is never re-entered by another of them.
    fn signal_set() -> libc::sigset_t {
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            for &sig in &SIGNALS {
                libc::sigaddset(&raw mut set, sig);
            }
            set
        }
    }

    /// Save `termios` and install the handler for each signal whose
    /// current disposition is not SIG_IGN (an ignored signal needs no
    /// restore). Async-signal safety: SIGNALS are blocked for the whole
    /// install, and each slot is fully written before its handler is
    /// installed, so no handler can run on a half-written slot.
    pub(super) fn install(termios: &libc::termios) {
        unsafe {
            let mask = signal_set();
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const mask, &raw mut old);
            *ORIG_TERMIOS.0.get() = Some(*termios);
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle as *const () as usize;
            sa.sa_mask = mask;
            for (i, &sig) in SIGNALS.iter().enumerate() {
                let mut prev: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, std::ptr::null(), &raw mut prev) != 0 {
                    continue;
                }
                if prev.sa_flags & libc::SA_SIGINFO == 0 && prev.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                *PREV[i].0.get() = Some(prev);
                if libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) != 0 {
                    *PREV[i].0.get() = None;
                }
            }
            libc::pthread_sigmask(libc::SIG_SETMASK, &raw const old, std::ptr::null_mut());
        }
    }

    /// Put every captured disposition back, so no prompt handler stays
    /// installed after the prompt.
    pub(super) fn restore() {
        unsafe {
            let mask = signal_set();
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const mask, &raw mut old);
            for (i, &sig) in SIGNALS.iter().enumerate() {
                // Put the disposition back before clearing the slot, so a
                // signal arriving in between still finds it.
                if let Some(prev) = *PREV[i].0.get() {
                    libc::sigaction(sig, &raw const prev, std::ptr::null_mut());
                    *PREV[i].0.get() = None;
                }
            }
            *ORIG_TERMIOS.0.get() = None;
            libc::pthread_sigmask(libc::SIG_SETMASK, &raw const old, std::ptr::null_mut());
        }
    }
}

/// ` -c <path>` for usage hints, or empty for the default config path.
fn c_flag(path: &Path) -> String {
    if path == Path::new(CONFIG_FILE) {
        String::new()
    } else {
        format!(" -c {}", path.display())
    }
}

/// Like `fail`, but timestamped: serve-time errors are log lines.
fn serve_fail(msg: impl std::fmt::Display) -> ExitCode {
    web_safe_block::log_err(&format!("web-safe-block: {msg}"));
    ExitCode::FAILURE
}

/// The exit status for `serve`: any failure — a serve error, or a clean
/// shutdown that the monitor watchdog triggered — is nonzero so a
/// `Restart=on-failure` supervisor brings the service back.
fn serve_exit_code(result: std::io::Result<()>, monitor_failed: bool) -> ExitCode {
    match result {
        Err(e) => serve_fail(format!("server error: {e}")),
        Ok(()) if monitor_failed => ExitCode::FAILURE,
        Ok(()) => ExitCode::SUCCESS,
    }
}

fn serve(settings: Settings, config_path: &Path) -> ExitCode {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => return serve_fail(format!("cannot start runtime: {e}")),
    };
    let (listen, monitor_addr, queue_len) = (
        settings.listen_addr,
        settings.monitor_addr.clone(),
        settings.monitor_queue_len,
    );
    let edge = match web_safe_block::edge_auth::EdgeAuth::load(&settings.edge_secret_path) {
        Ok(e) => e,
        Err(e) => return serve_fail(format!("edge secret file: {e}")),
    };
    if !edge.is_enabled() {
        web_safe_block::log_err(&format!(
            "web-safe-block: warning: no edge secret file at {}, so CF-Connecting-IP is trusted from any loopback peer: any local process (including the protected app) can choose the client IP used for the login rate limit, the monitor and X-Forwarded-For; create one with: web-safe-block{} generate-edge-secret",
            settings.edge_secret_path.display(),
            c_flag(config_path)
        ));
        if !settings.listen_addr.ip().to_canonical().is_loopback() {
            web_safe_block::log_err(&format!(
                "web-safe-block: warning: listen_addr {} is not a loopback address; CF-Connecting-IP is only trusted from loopback peers, so clients reaching it directly are rate-limited by their own address",
                settings.listen_addr
            ));
        }
    } else if !settings.listen_addr.ip().to_canonical().is_loopback() {
        web_safe_block::log_err(&format!(
            "web-safe-block: warning: listen_addr {} is not a loopback address; requests without the edge header are refused, but the port is still reachable directly",
            settings.listen_addr
        ));
    }
    // Only one serve may use a users.db at a time; the lock is held for
    // the whole function, across the rt.block_on below.
    let _db_lock = match users::lock_for_serve(&settings.users_db) {
        Ok(f) => f,
        Err(e) => return serve_fail(e),
    };
    // Everything that can fail runs before the monitor socket is published:
    // users DB, TCP bind, router, then bind_monitor (which also cleans up a
    // stale unix socket). The guard unlinks a unix socket on shutdown.
    let config = match UserStore::open(&settings.users_db) {
        Ok(users) => web_safe_block::Config::new(&settings, users, edge),
        Err(e) => return serve_fail(e),
    };
    // A TCP monitor needs a pass phrase; a unix socket enforces it only
    // when the file exists. A malformed file always fails fast.
    let auth = match MonitorAuth::load(&settings.monitor_passphrase_path, config.hash_slot.clone())
    {
        Ok(a) => a,
        Err(e) => return serve_fail(e),
    };
    if matches!(monitor_addr, MonitorAddr::Tcp(_)) && auth.is_none() {
        return serve_fail(format!(
            "monitor_addr {monitor_addr} is a TCP port, which needs a monitor pass phrase; \
             create one with: web-safe-block{} set-monitor-passphrase < phrase.txt \
             (or use monitor_addr = \"unix:monitor.sock\")",
            c_flag(config_path)
        ));
    }
    let auth_mode = if auth.is_some() {
        "pass phrase required"
    } else {
        "socket permissions only"
    };
    // A TCP monitor port is reachable by every local process; a unix
    // socket can be locked down with file permissions instead.
    let tcp_note = if matches!(monitor_addr, MonitorAddr::Tcp(_)) {
        " (a unix:/path monitor socket avoids local TCP exposure)"
    } else {
        ""
    };
    rt.block_on(async move {
        let limits = config.limits;
        let listener = match tokio::net::TcpListener::bind(listen).await {
            Ok(l) => l,
            Err(e) => return serve_fail(format!("failed to bind {listen}: {e}")),
        };
        let events = Arc::new(EventQueue::new(queue_len));
        let router = match web_safe_block::build_router(config, events.clone()) {
            Ok(r) => r,
            Err(e) => return serve_fail(e),
        };
        let (monitor_listener, monitor_guard) = match monitor::bind_monitor(&monitor_addr) {
            Ok(b) => b,
            Err(e) => return serve_fail(format!("failed to bind monitor {monitor_addr}: {e}")),
        };
        let bound_monitor = monitor_listener.local_addr();
        let monitor = match monitor::spawn_monitor(monitor_listener, events, auth.map(Arc::new)) {
            Ok(m) => m,
            Err(e) => return serve_fail(format!("cannot start monitor: {e}")),
        };
        // Report the addresses actually bound: port 0 resolves to a real port
        // and a unix monitor reports its published path.
        let bound = listener.local_addr().map(|a| a.to_string());
        web_safe_block::log_out(&format!("web-safe-block: monitor on {bound_monitor} (queue {queue_len} events, {auth_mode}){tcp_note}"));
        web_safe_block::log_out(&format!(
            "web-safe-block: listening on {}, upstream {}, users {}, session TTL {}s, cookie_secure={}",
            bound.as_deref().unwrap_or("?"),
            settings.upstream,
            settings.users_db.display(),
            settings.session_ttl_secs,
            settings.cookie_secure
        ));
        // The monitor is a core part of the service: if its accept thread
        // dies (fatal listener error or panic), shut down rather than run
        // on silently without access reporting — and exit nonzero so a
        // supervisor restarts the service.
        let monitor_failed = Arc::new(AtomicBool::new(false));
        let health = monitor.health();
        let watchdog = async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Some(e) = health.fatal_error() {
                    return format!("monitor accept loop failed: {e}");
                }
                if health.is_finished() {
                    return "monitor accept thread stopped unexpectedly".to_string();
                }
            }
        };
        let failed = monitor_failed.clone();
        let shutdown = async move {
            tokio::select! {
                () = shutdown_signal() => {}
                msg = watchdog => {
                    failed.store(true, Ordering::Relaxed);
                    web_safe_block::log_err(&format!("web-safe-block: {msg}; shutting down"));
                }
            }
        };
        let rc = serve_exit_code(
            web_safe_block::serve(listener, router, limits, shutdown).await,
            monitor_failed.load(Ordering::Relaxed),
        );
        // Stop and join the monitor threads before unpublishing the socket.
        monitor.shutdown();
        drop(monitor_guard);
        rc
    })
}

/// Resolve on Ctrl-C or (unix) SIGTERM.
async fn shutdown_signal() {
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Option<(PathBuf, String, Option<String>)> {
        parse_args(args.iter().map(std::ffi::OsString::from))
    }

    #[test]
    fn parse_args_cases() {
        let ok = |p: &str, c: &str, n: Option<&str>| {
            Some((PathBuf::from(p), c.to_string(), n.map(str::to_string)))
        };
        assert_eq!(parse(&["serve"]), ok("config.toml", "serve", None));
        assert_eq!(
            parse(&["-c", "x.toml", "serve"]),
            ok("x.toml", "serve", None)
        );
        assert_eq!(
            parse(&["add-user", "-c", "/a/b.toml"]),
            ok("/a/b.toml", "add-user", None)
        );
        assert_eq!(
            parse(&["remove-user", "bob"]),
            ok("config.toml", "remove-user", Some("bob"))
        );
        assert_eq!(
            parse(&["remove-user", "-c", "/a/b.toml", "bob"]),
            ok("/a/b.toml", "remove-user", Some("bob"))
        );
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["-c"]), None);
        assert_eq!(parse(&["serve", "-c"]), None);
        assert_eq!(parse(&["-c", "x.toml"]), None);
        assert_eq!(parse(&["-c", "a", "-c", "b", "serve"]), None);
        assert_eq!(parse(&["a", "b", "c"]), None);
    }

    #[test]
    fn parse_args_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let bad = std::ffi::OsString::from_vec(vec![0x66, 0x80]);
        // A non-UTF-8 command or NAME fails parsing (usage, exit 2).
        assert!(parse_args([bad.clone()].into_iter()).is_none());
        assert!(parse_args(["serve".into(), bad.clone()].into_iter()).is_none());
        // But a non-UTF-8 -c path is fine.
        let want = PathBuf::from(std::ffi::OsString::from_vec(vec![0x66, 0x80]));
        assert_eq!(
            parse_args(["-c".into(), bad, "serve".into()].into_iter()),
            Some((want, "serve".to_string(), None))
        );
    }

    #[test]
    fn wants_help_cases() {
        let args = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert!(wants_help(&args(&["-h"])));
        assert!(wants_help(&args(&["--help"])));
        assert!(wants_help(&args(&["serve", "-h"])));
        // The value after -c is a config path, never a flag.
        assert!(!wants_help(&args(&["-c", "-h", "serve"])));
        assert!(!wants_help(&args(&["-c", "--help"])));
        assert!(!wants_help(&args(&["serve"])));
        assert!(wants_help(&args(&["-c", "x.toml", "--help"])));
    }

    #[test]
    fn serve_exit_code_cases() {
        let err = || std::io::Result::Err(std::io::Error::other("boom"));
        assert_eq!(serve_exit_code(Ok(()), false), ExitCode::SUCCESS);
        // A watchdog-triggered shutdown is a failure even though serve
        // drained cleanly.
        assert_eq!(serve_exit_code(Ok(()), true), ExitCode::FAILURE);
        assert_eq!(serve_exit_code(err(), false), ExitCode::FAILURE);
        assert_eq!(serve_exit_code(err(), true), ExitCode::FAILURE);
    }

    fn read_line(data: &[u8]) -> Result<String, String> {
        read_line_from(&mut std::io::Cursor::new(data.to_vec())).map(|z| z.to_string())
    }

    #[test]
    fn read_line_cases() {
        // 1024 bytes plus either terminator is accepted.
        let n = "x".repeat(1024);
        assert_eq!(read_line(format!("{n}\n").as_bytes()).unwrap(), n);
        assert_eq!(read_line(format!("{n}\r\n").as_bytes()).unwrap(), n);
        // 1025 bytes is over the cap, with or without CRLF.
        let over = "x".repeat(1025);
        assert_eq!(
            read_line(format!("{over}\n").as_bytes()),
            Err("pass phrase line longer than 1024 bytes".into())
        );
        assert_eq!(
            read_line(format!("{over}\r\n").as_bytes()),
            Err("pass phrase line longer than 1024 bytes".into())
        );
        // EOF without a newline still yields the line.
        assert_eq!(read_line(b"no newline here").unwrap(), "no newline here");
        assert_eq!(read_line(b"\n"), Err("empty pass phrase".into()));
        assert_eq!(read_line(b""), Err("empty pass phrase".into()));
        assert_eq!(
            read_line(&[0xff, b'\n']),
            Err("pass phrase line is not UTF-8".into())
        );
    }
}
