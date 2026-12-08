/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Monitor connections: the accept loop, per-client threads, the
//! pass-phrase step with its failure budget, and the event stream.
//!
//! Thread lifecycle: the accept thread and every client thread are owned
//! by the [`Monitor`] returned from [`spawn_monitor`]. The listener is
//! nonblocking so the accept loop can poll its shutdown flag; client
//! threads check the same flag in their read and event waits, so every
//! thread exits within a second or two of it being set. Finished client
//! threads are reaped (joined) as the accept loop runs, and
//! [`Monitor::shutdown`] joins everything that is left.

use std::io::{self, ErrorKind, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::monitor_auth::{MONITOR_AUTH_FAILURE_WINDOW, MonitorAuth};
use crate::rate_limit::GlobalReserve;
use crate::util::{LockExt, LogThrottle, log_err, rfc3339};

use super::daily::RETAINED_DAYS;
use super::{EventQueue, MonitorListener, MonitorStream};

const IDLE_CHECK: Duration = Duration::from_secs(1);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const PROBE_WAIT: Duration = Duration::from_millis(100);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest a single auth read may block, so a shutting-down monitor does
/// not wait the whole auth timeout to join the client thread.
const AUTH_READ_BLOCK: Duration = Duration::from_millis(500);
const BUSY_MESSAGE: &[u8] = b"{\"error\":\"another monitor is already connected\"}\n";
const AUTH_REQUIRED_MESSAGE: &[u8] = b"{\"kind\":\"auth_required\"}\n";
const AUTH_FAILED_MESSAGE: &[u8] = b"{\"error\":\"authentication failed\"}\n";
const TOO_MANY_PENDING_MESSAGE: &[u8] = b"{\"error\":\"too many pending monitor connections\"}\n";
/// Unauthenticated monitor connections in flight at once (per listener).
const MONITOR_MAX_PENDING_AUTH: usize = 4;
/// Longest a pass-phrase line may be, newline excluded.
const MONITOR_MAX_AUTH_LINE: usize = 1024;

static ACCEPT_LOG: LogThrottle = LogThrottle::new(Duration::from_secs(10));
static AUTH_FAIL_LOG: LogThrottle = LogThrottle::new(Duration::from_secs(10));
static SPAWN_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(60));
static CLIENT_PANICKED: LogThrottle = LogThrottle::new(Duration::from_secs(60));

/// Shared lifecycle state of a running monitor.
struct Shared {
    /// Set to ask every monitor thread to wind down.
    shutdown: AtomicBool,
    /// Set by the accept thread on any exit, including panic.
    accept_done: AtomicBool,
    /// The error that killed the accept loop, if it died on its own.
    fatal: Mutex<Option<String>>,
    /// Live client threads; finished ones are reaped by the accept loop.
    clients: Mutex<Vec<ClientEntry>>,
    /// The event queue clients wait on; `signal` wakes their `pending`
    /// wait so an idle monitor does not lag a shutdown by IDLE_CHECK.
    events: Arc<EventQueue>,
    /// Write end of the accept loop's wake pipe: one byte wakes the
    /// blocking poll so shutdown is immediate, not after a sleep.
    wake: Mutex<std::os::unix::net::UnixStream>,
}

/// A live client thread, a second handle on its stream (so shutdown can
/// cut a blocked read or write short instead of waiting it out), and a
/// flag its exit guard sets on any exit, panic included. Lock order is
/// clients → stream slot; a client thread only ever locks its own slot.
struct ClientEntry {
    handle: thread::JoinHandle<()>,
    stream: Arc<Mutex<Option<Box<dyn MonitorStream>>>>,
    done: Arc<AtomicBool>,
}

/// Declared first in a client thread so it drops last — after the
/// thread's own stream and the disconnect/pending guards, on panic too:
/// clearing the shared stream clone sends the peer EOF without waiting
/// on the reaper, `done` marks the entry reaped-or-not-yet-joined, and
/// the wake makes the accept loop collect it.
struct ClientExit<'a> {
    slot: &'a Mutex<Option<Box<dyn MonitorStream>>>,
    done: &'a AtomicBool,
    shared: &'a Shared,
}

impl Drop for ClientExit<'_> {
    fn drop(&mut self) {
        drop(self.slot.lock_or_recover().take());
        self.done.store(true, Ordering::Release);
        wake_reaper(self.shared);
    }
}

/// `shutdown(Shutdown::Both)` on every registered client stream: blocked
/// writes (a client that stopped reading) and reads return immediately,
/// so joining the client threads never waits out WRITE_TIMEOUT.
fn close_client_streams(shared: &Shared) {
    for e in shared.clients.lock_or_recover().iter() {
        if let Some(s) = &*e.stream.lock_or_recover() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Wake the accept loop so it reaps this thread's entry — and drops the
/// registered stream clone, which would otherwise keep the client's
/// socket open after the thread's own handle is gone.
fn wake_reaper(shared: &Shared) {
    use std::io::Write;
    if let Ok(mut w) = shared.wake.lock() {
        let _ = w.write_all(&[1]);
    }
}

/// The threads of a running monitor. Shutdown is explicit:
/// [`Monitor::shutdown`] signals and joins every thread; dropping the
/// `Monitor` only signals, so the threads wind down on their own within
/// a second or two but keep running detached until then.
pub struct Monitor {
    shared: Arc<Shared>,
    accept: Option<thread::JoinHandle<()>>,
}

impl Monitor {
    /// A cloneable liveness view, for reacting to monitor failure while
    /// it runs (e.g. triggering shutdown of the rest of the process).
    pub fn health(&self) -> MonitorHealth {
        MonitorHealth {
            shared: self.shared.clone(),
        }
    }

    /// The error that killed the accept loop, if it died unexpectedly.
    pub fn fatal_error(&self) -> Option<String> {
        self.shared.fatal.lock_or_recover().clone()
    }

    /// Whether the accept thread has exited — normally only after a
    /// shutdown signal, so `true` while running means failure or panic.
    pub fn is_finished(&self) -> bool {
        self.shared.accept_done.load(Ordering::SeqCst)
    }

    fn signal(&self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        // Wake a client waiting in pending_or_stop and the accept loop's
        // blocking poll: the pipe byte is nonblocking, so a full pipe (a
        // byte already pending) cannot stall a signal.
        self.shared.events.wake();
        wake_reaper(&self.shared);
    }

    /// Signal shutdown and join the accept thread — which joins every
    /// client thread before exiting. Client streams are shut down first,
    /// so a client that stopped reading does not hold this for
    /// WRITE_TIMEOUT (30s); the join is then seconds at most.
    pub fn shutdown(mut self) {
        self.signal();
        close_client_streams(&self.shared);
        if let Some(h) = self.accept.take()
            && h.join().is_err()
        {
            log_err("web-safe-block: monitor accept thread panicked");
        }
    }
}

impl Drop for Monitor {
    /// Signaling only: joining here could block a drop for seconds.
    fn drop(&mut self) {
        self.signal();
    }
}

/// A cloneable liveness view of a running monitor.
#[derive(Clone)]
pub struct MonitorHealth {
    shared: Arc<Shared>,
}

impl MonitorHealth {
    /// Whether the accept thread has exited for any reason.
    pub fn is_finished(&self) -> bool {
        self.shared.accept_done.load(Ordering::SeqCst)
    }

    /// The error that killed the accept loop, if it died unexpectedly.
    pub fn fatal_error(&self) -> Option<String> {
        self.shared.fatal.lock_or_recover().clone()
    }
}

/// Run the monitor on its own OS thread. Each accepted client is served on a
/// further thread so a second client can be turned away immediately. With
/// `auth` configured, a client must send the pass phrase before it may see
/// any events (see [`MonitorAuth`]); at most 4 connections may sit in the
/// auth step at once. See [`Monitor`] for the thread lifecycle contract.
pub fn spawn_monitor(
    listener: MonitorListener,
    events: Arc<EventQueue>,
    auth: Option<Arc<MonitorAuth>>,
) -> io::Result<Monitor> {
    // The shutdown wake pipe the accept loop polls next to the listener:
    // a socket pair is portable to macOS and CLOEXEC, unlike pipe2.
    let (wake_read, wake_write) = std::os::unix::net::UnixStream::pair()?;
    wake_write.set_nonblocking(true)?;
    let shared = Arc::new(Shared {
        shutdown: AtomicBool::new(false),
        accept_done: AtomicBool::new(false),
        fatal: Mutex::new(None),
        clients: Mutex::new(Vec::new()),
        events: events.clone(),
        wake: Mutex::new(wake_write),
    });
    let thread_shared = shared.clone();
    let accept = thread::Builder::new()
        .name("wsb-monitor".into())
        .spawn(move || accept_loop(listener, events, auth, thread_shared, wake_read))?;
    Ok(Monitor {
        shared,
        accept: Some(accept),
    })
}

/// Permanent accept failures: the listener fd is gone or invalid, so
/// retrying can never succeed.
fn is_fatal_accept_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EBADF) | Some(libc::ENOTSOCK) | Some(libc::EINVAL)
    )
}

/// Collect finished client threads under the lock, then join them after
/// it is released — joining waits on the thread's exit guard, which
/// takes the slot lock a `close_client_streams` walk may be holding.
fn reap_clients(shared: &Shared) {
    let mut finished = Vec::new();
    {
        let mut clients = shared.clients.lock_or_recover();
        let mut i = 0;
        while i < clients.len() {
            if clients[i].done.load(Ordering::Acquire) || clients[i].handle.is_finished() {
                finished.push(clients.swap_remove(i));
            } else {
                i += 1;
            }
        }
    }
    for h in finished {
        if h.handle.join().is_err() {
            CLIENT_PANICKED.log("web-safe-block: monitor connection thread panicked");
        }
    }
}

fn accept_loop(
    listener: MonitorListener,
    events: Arc<EventQueue>,
    auth: Option<Arc<MonitorAuth>>,
    shared: Arc<Shared>,
    wake_read: std::os::unix::net::UnixStream,
) {
    // Mark the thread as exited on any path out, including a panic.
    struct DoneGuard<'a>(&'a AtomicBool);
    impl Drop for DoneGuard<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let _done = DoneGuard(&shared.accept_done);

    if let Err(e) = listener.set_nonblocking(true) {
        *shared.fatal.lock_or_recover() =
            Some(format!("cannot make monitor listener nonblocking: {e}"));
        return;
    }
    let pending_auth = Arc::new(AtomicUsize::new(0));
    let _ = wake_read.set_nonblocking(true);
    loop {
        reap_clients(&shared);
        // Block until the listener or the shutdown wake pipe is
        // readable; nothing else in this loop needs a periodic wakeup.
        let mut pfds = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: {
                    use std::os::fd::AsRawFd;
                    wake_read.as_raw_fd()
                },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            log_err(&format!("web-safe-block: monitor poll failed: {e}"));
            *shared.fatal.lock_or_recover() = Some(e.to_string());
            break;
        }
        // Drain the wake pipe, then honor a pending shutdown.
        if pfds[1].revents & libc::POLLIN != 0 {
            use std::io::Read;
            let mut buf = [0u8; 64];
            while matches!((&wake_read).read(&mut buf), Ok(n) if n == buf.len()) {}
        }
        if shared.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let mut stream = match listener.accept() {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                if is_fatal_accept_error(&e) {
                    log_err(&format!(
                        "web-safe-block: monitor accept failed fatally: {e}"
                    ));
                    *shared.fatal.lock_or_recover() = Some(e.to_string());
                    break;
                }
                ACCEPT_LOG.log(&format!("web-safe-block: monitor accept failed: {e}"));
                // accept() can fail fast (e.g. fd exhaustion); don't spin.
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        // Accepted sockets do not inherit the listener's nonblocking mode;
        // make the blocking mode explicit.
        let _ = stream.set_nonblocking(false);
        if let Some(auth) = auth.clone() {
            if pending_auth.load(Ordering::SeqCst) >= MONITOR_MAX_PENDING_AUTH {
                // Nonblocking, like the busy write below.
                let _ = stream.set_nonblocking(true);
                let _ = stream.write_all(TOO_MANY_PENDING_MESSAGE);
                continue;
            }
            pending_auth.fetch_add(1, Ordering::SeqCst);
            let conn_events = events.clone();
            let pending = pending_auth.clone();
            let conn_shared = shared.clone();
            let registered = Arc::new(Mutex::new(stream.try_clone().ok()));
            let done = Arc::new(AtomicBool::new(false));
            let (slot, exit_done) = (registered.clone(), done.clone());
            let spawned = thread::Builder::new()
                .name("wsb-monitor-conn".into())
                .spawn(move || {
                    let _exit = ClientExit {
                        slot: &slot,
                        done: &exit_done,
                        shared: &conn_shared,
                    };
                    serve_authenticated(stream, auth, &conn_events, &pending, &conn_shared);
                });
            match spawned {
                Ok(h) => shared.clients.lock_or_recover().push(ClientEntry {
                    handle: h,
                    stream: registered,
                    done,
                }),
                Err(e) => {
                    SPAWN_FAILED.log(&format!(
                        "web-safe-block: monitor connection thread spawn failed: {e}"
                    ));
                    pending_auth.fetch_sub(1, Ordering::SeqCst);
                }
            }
            continue;
        }
        if !events.try_connect() {
            // Nonblocking: a stalled client must not hold the
            // accept loop (and its slot decision) hostage.
            let _ = stream.set_nonblocking(true);
            let _ = stream.write_all(BUSY_MESSAGE);
            continue;
        }
        let conn_events = events.clone();
        let conn_shared = shared.clone();
        let registered = Arc::new(Mutex::new(stream.try_clone().ok()));
        let done = Arc::new(AtomicBool::new(false));
        let (slot, exit_done) = (registered.clone(), done.clone());
        let spawned = thread::Builder::new()
            .name("wsb-monitor-conn".into())
            .spawn(move || {
                let _exit = ClientExit {
                    slot: &slot,
                    done: &exit_done,
                    shared: &conn_shared,
                };
                // A panic must still free the monitor slot.
                struct Guard<'a>(&'a EventQueue);
                impl Drop for Guard<'_> {
                    fn drop(&mut self) {
                        self.0.disconnect();
                    }
                }
                let _guard = Guard(&conn_events);
                let _ = serve_monitor(stream, &conn_events, &conn_shared);
            });
        match spawned {
            Ok(h) => shared.clients.lock_or_recover().push(ClientEntry {
                handle: h,
                stream: registered,
                done,
            }),
            Err(e) => {
                SPAWN_FAILED.log(&format!(
                    "web-safe-block: monitor connection thread spawn failed: {e}"
                ));
                events.disconnect();
            }
        }
    }
    // Shutdown or fatal: ask the client threads to finish, cut their
    // streams so blocked I/O returns now, and join them all.
    shared.shutdown.store(true, Ordering::SeqCst);
    close_client_streams(&shared);
    loop {
        let h = shared.clients.lock_or_recover().pop();
        match h {
            Some(h) => {
                if h.handle.join().is_err() {
                    CLIENT_PANICKED.log("web-safe-block: monitor connection thread panicked");
                }
            }
            None => break,
        }
    }
}

/// The pass-phrase step, then the single-slot check and the event stream.
/// `pending` is decremented as soon as the auth step finishes, succeeded
/// or not — the drop guard releases it even on panic.
fn serve_authenticated(
    mut stream: Box<dyn MonitorStream>,
    auth: Arc<MonitorAuth>,
    events: &EventQueue,
    pending: &AtomicUsize,
    shared: &Shared,
) {
    struct PendingGuard<'a>(&'a AtomicUsize);
    impl Drop for PendingGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let pending_guard = PendingGuard(pending);
    if !authenticate(&mut *stream, &auth, events, shared).unwrap_or(false) {
        return;
    }
    drop(pending_guard);
    if !events.try_connect() {
        let _ = stream.set_nonblocking(true);
        let _ = stream.write_all(BUSY_MESSAGE);
        return;
    }
    // A panic must still free the monitor slot.
    struct Guard<'a>(&'a EventQueue);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0.disconnect();
        }
    }
    let _guard = Guard(events);
    let _ = serve_monitor(stream, events, shared);
}

/// The throttle reply when the failure budget is spent.
const TOO_MANY_LOGINS_MESSAGE: &[u8] =
    b"{\"error\":\"too many failed monitor logins; try again later\"}\n";

/// Read one line of at most [`MONITOR_MAX_AUTH_LINE`] bytes (terminator
/// excluded) before `deadline`, using blocking reads with per-read
/// timeouts. Buffers at most MONITOR_MAX_AUTH_LINE+1 bytes; on `\n` a
/// trailing `\r` is stripped and a line longer than the cap fails. None on
/// timeout, EOF, over-length, shutdown, or any read error.
fn read_auth_line(
    stream: &mut dyn MonitorStream,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(MONITOR_MAX_AUTH_LINE + 1));
    // Setting a timeout is a per-read syscall; only refresh it once per
    // ~100ms of elapsed time, accepting that much overshoot past `deadline`.
    // The timeout is capped at AUTH_READ_BLOCK so a shutdown does not wait
    // the whole auth deadline for one blocked read.
    let mut timeout_set_for: Option<Duration> = None;
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return None;
        }
        let remain = deadline
            .saturating_duration_since(Instant::now())
            .min(AUTH_READ_BLOCK);
        if remain.is_zero() {
            return None;
        }
        if timeout_set_for.is_none_or(|t| t.saturating_sub(remain) >= Duration::from_millis(100)) {
            if stream.set_read_timeout(Some(remain)).is_err() {
                return None;
            }
            timeout_set_for = Some(remain);
        }
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => return None,
            Ok(_) if byte[0] == b'\n' => {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return (line.len() <= MONITOR_MAX_AUTH_LINE).then_some(line);
            }
            Ok(_) => {
                // One byte over the cap is allowed so a CRLF terminator's
                // CR has room; anything more is over-length. Checked before
                // pushing so the buffer never exceeds its preallocated
                // capacity (a realloc would leave an unzeroized copy).
                if line.len() > MONITOR_MAX_AUTH_LINE {
                    return None;
                }
                line.push(byte[0]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            // A capped read timeout is not the deadline: keep waiting.
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                if Instant::now() >= deadline {
                    return None;
                }
                timeout_set_for = None;
                continue;
            }
            Err(_) => return None,
        }
    }
}

/// Sleep `auth.fail_delay`, count and log a failed attempt, send `msg`
/// nonblocking, and report failure.
fn refuse(
    stream: &mut dyn MonitorStream,
    auth: &MonitorAuth,
    events: &EventQueue,
    msg: &[u8],
) -> io::Result<bool> {
    thread::sleep(auth.fail_delay);
    events.monitor_auth_failed();
    AUTH_FAIL_LOG.log("web-safe-block: monitor authentication failed");
    let _ = stream.set_nonblocking(true);
    let _ = stream.write_all(msg);
    Ok(false)
}

/// The pass-phrase exchange: send `auth_required`, read one line of at most
/// [`MONITOR_MAX_AUTH_LINE`] bytes within `auth.timeout`, then reserve a
/// failure-budget slot before verifying under the shared Argon2 slot. A
/// spent budget skips hashing entirely. Every attempt — good line, junk
/// line, or read failure — spends one slot; only a success is refunded. On
/// any failure the client gets a failure message after `fail_delay` and
/// the attempt is counted and logged. Returns true only on success.
fn authenticate(
    stream: &mut dyn MonitorStream,
    auth: &MonitorAuth,
    events: &EventQueue,
    shared: &Shared,
) -> io::Result<bool> {
    stream.set_write_timeout(Some(auth.timeout))?;
    stream.write_all(AUTH_REQUIRED_MESSAGE)?;
    // Blocking reads with a per-read deadline; the stream is switched to
    // the nonblocking read_eof handling only after this step.
    let line = read_auth_line(stream, Instant::now() + auth.timeout, &shared.shutdown);
    // Shutting down is not a failed login: skip the budget and the delay.
    if shared.shutdown.load(Ordering::SeqCst) {
        return Ok(false);
    }
    let phrase = line.as_deref().and_then(|b| std::str::from_utf8(b).ok());
    let reserved = match auth.reserve_failure() {
        GlobalReserve::Reserved(t) => t,
        GlobalReserve::Recovered(t) => {
            log_err("web-safe-block: monitor failure budget recovered");
            t
        }
        refused => {
            if matches!(refused, GlobalReserve::NewlyExhausted) {
                log_err(&format!(
                    "web-safe-block: warning: monitor failure budget exhausted ({} failures in {}s); logins are refused until it recovers",
                    auth.max_failures,
                    MONITOR_AUTH_FAILURE_WINDOW.as_secs()
                ));
            }
            return refuse(stream, auth, events, TOO_MANY_LOGINS_MESSAGE);
        }
    };
    if let Some(phrase) = phrase
        && auth.verify(phrase)
    {
        auth.refund_failure(reserved);
        stream.set_read_timeout(None)?;
        return Ok(true);
    }
    drop(line);
    refuse(stream, auth, events, AUTH_FAILED_MESSAGE)
}

fn serve_monitor(
    mut stream: Box<dyn MonitorStream>,
    events: &EventQueue,
    shared: &Shared,
) -> io::Result<()> {
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    // The daily counters go first, before any queued events.
    let mut out = String::new();
    let (reports, mut day) = events.daily_report();
    for report in reports {
        out.push_str(&serde_json::to_string(&report).map_err(io::Error::other)?);
        out.push('\n');
    }
    stream.write_all(out.as_bytes())?;
    // EOF on read only means the client stopped sending (e.g. `nc < /dev/null`
    // half-closes); it may still be listening. Once seen, liveness is checked
    // with heartbeat probes instead.
    let mut half_closed = false;
    // First probe happens at the first idle check after EOF is seen.
    let mut next_probe: Option<Instant> = None;
    while !shared.shutdown.load(Ordering::SeqCst) {
        let (batch, dropped) = events.pending_or_stop(IDLE_CHECK, &shared.shutdown);
        // Woken for shutdown: no read_eof/probe on a shut-down socket.
        if shared.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let mut out = String::new();
        // UTC midnight passed: send each finished day's final counts.
        let today = events.utc_day();
        // A huge forward clock jump only reports the retained window.
        day = day.max(today.saturating_sub(RETAINED_DAYS as u64 - 1));
        while day < today {
            if let Some(report) = events.finished_day(day) {
                out.push_str(&serde_json::to_string(&report).map_err(io::Error::other)?);
                out.push('\n');
            }
            day += 1;
        }
        if out.is_empty() && batch.is_empty() && dropped == 0 {
            if !half_closed {
                half_closed = read_eof(&mut *stream)?;
            }
            if half_closed && next_probe.is_none_or(|t| Instant::now() >= t) {
                probe(&mut *stream)?;
                next_probe = Some(Instant::now() + HEARTBEAT_INTERVAL);
            }
            continue;
        }
        if dropped > 0 {
            out.push_str(&serde_json::json!({"kind": "dropped", "count": dropped}).to_string());
            out.push('\n');
        }
        for ev in &batch {
            out.push_str(&serde_json::to_string(ev).map_err(io::Error::other)?);
            out.push('\n');
        }
        stream.write_all(out.as_bytes())?;
        // Every batch waits for a possible reset before its events are
        // marked consumed: a successful write only proves the bytes left
        // this host, not that a client that has since closed read them.
        // This caps drain at about MAX_BATCH events per PROBE_WAIT
        // (~1000/s), still far above the audit stream's rate.
        thread::sleep(PROBE_WAIT);
        half_closed |= read_eof(&mut *stream)?;
        events.ack(batch.last().map(|e| e.seq), dropped);
    }
    Ok(())
}

/// Send a heartbeat line. A client that has fully closed answers with a reset,
/// which shows up as a read error shortly after.
fn probe(stream: &mut dyn MonitorStream) -> io::Result<()> {
    let line = serde_json::json!({"kind": "heartbeat", "time": rfc3339(SystemTime::now())});
    stream.write_all(format!("{line}\n").as_bytes())?;
    thread::sleep(PROBE_WAIT);
    read_eof(stream).map(|_| ())
}

/// Non-blocking read: Ok(true) at EOF, Ok(false) if nothing is pending, Err if
/// the connection is gone (a read error or a pending socket error such as a
/// reset). Any input from the client is discarded.
fn read_eof(stream: &mut dyn MonitorStream) -> io::Result<bool> {
    // Linux keeps returning EOF from read after a FIN even once the peer's
    // RST has arrived; the reset is only visible as the pending socket error.
    if let Some(e) = stream.take_error()? {
        return Err(e);
    }
    stream.set_nonblocking(true)?;
    let mut buf = [0u8; 256];
    // Drain at most this many pending reads, so a chatty client cannot keep
    // the monitor thread from answering events.
    let mut reads = 0;
    let result = loop {
        match stream.read(&mut buf) {
            Ok(0) => break Ok(true),
            Ok(_) => {
                reads += 1;
                if reads >= 64 {
                    break Ok(false);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => break Ok(false),
            Err(e) => break Err(e),
        }
    };
    stream.set_nonblocking(false)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Read};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use std::net::{TcpListener, TcpStream};

    use crate::monitor::{Event, EventKind};

    const DAY: u64 = 86_400;

    fn ev(path: &str) -> Event {
        Event {
            seq: 0,
            time: String::new(),
            kind: EventKind::LoginPage,
            status: 401,
            ip: "1.2.3.4".into(),
            method: "GET".into(),
            path: path.into(),
            user: None,
            user_agent: None,
            truncated: false,
        }
    }

    #[test]
    fn monitor_survives_huge_clock_jump() {
        use std::io::BufReader;
        static NOW: AtomicU64 = AtomicU64::new(0);
        fn clk() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        NOW.store(20_000 * DAY + 1000, Ordering::SeqCst);
        let q = Arc::new(EventQueue::with_clock(100, clk));
        q.push(ev("/wp-admin"));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _monitor = spawn_monitor(MonitorListener::Tcp(listener), q.clone(), None).unwrap();
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["kind"],
            "daily_counts"
        );
        line.clear();
        r.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["kind"],
            "login_page"
        );
        // Jump the clock far forward: only the retained window is replayed.
        NOW.store(10_000_000_000 * DAY, Ordering::SeqCst);
        let mut e = ev("/x");
        e.kind = EventKind::LoginSucceeded;
        q.push(e);
        let mut finals = 0;
        let mut last_day = String::new();
        loop {
            line.clear();
            r.read_line(&mut line).unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["kind"] == "daily_counts" {
                finals += 1;
                assert!(finals <= RETAINED_DAYS);
                last_day = v["day"].as_str().unwrap().to_string();
            } else {
                assert_eq!(v["kind"], "login_succeeded");
                break;
            }
        }
        // The newest replayed day (10_000_000_000 - 1) formats in
        // full — 8-digit year, no panic, no truncation.
        assert_eq!(last_day, "27381040-01-26");
        q.disconnect();
    }

    /// A monitor that fully closes just before a full batch drains must
    /// not have unobserved events marked consumed: the probe wait after
    /// every write gives the reset time to surface, so every queued
    /// event is re-sent to the next monitor.
    #[test]
    fn monitor_full_close_before_full_batch() {
        use crate::monitor::queue::MAX_BATCH;
        use std::io::BufReader;
        let queued = MAX_BATCH + 50;
        let q = Arc::new(EventQueue::new(queued));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _monitor = spawn_monitor(MonitorListener::Tcp(listener), q.clone(), None).unwrap();
        // Queue more than a full batch, then connect a monitor: it reads
        // the daily_counts block and the first line of the burst — so a
        // full batch was written — then closes with the rest unread, and
        // the unread data makes the close a reset.
        for i in 0..queued {
            q.push(ev(&format!("/burst-{i}")));
        }
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["kind"],
            "daily_counts"
        );
        line.clear();
        r.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["path"],
            "/burst-0"
        );
        drop(r);
        drop(s);
        // The dead monitor's slot frees once the write/probe fails.
        let mut r2 = None;
        for _ in 0..50 {
            let s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            line.clear();
            r.read_line(&mut line).unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["kind"] == "daily_counts" {
                r2 = Some(r);
                break;
            }
            assert!(line.contains("already connected"), "{line}");
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut r2 = r2.expect("monitor slot never freed");
        // Every queued event arrives, in order — none was acked unseen.
        let mut got = Vec::new();
        while got.len() < queued {
            line.clear();
            let n = r2.read_line(&mut line).unwrap();
            assert!(n > 0, "monitor closed after {} events", got.len());
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["kind"] == "daily_counts" {
                continue;
            }
            got.push(v["path"].as_str().unwrap().to_string());
        }
        for (i, path) in got.iter().enumerate() {
            assert_eq!(path, &format!("/burst-{i}"));
        }
        q.disconnect();
    }

    #[test]
    fn monitor_receives_daily_then_final() {
        use std::io::BufReader;
        static NOW: AtomicU64 = AtomicU64::new(0);
        fn clk() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        NOW.store(20_000 * DAY + 1000, Ordering::SeqCst);
        let q = Arc::new(EventQueue::with_clock(100, clk));
        let mut e = ev("/wp-admin");
        e.kind = EventKind::LoginSucceeded;
        q.push(e);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _monitor = spawn_monitor(MonitorListener::Tcp(listener), q.clone(), None).unwrap();
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["kind"], "daily_counts");
        assert_eq!(v["final"], false);
        assert_eq!(v["counts"]["login_succeeded"], 1);
        // Then the queued event itself.
        line.clear();
        r.read_line(&mut line).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["kind"], "login_succeeded");
        // Jump the clock past midnight: the finished day's line arrives.
        NOW.store(20_001 * DAY + 10, Ordering::SeqCst);
        line.clear();
        r.read_line(&mut line).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["kind"], "daily_counts");
        assert_eq!(v["final"], true);
        assert_eq!(v["counts"]["login_succeeded"], 1);
        q.disconnect();
    }

    // ---- pass-phrase-protected monitor ----
    const PHRASE: &str = "correct horse battery 42!";

    /// A monitor with pass phrase auth (short timeouts for tests);
    /// returns (addr, monitor) — the monitor must stay bound or dropping
    /// it signals the threads to stop.
    fn auth_monitor(
        q: Arc<EventQueue>,
        timeout: Duration,
        fail_delay: Duration,
    ) -> (SocketAddr, Monitor) {
        let mut auth =
            MonitorAuth::from_phrase(PHRASE, Arc::new(tokio::sync::Mutex::new(()))).unwrap();
        auth.timeout = timeout;
        auth.fail_delay = fail_delay;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let monitor =
            spawn_monitor(MonitorListener::Tcp(listener), q, Some(Arc::new(auth))).unwrap();
        (addr, monitor)
    }

    /// A monitor client: first reads the `auth_required` line, then sends
    /// `phrase` if given. Returns the stream and a line reader.
    fn auth_client(
        addr: SocketAddr,
        phrase: Option<&str>,
    ) -> (TcpStream, std::io::BufReader<TcpStream>) {
        use std::io::BufReader;
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "{\"kind\":\"auth_required\"}");
        if let Some(p) = phrase {
            use std::io::Write;
            (&s).write_all(format!("{p}\n").as_bytes()).unwrap();
        }
        (s, r)
    }

    /// The next JSON line an auth'd client reads, or None on close/timeout.
    fn next_line(r: &mut std::io::BufReader<TcpStream>) -> Option<serde_json::Value> {
        let mut line = String::new();
        match r.read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => serde_json::from_str(&line).ok(),
        }
    }

    #[test]
    fn silent_client_gets_only_auth_required() {
        let q = Arc::new(EventQueue::new(10));
        let (addr, _monitor) = auth_monitor(
            q.clone(),
            Duration::from_millis(300),
            Duration::from_millis(50),
        );
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut r = std::io::BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "{\"kind\":\"auth_required\"}");
        // After the timeout the failure line arrives and the conn closes;
        // daily_counts is never sent.
        line.clear();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("authentication failed"), "{line}");
        line.clear();
        assert_eq!(r.read_line(&mut line).unwrap(), 0);
    }

    #[test]
    fn wrong_phrase_is_counted_and_closed() {
        let q = Arc::new(EventQueue::new(10));
        let (addr, _monitor) =
            auth_monitor(q.clone(), Duration::from_secs(5), Duration::from_millis(50));
        let (_s, mut r) = auth_client(addr, Some("not the phrase 123?"));
        let v = next_line(&mut r).unwrap();
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("authentication failed"),
            "{v}"
        );
        assert!(next_line(&mut r).is_none(), "connection not closed");
        // A later authenticated client sees the failed attempt counted.
        let (_s2, mut r2) = auth_client(addr, Some(PHRASE));
        let v = next_line(&mut r2).unwrap();
        assert_eq!(v["kind"], "daily_counts");
        assert_eq!(v["counts"]["monitor_auth_failed"], 1);
    }

    /// Finding 1 regression: a refused client's socket must reach EOF
    /// promptly without another client connecting to re-trigger the
    /// reaper — before the exit guard, the registered stream clone could
    /// outlive the refusal and hold the socket open until the next accept.
    #[test]
    fn rejected_client_gets_eof_without_next_client() {
        let q = Arc::new(EventQueue::new(10));
        let mut auth =
            MonitorAuth::from_phrase(PHRASE, Arc::new(tokio::sync::Mutex::new(()))).unwrap();
        auth.timeout = Duration::from_secs(5);
        auth.fail_delay = Duration::from_millis(1);
        // Every wrong phrase spends a budget slot with no refunds.
        auth.max_failures = 10_000;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _monitor = spawn_monitor(
            MonitorListener::Tcp(listener),
            q.clone(),
            Some(Arc::new(auth)),
        )
        .unwrap();
        for i in 0..20 {
            let (s, mut r) = auth_client(addr, Some("not the phrase 123?"));
            // A read timeout stands in for "hangs forever": EOF must come
            // from the server close, not from a second client connecting.
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert!(line.contains("authentication failed"), "{line}");
            line.clear();
            assert_eq!(
                r.read_line(&mut line).unwrap(),
                0,
                "iteration {i}: no EOF after the refusal"
            );
        }
    }

    /// Finding 9 regression: shutdown wakes an idle monitor's pending
    /// wait instead of polling out the idle check, and never writes a
    /// heartbeat to a socket that is already being closed.
    #[test]
    fn idle_monitor_shutdown_is_prompt() {
        let q = Arc::new(EventQueue::new(10));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let monitor = spawn_monitor(MonitorListener::Tcp(listener), q.clone(), None).unwrap();
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut r = std::io::BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["kind"],
            "daily_counts"
        );
        let t = Instant::now();
        monitor.shutdown();
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "shutdown took {:?} with an idle monitor attached",
            t.elapsed()
        );
        // The client sees EOF and never a heartbeat written mid-shutdown.
        loop {
            line.clear();
            let n = r.read_line(&mut line).unwrap();
            assert!(!line.contains("heartbeat"), "{line}");
            if n == 0 {
                break;
            }
        }
    }

    #[test]
    fn right_phrase_gets_daily_then_events() {
        let q = Arc::new(EventQueue::new(10));
        q.push(ev("/x"));
        let (addr, _monitor) =
            auth_monitor(q.clone(), Duration::from_secs(5), Duration::from_millis(50));
        let (_s, mut r) = auth_client(addr, Some(PHRASE));
        assert_eq!(next_line(&mut r).unwrap()["kind"], "daily_counts");
        assert_eq!(next_line(&mut r).unwrap()["kind"], "login_page");
        q.disconnect();
    }

    #[test]
    fn stalled_reader_does_not_delay_shutdown() {
        use std::os::fd::AsRawFd;
        let q = Arc::new(EventQueue::new(100_000));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let monitor = spawn_monitor(MonitorListener::Tcp(listener), q.clone(), None).unwrap();
        let s = TcpStream::connect(addr).unwrap();
        // Shrink the client's receive buffer, then never read: the
        // server-side write stalls on a full socket quickly.
        let sz: libc::c_int = 4096;
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &sz as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        // Fill the socket buffers: while the writer flows, acks keep the
        // retained queue's oldest event near the newest pushed seq; once
        // it stalls, the queue saturates at its byte cap and the lag
        // between them grows past it — the stall signal, no fixed sleep.
        let mut pushed = 0u64;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            for _ in 0..500 {
                q.push(ev(&"/".repeat(1000)));
                pushed += 1;
            }
            let (batch, _) = q.pending(Duration::ZERO);
            let front = batch.first().map(|e| e.seq).unwrap_or(0);
            if pushed - front > 3000 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "writer never stalled (lag {} after {pushed} pushes)",
                pushed - front
            );
        }
        let t = std::time::Instant::now();
        monitor.shutdown();
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "shutdown took {:?} — a stalled reader should not hold it",
            t.elapsed()
        );
        drop(s);
    }

    #[test]
    fn pending_client_does_not_hold_the_slot() {
        let q = Arc::new(EventQueue::new(10));
        let (addr, _monitor) = auth_monitor(
            q.clone(),
            Duration::from_secs(30),
            Duration::from_millis(50),
        );
        // An unauthenticated client stays parked in the auth step — its
        // auth_required line proves the pending slot was counted (the
        // counter increments before the client thread starts)...
        let (_parked, _r) = auth_client(addr, None);
        // ...while an authenticated one still gets the stream.
        let (_s, mut r) = auth_client(addr, Some(PHRASE));
        assert_eq!(next_line(&mut r).unwrap()["kind"], "daily_counts");
        q.disconnect();
    }

    #[test]
    fn too_many_pending_connections_rejected() {
        let q = Arc::new(EventQueue::new(10));
        let (addr, _monitor) = auth_monitor(
            q.clone(),
            Duration::from_secs(30),
            Duration::from_millis(50),
        );
        // Each auth_client read the auth_required line, so every parked
        // connection is already counted pending when this loop ends.
        let mut parked = Vec::new();
        for _ in 0..MONITOR_MAX_PENDING_AUTH {
            parked.push(auth_client(addr, None));
        }
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut r = std::io::BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("too many pending"), "{line}");
        drop(parked);
        q.disconnect();
    }

    /// An in-memory stream for read_auth_line tests.
    struct FakeStream(std::io::Cursor<Vec<u8>>);

    impl Read for FakeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for FakeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl MonitorStream for FakeStream {
        fn take_error(&self) -> io::Result<Option<io::Error>> {
            Ok(None)
        }
        fn set_nonblocking(&self, _: bool) -> io::Result<()> {
            Ok(())
        }
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
        fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
        fn try_clone(&self) -> io::Result<Box<dyn MonitorStream>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no clone"))
        }
        fn shutdown(&self, _: std::net::Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    fn auth_line(data: &[u8]) -> Option<Vec<u8>> {
        let mut s = FakeStream(std::io::Cursor::new(data.to_vec()));
        read_auth_line(
            &mut s,
            Instant::now() + Duration::from_secs(5),
            &AtomicBool::new(false),
        )
        .map(|l| l.to_vec())
    }

    /// The line cap is MONITOR_MAX_AUTH_LINE bytes excluding the
    /// terminator (LF or CRLF).
    #[test]
    fn auth_line_cap() {
        let n = MONITOR_MAX_AUTH_LINE;
        let x = |len: usize, end: &str| {
            let mut v = vec![b'x'; len];
            v.extend_from_slice(end.as_bytes());
            v
        };
        assert_eq!(auth_line(&x(n, "\n")).unwrap().len(), n);
        assert_eq!(auth_line(&x(n, "\r\n")).unwrap().len(), n);
        assert_eq!(auth_line(&x(n, "")), None, "EOF without newline fails");
        assert_eq!(auth_line(&x(n + 1, "\n")), None);
        assert_eq!(auth_line(&x(n + 1, "\r\n")), None);
        assert_eq!(auth_line(&x(n, "\rX\n")), None);
        // Non-UTF-8 is returned by the reader and rejected at the phrase step.
        let mut bad = vec![0xff; 10];
        bad.push(b'\n');
        assert_eq!(auth_line(&bad).unwrap(), [0xff; 10]);
        // Past-deadline start fails.
        let mut s = FakeStream(std::io::Cursor::new(b"x\n".to_vec()));
        assert!(read_auth_line(&mut s, Instant::now(), &AtomicBool::new(false)).is_none());
    }

    /// A second client that passes the pass-phrase step is still refused
    /// the single monitor slot.
    #[test]
    fn second_auth_monitor_gets_busy() {
        let q = Arc::new(EventQueue::new(10));
        let (addr, _monitor) =
            auth_monitor(q.clone(), Duration::from_secs(30), Duration::from_millis(1));
        let (_s1, mut r1) = auth_client(addr, Some(PHRASE));
        assert_eq!(next_line(&mut r1).unwrap()["kind"], "daily_counts");
        let (_s2, mut r2) = auth_client(addr, Some(PHRASE));
        assert!(
            next_line(&mut r2).unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("already connected")
        );
    }

    /// A non-UTF-8 line is a failed attempt: the client gets the failure
    /// message and monitor_auth_failed is counted.
    #[test]
    fn non_utf8_phrase_fails_and_counts() {
        let q = Arc::new(EventQueue::new(10));
        let (addr, _monitor) =
            auth_monitor(q.clone(), Duration::from_secs(5), Duration::from_millis(10));
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = std::io::BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "{\"kind\":\"auth_required\"}");
        s.write_all(&[0xff, 0xfe, b'\n']).unwrap();
        let v = next_line(&mut r).unwrap();
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("authentication failed")
        );
        assert_eq!(q.today_counts().monitor_auth_failed, 1);
    }

    /// A spent failure budget refuses even the right phrase without
    /// running Argon2 (proven by holding the shared hash slot).
    #[test]
    fn failure_budget_throttles() {
        let q = Arc::new(EventQueue::new(10));
        let mut auth =
            MonitorAuth::from_phrase(PHRASE, Arc::new(tokio::sync::Mutex::new(()))).unwrap();
        auth.timeout = Duration::from_secs(5);
        auth.fail_delay = Duration::from_millis(10);
        auth.max_failures = 2;
        let slot = auth.hash_slot.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _monitor =
            spawn_monitor(MonitorListener::Tcp(listener), q, Some(Arc::new(auth))).unwrap();
        for _ in 0..2 {
            let (_s, mut r) = auth_client(addr, Some("not the phrase 123?"));
            let v = next_line(&mut r).unwrap();
            assert!(
                v["error"]
                    .as_str()
                    .unwrap()
                    .contains("authentication failed"),
                "{v}"
            );
        }
        // If verify ran it would block on the held slot; the refusal must
        // arrive anyway.
        let _held = slot.blocking_lock();
        let (_s, mut r) = auth_client(addr, Some(PHRASE));
        let v = next_line(&mut r).unwrap();
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("too many failed monitor logins"),
            "{v}"
        );
    }

    // ---- lifecycle ----

    /// shutdown() stops and joins the accept and client threads even with
    /// a connected monitor, within seconds.
    #[test]
    fn shutdown_joins_all_threads() {
        let q = Arc::new(EventQueue::new(10));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let monitor = spawn_monitor(MonitorListener::Tcp(listener), q, None).unwrap();
        // A connected, streaming client and a never-answer pending one.
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut r = std::io::BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["kind"] == "daily_counts"
        );
        let start = Instant::now();
        monitor.shutdown();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "shutdown took {:?}",
            start.elapsed()
        );
        // The client thread was joined: the connection is closed.
        line.clear();
        assert_eq!(r.read_line(&mut line).unwrap(), 0);
    }

    /// Dropping the Monitor signals the threads; an explicit shutdown
    /// afterwards is not possible, but the accept thread still exits.
    #[test]
    fn drop_signals_shutdown() {
        let q = Arc::new(EventQueue::new(10));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let monitor = spawn_monitor(MonitorListener::Tcp(listener), q, None).unwrap();
        let health = monitor.health();
        assert!(!health.is_finished());
        assert!(TcpStream::connect(addr).is_ok());
        drop(monitor);
        for _ in 0..100 {
            if health.is_finished() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("accept thread still running 2s after drop");
    }

    /// A finished client thread is reaped by the accept loop rather than
    /// accumulating until process exit.
    #[test]
    fn finished_clients_are_reaped() {
        let q = Arc::new(EventQueue::new(10));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let monitor = spawn_monitor(MonitorListener::Tcp(listener), q, None).unwrap();
        // Connect and close several clients; their threads finish and are
        // reaped while the accept loop keeps running.
        for _ in 0..5 {
            let s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut r = std::io::BufReader::new(s);
            let mut line = String::new();
            // Each one is turned away or served then closed; either way
            // the thread finishes quickly once the stream drops.
            let _ = r.read_line(&mut line);
        }
        // No assertion on internals — the regression is that this neither
        // deadlocks nor panics, and shutdown still joins cleanly.
        monitor.shutdown();
    }
}
