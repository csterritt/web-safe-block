/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! The `/__wsb/` session endpoints: login, logout page, and logout.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Extension;
use axum::extract::{ConnectInfo, Form, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::app::{EventSlot, with_outcome};
use crate::edge_auth::EdgeTrust;
use crate::monitor::EventKind;
use crate::rate_limit::{
    GlobalBudget, GlobalReserve, attempt_allowed, refund_attempt, reserve_attempt,
};
use crate::sessions::{
    Session, evictions, hash_token, minted_token_hashes, new_token, unix_micros, valid_session,
};
use crate::state::AppState;
use crate::users::StoredSession;
use crate::util::{
    LOGOUT_PATH, LockExt, LogThrottle, clear_cookie_header, cross_site, html_response, log_err,
    log_out, login_page, message_para, page_shell, plain_response, rate_limit_key, sanitize_next,
    session_cookie_header, session_cookie_name,
};

pub(crate) fn forbidden() -> Response {
    with_outcome(
        plain_response(StatusCode::FORBIDDEN, "Forbidden"),
        EventKind::Forbidden,
        None,
    )
}

/// A bookmark or refresh of the login URL bounces to the front page,
/// which answers with the login form until the visitor is authenticated.
pub(crate) async fn login_redirect() -> Response {
    let mut resp = (StatusCode::SEE_OTHER, ()).into_response();
    let h = resp.headers_mut();
    h.insert(header::LOCATION, HeaderValue::from_static("/"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    with_outcome(resp, EventKind::LoginPage, None)
}

#[derive(Deserialize)]
pub(crate) struct LoginForm {
    #[serde(default)]
    user: String,
    phrase: String,
    #[serde(default)]
    next: String,
}

static LOOKUP_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(10));
static SESSION_SAVE_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(10));
static SESSION_DELETE_FAILED: LogThrottle = LogThrottle::new(Duration::from_secs(10));

/// The per-IP and global failure reservations a login holds; dropping it
/// refunds both unless `keep()` marked the attempt a real failure.
struct Reservation {
    failures: Arc<Mutex<HashMap<String, Vec<std::time::Instant>>>>,
    global: Arc<Mutex<GlobalBudget>>,
    key: String,
    ip_t: Option<std::time::Instant>,
    global_t: Option<std::time::Instant>,
}

impl Reservation {
    /// The attempt was a real login failure: keep both ledger entries.
    fn keep(&mut self) {
        self.ip_t = None;
        self.global_t = None;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(t) = self.ip_t.take() {
            refund_attempt(&mut self.failures.lock_or_recover(), &self.key, t);
        }
        if let Some(t) = self.global_t.take() {
            self.global.lock_or_recover().refund(t);
        }
    }
}

pub(crate) async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    slot: Option<Extension<EventSlot>>,
    edge: Option<Extension<EdgeTrust>>,
    headers: HeaderMap,
    Form(mut form): Form<LoginForm>,
) -> Response {
    // Taken up front so every early return (and any cancellation) wipes it.
    let phrase = Zeroizing::new(std::mem::take(&mut form.phrase));
    let slot = slot.map(|Extension(s)| s).unwrap_or_default();
    let next = sanitize_next(&form.next);
    // The route layer rejects cross-site POSTs before the body is read;
    // this stays as a backstop.
    if cross_site(&headers, state.config.cookie_secure) {
        return forbidden();
    }
    let edge_trusted = edge.map(|Extension(e)| e.trusted).unwrap_or(false);
    let key = rate_limit_key(&headers, Some(peer), edge_trusted);
    // Per-IP check first: a key at its cap gets a 429 before anything
    // else is touched (no insert, no eviction, no global spend).
    if !attempt_allowed(&mut state.failures.lock_or_recover(), &key) {
        return with_outcome(
            html_response(
                StatusCode::TOO_MANY_REQUESTS,
                login_page(
                    &state.config.front_page_message,
                    Some("Too many attempts, try again later."),
                    &next,
                ),
            ),
            EventKind::RateLimited,
            None,
        );
    }
    // Bound how many logins queue for the Argon2 slot; extras get a 503.
    // Checked before the failure ledgers are touched so a 503 flood never
    // spends a global slot or inserts/evicts a per-IP entry.
    let waiter = match state.login_waiters.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return with_outcome(
                html_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    login_page(
                        &state.config.front_page_message,
                        Some("Server busy, try again shortly."),
                        &next,
                    ),
                ),
                EventKind::LoginBusy,
                None,
            );
        }
    };
    // The global budget caps total failures across all clients, so forged
    // CF-Connecting-IP values cannot multiply the daily guess count. It is
    // reserved before the per-IP entry so a refused attempt never inserts
    // or evicts anything in `failures`.
    let global_t = match state.global_failures.lock_or_recover().reserve(
        std::time::Instant::now(),
        state.config.limits.max_global_failures,
        state.config.limits.global_failure_window,
    ) {
        GlobalReserve::Reserved(t) => t,
        GlobalReserve::Recovered(t) => {
            log_err("web-safe-block: global login failure budget recovered");
            t
        }
        refused => {
            if matches!(refused, GlobalReserve::NewlyExhausted) {
                log_err(&format!(
                    "web-safe-block: warning: global login failure budget exhausted ({} failures in {}s); new logins are refused until it recovers",
                    state.config.limits.max_global_failures,
                    state.config.limits.global_failure_window.as_secs()
                ));
            }
            return with_outcome(
                html_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    login_page(
                        &state.config.front_page_message,
                        Some("Too many attempts, try again later."),
                        &next,
                    ),
                ),
                EventKind::LoginThrottled,
                None,
            );
        }
    };
    // The key raced to its cap since `attempt_allowed` ran: refund the
    // global slot and answer the same 429.
    let Some(ip_t) = reserve_attempt(
        &mut state.failures.lock_or_recover(),
        state.config.limits.max_failure_keys,
        &key,
    ) else {
        state.global_failures.lock_or_recover().refund(global_t);
        return with_outcome(
            html_response(
                StatusCode::TOO_MANY_REQUESTS,
                login_page(
                    &state.config.front_page_message,
                    Some("Too many attempts, try again later."),
                    &next,
                ),
            ),
            EventKind::RateLimited,
            None,
        );
    };
    // From here both ledger entries refund on drop unless the attempt is
    // confirmed a real failure.
    let reservation = Reservation {
        failures: state.failures.clone(),
        global: state.global_failures.clone(),
        key,
        ip_t: Some(ip_t),
        global_t: Some(global_t),
    };
    // Keep the event unpushed while hashing runs: a client that disconnects
    // mid-hash still gets its failure recorded and counted.
    let hold = slot.hold();
    // Serialize Argon2 hashing (one ~12 MiB run at a time) but run it on the
    // blocking pool so Tokio workers stay free. The owned guards move into
    // the closure: dropping this future must not release them early.
    let looked_up = {
        let hash = state.config.hash_slot.clone().lock_owned().await;
        let users = state.config.users.clone();
        let user_name = std::mem::take(&mut form.user);
        tokio::task::spawn_blocking(move || {
            let _held = (hash, waiter);
            let mut reservation = reservation;
            let result = users.lookup(&user_name, &phrase);
            // A wrong phrase is a real failure: keep the ledger entries and
            // decide the event here, inside the guarded blocking section.
            match &result {
                Ok(None) => {
                    reservation.keep();
                    if let Some(p) = hold.as_ref() {
                        p.set(
                            EventKind::LoginFailed,
                            StatusCode::UNAUTHORIZED.as_u16(),
                            None,
                        );
                    }
                }
                Err(e) => {
                    LOOKUP_FAILED.log(&format!("web-safe-block: user lookup failed: {e}"));
                    if let Some(p) = hold.as_ref() {
                        p.set(
                            EventKind::LoginError,
                            StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                            None,
                        );
                    }
                }
                Ok(Some(_)) => {}
            }
            (result, reservation, hold)
        })
        .await
    };
    match looked_up {
        Err(e) => {
            LOOKUP_FAILED.log(&format!("web-safe-block: user lookup failed: {e}"));
            login_error(&state.config.front_page_message, &next)
        }
        // A lookup error already logged and set its event in the closure.
        Ok((Err(_), _, _)) => login_error(&state.config.front_page_message, &next),
        Ok((Ok(None), _, _)) => {
            // The event is already decided; cancelling this sleep still
            // reports the failure (status 401) when the event is pushed.
            tokio::time::sleep(state.config.fail_delay).await;
            with_outcome(
                html_response(
                    StatusCode::UNAUTHORIZED,
                    login_page(
                        &state.config.front_page_message,
                        Some("Incorrect user name or phrase."),
                        &next,
                    ),
                ),
                EventKind::LoginFailed,
                None,
            )
        }
        Ok((Ok(Some(user)), reservation, hold)) => {
            let token = new_token();
            // A library caller can pass any ttl; an unrepresentable expiry
            // is a 500, not a panic — and not a login failure.
            let Some(expires) = SystemTime::now().checked_add(state.config.session_ttl) else {
                return login_error(&state.config.front_page_message, &next);
            };
            // Serialize the session write: memory and the database must never
            // disagree about which sessions exist, and `created` stamps must
            // be unique and increasing. The owned guard moves into the
            // closure so a cancelled request cannot release it mid-write.
            let writes = state.session_writes.clone().lock_owned().await;
            let st = state.clone();
            let user_name = user.clone();
            let cookie_string = hash_token(&token);
            let saved = tokio::task::spawn_blocking(move || {
                let mut last_created = writes;
                let created = unix_micros().max(last_created.saturating_add(1));
                *last_created = created;
                let stored = StoredSession {
                    cookie_string: cookie_string.clone(),
                    user_name: user_name.clone(),
                    expires,
                    created,
                };
                // Plan the evictions first; the map is mutated only once the
                // rows are durably written, so a failed save evicts nothing.
                let removed = evictions(
                    &st.sessions.lock_or_recover(),
                    &st.config.limits,
                    &user_name,
                );
                match st.config.users.save_session(&stored, &removed) {
                    Ok(()) => {
                        let mut sessions = st.sessions.lock_or_recover();
                        for k in &removed {
                            sessions.remove(k);
                        }
                        sessions.insert(
                            cookie_string,
                            Session {
                                expires,
                                user: user_name.clone(),
                                created,
                            },
                        );
                        log_out(&format!("web-safe-block: user '{user_name}' logged in"));
                        // The session is durable: the success event is
                        // decided here, inside the guarded write.
                        if let Some(p) = hold.as_ref() {
                            p.set(
                                EventKind::LoginSucceeded,
                                StatusCode::SEE_OTHER.as_u16(),
                                Some(user_name.clone()),
                            );
                        }
                        // A success undoes only its own reserved attempt;
                        // earlier failures keep counting.
                        drop(reservation);
                        Ok(())
                    }
                    Err(e) => {
                        SESSION_SAVE_FAILED
                            .log(&format!("web-safe-block: session save failed: {e}"));
                        if let Some(p) = hold.as_ref() {
                            p.set(
                                EventKind::LoginError,
                                StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                                None,
                            );
                        }
                        Err(e)
                    }
                }
            })
            .await;
            if !matches!(saved, Ok(Ok(()))) {
                if let Err(e) = &saved {
                    SESSION_SAVE_FAILED.log(&format!("web-safe-block: session save failed: {e}"));
                }
                return login_error(&state.config.front_page_message, &next);
            }
            let mut resp = (StatusCode::SEE_OTHER, ()).into_response();
            let h = resp.headers_mut();
            h.insert(
                header::LOCATION,
                HeaderValue::from_str(&next).unwrap_or(HeaderValue::from_static("/")),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&session_cookie_header(
                    &token,
                    state.config.session_ttl,
                    state.config.cookie_secure,
                ))
                .unwrap(),
            );
            with_outcome(resp, EventKind::LoginSucceeded, Some(user))
        }
    }
}

/// The 500 page for a database error mid-login.
fn login_error(front: &str, next: &str) -> Response {
    with_outcome(
        html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            login_page(front, Some("Server error, try again later."), next),
        ),
        EventKind::LoginError,
        None,
    )
}

fn logout_form_html(message: Option<&str>) -> String {
    let msg = message_para(message);
    page_shell(
        "Log out",
        &format!(
            "{msg}<form method=\"post\" action=\"{LOGOUT_PATH}\">\n<button type=\"submit\">Log out</button>\n</form>\n"
        ),
    )
}

/// Log-out form; GETting it changes nothing.
pub(crate) async fn logout_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = valid_session(&state, &headers);
    with_outcome(
        html_response(StatusCode::OK, logout_form_html(None)),
        EventKind::LogoutPage,
        user,
    )
}

/// Acknowledge log-out only once the session is durably revoked in users.db.
/// On failure the cookie and the in-memory session are kept.
pub(crate) async fn logout(
    State(state): State<AppState>,
    slot: Option<Extension<EventSlot>>,
    headers: HeaderMap,
) -> Response {
    // The route layer rejects cross-site POSTs on headers alone; this
    // stays as a backstop.
    if cross_site(&headers, state.config.cookie_secure) {
        return forbidden();
    }
    let slot = slot.map(|Extension(s)| s).unwrap_or_default();
    let done = |user: Option<String>| {
        let mut resp = (StatusCode::SEE_OTHER, ()).into_response();
        let h = resp.headers_mut();
        h.insert(header::LOCATION, HeaderValue::from_static("/"));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(
            header::SET_COOKIE,
            HeaderValue::from_str(&clear_cookie_header(state.config.cookie_secure)).unwrap(),
        );
        with_outcome(resp, EventKind::Logout, user)
    };
    // Every session cookie offered is revoked — a path-scoped sibling
    // cookie may shadow the real one. Only values that could be minted
    // tokens are hashed; with none there is nothing to delete.
    let hashes = minted_token_hashes(&headers, session_cookie_name(state.config.cookie_secure));
    if hashes.is_empty() {
        return done(None);
    }
    // Every live session is in the map before its cookie is ever sent, so
    // a syntactically valid token that is not there can never be a live
    // session: answer without taking session_writes or hitting the db.
    // Expired entries count as absent — the same rule valid_session
    // uses — and are dropped from the map lazily (no database write:
    // the purger and load_sessions already skip their rows).
    {
        let mut sessions = state.sessions.lock_or_recover();
        let now = SystemTime::now();
        let live = hashes.iter().any(|h| match sessions.get(h) {
            Some(s) if s.expires > now => true,
            Some(_) => {
                sessions.remove(h);
                false
            }
            None => false,
        });
        if !live {
            return done(None);
        }
    }
    // The owned guard moves into the closure so a cancelled request cannot
    // release it while the delete is still running.
    let writes = state.session_writes.clone().lock_owned().await;
    let hold = slot.hold();
    let st = state.clone();
    let gone = tokio::task::spawn_blocking(move || {
        let _writes = writes;
        // Only hashes the map actually holds can be live sessions; unknown
        // values need no database write at all. Expired entries count as
        // absent and are removed lazily, exactly as in the precheck.
        let (present, user) = {
            let mut sessions = st.sessions.lock_or_recover();
            let now = SystemTime::now();
            let present: Vec<String> = hashes
                .iter()
                .filter(|h| match sessions.get(*h) {
                    Some(s) if s.expires > now => true,
                    Some(_) => {
                        sessions.remove(*h);
                        false
                    }
                    None => false,
                })
                .cloned()
                .collect();
            let user = present
                .first()
                .and_then(|h| sessions.get(h))
                .map(|s| s.user.clone());
            (present, user)
        };
        if present.is_empty() {
            return (false, user, Ok(()));
        }
        match st.config.users.delete_sessions(&present) {
            Ok(()) => {
                let mut sessions = st.sessions.lock_or_recover();
                for h in &present {
                    sessions.remove(h);
                }
                // The delete is durable: the outcome is decided here,
                // inside the guarded write, so a cancelled request still
                // reports a real log-out.
                if let Some(p) = hold.as_ref() {
                    p.set(
                        EventKind::Logout,
                        StatusCode::SEE_OTHER.as_u16(),
                        user.clone(),
                    );
                }
                (true, user, Ok(()))
            }
            Err(e) => {
                SESSION_DELETE_FAILED.log(&format!("web-safe-block: session delete failed: {e}"));
                if let Some(p) = hold.as_ref() {
                    p.set(
                        EventKind::LogoutError,
                        StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                        user.clone(),
                    );
                }
                (true, user, Err(e))
            }
        }
    })
    .await;
    match gone {
        Ok((false, _, _)) => done(None),
        Ok((true, user, Ok(()))) => done(user),
        result => {
            if let Err(e) = &result {
                SESSION_DELETE_FAILED.log(&format!("web-safe-block: session delete failed: {e}"));
            }
            let user = result.ok().and_then(|(_, u, _)| u);
            with_outcome(
                html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    logout_form_html(Some("Log out failed, try again.")),
                ),
                EventKind::LogoutError,
                user,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::monitor::{EventQueue, Outcome};
    use crate::test_support::state_with_alice;

    #[test]
    fn root_page_is_prebuilt() {
        let (_dir, state) = state_with_alice(Duration::ZERO);
        let expected = login_page("Site Description Here", None, "/");
        assert_eq!(&state.root_page[..], expected.as_bytes());
    }

    #[test]
    fn logout_form_uses_shared_shell() {
        let page = logout_form_html(Some("<b>oops</b>"));
        assert!(
            page.starts_with("<!DOCTYPE html>\n<html>\n<head>"),
            "{page}"
        );
        assert!(page.contains("<title>Log out</title>"), "{page}");
        assert!(
            page.contains("<p>&lt;b&gt;oops&lt;/b&gt;</p>\n<form"),
            "{page}"
        );
        assert!(page.contains("action=\"/__wsb/logout\""), "{page}");
        assert!(page.ends_with("</body>\n</html>\n"), "{page}");
    }

    /// Cancelling a login mid-hash must not release the hash slot early:
    /// the owned guard lives in the blocking closure.
    ///
    /// Current-thread runtime: when `try_lock` first fails, the login future
    /// is suspended at `spawn_blocking(..).await` — the guard is already
    /// inside the detached blocking closure, so aborting cannot drop it.
    #[tokio::test]
    async fn hash_slot_survives_request_cancellation() {
        let (_dir, state) = state_with_alice(Duration::ZERO);
        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        for _ in 0..10 {
            let st = state.clone();
            let task = tokio::spawn(login(
                State(st),
                ConnectInfo(peer),
                None,
                None,
                HeaderMap::from_iter([(
                    header::HeaderName::from_static("sec-fetch-site"),
                    HeaderValue::from_static("same-origin"),
                )]),
                Form(LoginForm {
                    user: "alice".into(),
                    phrase: "Correct-Horse-Battery-42".into(),
                    next: String::new(),
                }),
            ));
            // Poll tightly until the Argon2 hash is actually in progress.
            while state.config.hash_slot.try_lock().is_ok() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "login never held the hash slot"
                );
                tokio::task::yield_now().await;
            }
            task.abort();
            let Err(e) = task.await else {
                continue; // login finished before the abort landed; retry
            };
            assert!(e.is_cancelled());
            if state.config.hash_slot.try_lock().is_ok() {
                // Either the slot was released early (the bug this tests
                // for) or the hash finished in the abort window; retry.
                continue;
            }
            // Held after the abort: the guard outlives the cancelled
            // future. It must be released once the blocking hash exits.
            for _ in 0..1000 {
                if state.config.hash_slot.try_lock().is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("hash slot never released");
        }
        panic!("hash slot was released early on every attempt");
    }

    use crate::app::{EventSlot, PendingEvent};
    use crate::monitor::Event;

    fn same_origin() -> HeaderMap {
        HeaderMap::from_iter([(
            header::HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("same-origin"),
        )])
    }

    fn form(user: &str, phrase: &str) -> Form<LoginForm> {
        Form(LoginForm {
            user: user.into(),
            phrase: phrase.into(),
            next: String::new(),
        })
    }

    /// A live PendingEvent whose EventSlot is handed to `login`; dropping
    /// the Arc stands in for record_event's Arc drop on cancellation.
    fn pending_slot(events: &Arc<EventQueue>) -> (EventSlot, Arc<PendingEvent>) {
        let p = Arc::new(PendingEvent {
            events: events.clone(),
            ev: Mutex::new(Some(Event {
                seq: 0,
                time: String::new(),
                kind: EventKind::Other,
                status: 499,
                ip: "127.0.0.1".into(),
                method: "POST".into(),
                path: "/__wsb/login".into(),
                user: None,
                user_agent: None,
                truncated: false,
            })),
        });
        (EventSlot(Arc::downgrade(&p)), p)
    }

    /// A wrong-phrase login cancelled during the fail-delay sleep still
    /// records and counts the failure: the lookup closure decided the
    /// outcome and kept the ledgers before the delay began.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_fail_delay_still_records_failure() {
        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let (_dir, state) = state_with_alice(Duration::from_secs(30));
        let events = state.events.clone();
        let (slot, pending) = pending_slot(&events);
        let st = state.clone();
        let task = tokio::spawn(login(
            State(st),
            ConnectInfo(peer),
            Some(Extension(slot)),
            None,
            same_origin(),
            form("alice", "wrong phrase"),
        ));
        // Poll until the blocking lookup set the provisional outcome.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while pending.ev.lock().unwrap().as_ref().unwrap().kind != EventKind::LoginFailed {
            assert!(std::time::Instant::now() < deadline, "no provisional");
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(pending); // record_event's Arc dropping on cancellation
        let (batch, _) = events.pending(Duration::ZERO);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].kind, EventKind::LoginFailed);
        assert_eq!(batch[0].status, 401);
        assert_eq!(events.today_counts().login_failed, 1);
        // Both ledgers kept the failure.
        assert_eq!(state.failures.lock().unwrap()["127.0.0.1"].len(), 1);
        assert_eq!(state.global_failures.lock().unwrap().len(), 1);
    }

    /// A login cancelled while queued for the hash slot made no guess:
    /// the Reservation drops and refunds both ledgers, and the event is
    /// the provisional client-closed one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_before_lookup_refunds() {
        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let (_dir, state) = state_with_alice(Duration::ZERO);
        let events = state.events.clone();
        // Hold the hash slot so the login future suspends there.
        let _hash = state.config.hash_slot.clone().lock_owned().await;
        let (slot, pending) = pending_slot(&events);
        let st = state.clone();
        let task = tokio::spawn(login(
            State(st),
            ConnectInfo(peer),
            Some(Extension(slot)),
            None,
            same_origin(),
            form("alice", "wrong phrase"),
        ));
        // Wait until the future has reserved both ledgers — it is then
        // certainly parked on the held hash slot.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            {
                let ip = state.failures.lock().unwrap();
                let global = state.global_failures.lock().unwrap();
                if ip.get("127.0.0.1").is_some_and(|v| v.len() == 1) && global.len() == 1 {
                    break;
                }
            }
            assert!(std::time::Instant::now() < deadline, "never reserved");
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(pending);
        let (batch, _) = events.pending(Duration::ZERO);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].kind, EventKind::Other);
        assert_eq!(batch[0].status, 499);
        assert!(state.failures.lock().unwrap().is_empty());
        assert_eq!(state.global_failures.lock().unwrap().len(), 0);
    }

    /// A successful login cancelled while the session save runs on the
    /// blocking pool still completes the write: a session exists, both
    /// ledgers were refunded, and the event reports login_succeeded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // Holding `sessions_guard` across awaits is the point: it pins the
    // detached save closure mid-write.
    #[allow(clippy::await_holding_lock)]
    async fn cancelled_during_save_still_completes() {
        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let (_dir, state) = state_with_alice(Duration::ZERO);
        let events = state.events.clone();
        let (slot, pending) = pending_slot(&events);
        let st = state.clone();
        // Pin the save closure mid-write: it holds session_writes and is
        // parked on the sessions map lock we take here.
        let sessions_guard = state.sessions.lock().unwrap();
        let task = tokio::spawn(login(
            State(st),
            ConnectInfo(peer),
            Some(Extension(slot)),
            None,
            same_origin(),
            form("alice", "Correct-Horse-Battery-42"),
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        // Wait until session_writes is held. try_lock().is_err() alone is
        // not enough: it also fails in the window where the permit was
        // granted and the task woken but not yet re-polled, and aborting
        // there drops the future before spawn_blocking — `hold` then
        // pushes a provisional 499 event and the assertions below fail
        // loudly. A blocked std-Mutex waiter (the closure parked on the
        // sessions lock we hold) is not directly observable, so the short
        // settle lets the woken poll run its synchronous acquire→spawn
        // segment and the closure reach the sessions lock. If the sleep
        // were ever too short, the test fails (wrong event kind or none)
        // rather than passing wrongly.
        while state.session_writes.try_lock().is_ok() {
            assert!(std::time::Instant::now() < deadline, "save never ran");
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        task.abort();
        let _ = task.await;
        drop(pending);
        // Releasing the sessions lock lets the closure finish; its hold
        // drop pushes the event.
        drop(sessions_guard);
        while events.today_counts().login_succeeded == 0 {
            assert!(std::time::Instant::now() < deadline, "event never pushed");
            tokio::task::yield_now().await;
        }
        assert_eq!(state.sessions.lock().unwrap().len(), 1);
        assert!(state.failures.lock().unwrap().is_empty());
        assert_eq!(state.global_failures.lock().unwrap().len(), 0);
        let (batch, _) = events.pending(Duration::ZERO);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].kind, EventKind::LoginSucceeded);
        assert_eq!(batch[0].status, 303);
        assert_eq!(batch[0].user.as_deref(), Some("alice"));
    }

    /// Globally throttled attempts never reach reserve_attempt: a spray of
    /// new keys cannot evict real failure entries.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn global_throttle_never_touches_failures() {
        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let (_dir, state) = state_with_alice(Duration::ZERO);
        // One known entry in the per-IP ledger.
        let old_t = reserve_attempt(
            &mut state.failures.lock().unwrap(),
            state.config.limits.max_failure_keys,
            "203.0.113.1",
        )
        .unwrap();
        // Spend the whole global budget.
        for _ in 0..state.config.limits.max_global_failures {
            match state.global_failures.lock().unwrap().reserve(
                std::time::Instant::now(),
                state.config.limits.max_global_failures,
                state.config.limits.global_failure_window,
            ) {
                GlobalReserve::Reserved(_) | GlobalReserve::Recovered(_) => {}
                _ => panic!("budget spent early"),
            }
        }
        // New keys spraying in are all refused at the global check.
        for n in 0..20 {
            let mut headers = same_origin();
            headers.insert(
                header::HeaderName::from_static("cf-connecting-ip"),
                HeaderValue::from_str(&format!("203.0.113.{n}")).unwrap(),
            );
            let resp = login(
                State(state.clone()),
                ConnectInfo(peer),
                None,
                None,
                headers,
                form("alice", "wrong"),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        }
        let failures = state.failures.lock().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures["203.0.113.1"], [old_t]);
    }

    /// A 503 LoginBusy is refused before either failure ledger is
    /// touched: a waiter flood cannot spend the global budget or
    /// insert/evict per-IP entries.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn login_busy_never_touches_failures() {
        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let (_dir, state) = state_with_alice(Duration::ZERO);
        // Hold every waiter permit.
        let mut permits = Vec::new();
        while let Ok(p) = state.login_waiters.clone().try_acquire_owned() {
            permits.push(p);
        }
        assert!(!permits.is_empty());
        for _ in 0..5 {
            let resp = login(
                State(state.clone()),
                ConnectInfo(peer),
                None,
                None,
                same_origin(),
                form("alice", "wrong"),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        assert!(state.failures.lock().unwrap().is_empty());
        assert_eq!(state.global_failures.lock().unwrap().len(), 0);
    }

    /// A library caller can pass any session_ttl; an unrepresentable
    /// expiry is a 500 (LoginError), never a panic and never a counted
    /// failure — the Reservation drops and refunds both ledgers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unrepresentable_session_expiry_is_a_500() {
        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let (_dir, mut state) = state_with_alice(Duration::ZERO);
        Arc::make_mut(&mut state.config).session_ttl = Duration::MAX;
        let resp = login(
            State(state.clone()),
            ConnectInfo(peer),
            None,
            None,
            same_origin(),
            form("alice", "Correct-Horse-Battery-42"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(state.failures.lock().unwrap().is_empty());
        assert_eq!(state.global_failures.lock().unwrap().len(), 0);
    }

    /// A logout with no usable session cookie answers immediately without
    /// taking session_writes or hitting the database.
    #[tokio::test]
    async fn logout_without_token_does_not_block() {
        let (_dir, state) = state_with_alice(Duration::ZERO);
        let _held = state.session_writes.clone().lock_owned().await;
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            logout(State(state.clone()), None, same_origin()),
        )
        .await
        .expect("logout blocked on session_writes");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        // Garbage that cannot be a minted token is just as fast.
        let mut headers = same_origin();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("wsb_session=not-a-token"),
        );
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            logout(State(state.clone()), None, headers),
        )
        .await
        .expect("logout blocked on session_writes");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        // A syntactically valid token that is not a live session is just
        // as fast: it never waits on session_writes.
        let mut headers = same_origin();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("wsb_session={}", "0".repeat(64))).unwrap(),
        );
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            logout(State(state.clone()), None, headers),
        )
        .await
        .expect("logout blocked on session_writes");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    }

    /// A login cancelled while parked on session_writes never saved a
    /// session and reports the provisional client-closed event, not
    /// login_succeeded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_before_save_reports_no_success() {
        let peer: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let (_dir, state) = state_with_alice(Duration::ZERO);
        let events = state.events.clone();
        // Hold the session-write mutex so the login future suspends there.
        let _writes = state.session_writes.clone().lock_owned().await;
        let (slot, pending) = pending_slot(&events);
        let st = state.clone();
        let task = tokio::spawn(login(
            State(st),
            ConnectInfo(peer),
            Some(Extension(slot)),
            None,
            same_origin(),
            form("alice", "Correct-Horse-Battery-42"),
        ));
        // Wait until the lookup finished (hash slot released); the future
        // is then parked on the held session_writes mutex — its parked
        // `lock_owned` clone is a fourth strong ref (state, `_writes`'s
        // owned guard, and `st` in the task make three). It can never
        // acquire while `_writes` is held, so 4 means parked.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while state.config.hash_slot.try_lock().is_err() {
            assert!(std::time::Instant::now() < deadline, "lookup never ran");
            tokio::task::yield_now().await;
        }
        while Arc::strong_count(&state.session_writes) < 4 {
            assert!(std::time::Instant::now() < deadline, "never parked");
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(pending);
        let (batch, _) = events.pending(Duration::ZERO);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].kind, EventKind::Other);
        assert_eq!(batch[0].status, 499);
        assert!(state.sessions.lock().unwrap().is_empty());
        assert_eq!(events.today_counts().login_succeeded, 0);
    }

    /// A logout cancelled mid-delete still reports the durable outcome:
    /// the delete closure holds the event's Arc and decides it inside the
    /// guarded write.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn cancelled_during_delete_still_reports_logout() {
        let (_dir, state) = state_with_alice(Duration::ZERO);
        let events = state.events.clone();
        // A real session, in the map and in users.db.
        let token = "f".repeat(64);
        let cookie_string = hash_token(&token);
        state
            .config
            .users
            .save_session(
                &StoredSession {
                    cookie_string: cookie_string.clone(),
                    user_name: "alice".into(),
                    expires: SystemTime::now() + Duration::from_secs(600),
                    created: unix_micros(),
                },
                &[],
            )
            .unwrap();
        state.sessions.lock().unwrap().insert(
            cookie_string,
            Session {
                expires: SystemTime::now() + Duration::from_secs(600),
                user: "alice".into(),
                created: 1,
            },
        );
        let mut headers = same_origin();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("wsb_session={token}")).unwrap(),
        );
        // Hold session_writes so the delete closure cannot start; the
        // logout future runs its sessions pre-check, then parks here.
        let writes = state.session_writes.clone().lock_owned().await;
        let (slot, pending) = pending_slot(&events);
        let st = state.clone();
        let task = tokio::spawn(logout(State(st), Some(Extension(slot)), headers));
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        // Wait until the future is parked on the mutex we hold: its parked
        // `lock_owned` clone is a fourth strong ref (state, `writes`'s
        // owned guard, and `st` in the task make three), and it can never
        // acquire while `writes` is held.
        while Arc::strong_count(&state.session_writes) < 4 {
            assert!(std::time::Instant::now() < deadline, "never parked");
            tokio::task::yield_now().await;
        }
        // The pre-check is done and the future is parked on the mutex we
        // hold, so the sessions map is free: take it to pin the delete
        // closure mid-run once it starts.
        let sessions_guard = loop {
            match state.sessions.try_lock() {
                Ok(g) => break g,
                Err(_) => {
                    assert!(std::time::Instant::now() < deadline, "pre-check held");
                    tokio::task::yield_now().await;
                }
            }
        };
        drop(writes);
        // try_lock().is_err() also covers the window where the permit was
        // granted and the task woken but not yet re-polled; aborting there
        // drops the future before spawn_blocking and `hold` pushes a
        // provisional event, which the assertions below reject loudly. A
        // blocked std-Mutex waiter (the delete closure parked on the
        // sessions lock we hold) is not directly observable, so the short
        // settle lets the woken poll run acquire→spawn and the closure
        // reach the sessions lock; too short a sleep fails, never passes
        // wrongly.
        while state.session_writes.try_lock().is_ok() {
            assert!(std::time::Instant::now() < deadline, "delete never ran");
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        task.abort();
        let _ = task.await;
        drop(pending);
        // Releasing the sessions lock lets the closure finish; its hold
        // drop pushes the event.
        drop(sessions_guard);
        let batch = loop {
            let (batch, _) = events.pending(Duration::ZERO);
            if !batch.is_empty() {
                break batch;
            }
            assert!(std::time::Instant::now() < deadline, "event never pushed");
            tokio::task::yield_now().await;
        };
        assert!(state.sessions.lock().unwrap().is_empty());
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].kind, EventKind::Logout);
        assert_eq!(batch[0].status, 303);
        assert_eq!(batch[0].user.as_deref(), Some("alice"));
    }

    /// A session still in the map but past its expiry counts as absent:
    /// logout reports no user, removes the entry lazily, and issues no
    /// database delete (the row is left for the purger).
    #[tokio::test]
    async fn logout_expired_session_reports_no_user() {
        let (_dir, state) = state_with_alice(Duration::ZERO);
        let events = state.events.clone();
        let token = "e".repeat(64);
        let cookie_string = hash_token(&token);
        state
            .config
            .users
            .save_session(
                &StoredSession {
                    cookie_string: cookie_string.clone(),
                    user_name: "alice".into(),
                    expires: SystemTime::now() - Duration::from_secs(1),
                    created: unix_micros(),
                },
                &[],
            )
            .unwrap();
        state.sessions.lock().unwrap().insert(
            cookie_string.clone(),
            Session {
                expires: SystemTime::now() - Duration::from_secs(1),
                user: "alice".into(),
                created: 1,
            },
        );
        let mut headers = same_origin();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("wsb_session={token}")).unwrap(),
        );
        let (slot, _pending) = pending_slot(&events);
        let resp = logout(State(state.clone()), Some(Extension(slot)), headers).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        // The no-session path reports a logout with no user.
        let outcome = resp.extensions().get::<Outcome>().unwrap();
        assert_eq!(outcome.kind, EventKind::Logout);
        assert_eq!(outcome.user, None);
        // The stale entry was dropped from the map; the expired row was
        // never deleted (load_sessions just filters it out).
        assert!(!state.sessions.lock().unwrap().contains_key(&cookie_string));
        assert!(
            state
                .config
                .users
                .load_sessions(SystemTime::now() - Duration::from_secs(3600))
                .unwrap()
                .iter()
                .any(|s| s.cookie_string == cookie_string),
            "expired row must not have been deleted"
        );
    }
}
