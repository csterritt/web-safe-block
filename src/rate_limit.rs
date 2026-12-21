/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Bounded per-client login failure tracking for the login endpoint.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub(crate) const RATE_LIMIT_MAX_FAILURES: usize = 10;
pub(crate) const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Under one lock: prune the key's stale timestamps and report whether it
/// may make another attempt (fewer than RATE_LIMIT_MAX_FAILURES recorded
/// in the window). Nothing is inserted or evicted.
pub(crate) fn attempt_allowed(failures: &mut HashMap<String, Vec<Instant>>, key: &str) -> bool {
    let now = Instant::now();
    if let Some(v) = failures.get_mut(key) {
        v.retain(|t| now.duration_since(*t) < RATE_LIMIT_WINDOW);
        if v.is_empty() {
            failures.remove(key);
        }
    }
    !failures
        .get(key)
        .is_some_and(|v| v.len() >= RATE_LIMIT_MAX_FAILURES)
}

/// Under one lock: prune the key's stale timestamps, insert this attempt
/// and return its instant, or None when the key raced to
/// RATE_LIMIT_MAX_FAILURES since `attempt_allowed` checked.
pub(crate) fn reserve_attempt(
    failures: &mut HashMap<String, Vec<Instant>>,
    max_keys: usize,
    key: &str,
) -> Option<Instant> {
    let now = Instant::now();
    if let Some(v) = failures.get_mut(key) {
        v.retain(|t| now.duration_since(*t) < RATE_LIMIT_WINDOW);
        if v.is_empty() {
            failures.remove(key);
        }
    }
    if failures
        .get(key)
        .is_some_and(|v| v.len() >= RATE_LIMIT_MAX_FAILURES)
    {
        return None;
    }
    if !failures.contains_key(key) && failures.len() >= max_keys {
        failures.retain(|_, v| {
            v.retain(|t| now.duration_since(*t) < RATE_LIMIT_WINDOW);
            !v.is_empty()
        });
        if failures.len() >= max_keys
            && let Some(victim) = failures
                .iter()
                .min_by(|(_, v1), (_, v2)| (v1.len(), v1.last()).cmp(&(v2.len(), v2.last())))
                .map(|(k, _)| k.clone())
        {
            failures.remove(&victim);
        }
    }
    let v = failures.entry(key.to_string()).or_default();
    v.push(now);
    Some(now)
}

/// Undo a reserved attempt that turned out not to be a login failure
/// (removes the exact instant `t`, searching from the back).
pub(crate) fn refund_attempt(failures: &mut HashMap<String, Vec<Instant>>, key: &str, t: Instant) {
    if let Some(v) = failures.get_mut(key)
        && let Some(i) = v.iter().rposition(|e| *e == t)
    {
        v.remove(i);
        if v.is_empty() {
            failures.remove(key);
        }
    }
}

/// How a global-budget reservation ended, including which side of the
/// exhausted/recovered boundary it crossed, so the caller can log the
/// transition once.
pub(crate) enum GlobalReserve {
    /// Reserved; the budget was and stays under the cap.
    Reserved(Instant),
    /// Refused; the budget was already exhausted.
    Refused,
    /// Refused; this call is the one that pushed it over the cap.
    NewlyExhausted,
    /// Reserved; the first success after an exhausted stretch.
    Recovered(Instant),
}

/// A single failure budget shared by every client: `max` failures inside
/// `window` across all keys, so forging client IPs cannot multiply the
/// total number of guesses per day. Reservations that turn out not to be
/// failures (busy, db error, success) are refunded by their exact instant.
#[derive(Default)]
pub(crate) struct GlobalBudget {
    entries: VecDeque<Instant>,
    /// Latched while reserves keep being refused so transitions log once.
    exhausted: bool,
}

impl GlobalBudget {
    /// Reserve a slot at `Instant::now()` — sampled here, under the
    /// caller's lock, so reservations stay in monotonic order in the
    /// deque no matter which contender locked first.
    pub(crate) fn reserve_now(&mut self, max: usize, window: Duration) -> GlobalReserve {
        self.reserve(Instant::now(), max, window)
    }

    /// Prune entries older than `window`, then reserve a slot for `now` or
    /// refuse when `max` are already held.
    pub(crate) fn reserve(&mut self, now: Instant, max: usize, window: Duration) -> GlobalReserve {
        while self
            .entries
            .front()
            .is_some_and(|t| now.duration_since(*t) >= window)
        {
            self.entries.pop_front();
        }
        if self.entries.len() >= max {
            return if self.exhausted {
                GlobalReserve::Refused
            } else {
                self.exhausted = true;
                GlobalReserve::NewlyExhausted
            };
        }
        self.entries.push_back(now);
        if self.exhausted {
            self.exhausted = false;
            GlobalReserve::Recovered(now)
        } else {
            GlobalReserve::Reserved(now)
        }
    }

    /// Remove the exact reservation `t` (searching from the back — like
    /// `refund_attempt`, the newest matching entry wins).
    pub(crate) fn refund(&mut self, t: Instant) {
        if let Some(i) = self.entries.iter().rposition(|e| *e == t) {
            self.entries.remove(i);
        }
    }

    /// Number of reservations currently held.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_caps() {
        let max_keys = 3;
        let mut failures = HashMap::new();
        for i in 0..RATE_LIMIT_MAX_FAILURES {
            assert!(reserve_attempt(&mut failures, max_keys, "a").is_some());
            let _ = i;
        }
        assert!(!attempt_allowed(&mut failures, "a"));
        assert!(reserve_attempt(&mut failures, max_keys, "a").is_none());
        assert_eq!(failures["a"].len(), RATE_LIMIT_MAX_FAILURES);

        // New keys evict the key whose most recent failure is oldest.
        let mut failures = HashMap::new();
        assert!(reserve_attempt(&mut failures, max_keys, "old").is_some());
        std::thread::sleep(Duration::from_millis(2));
        for k in ["b", "c"] {
            assert!(reserve_attempt(&mut failures, max_keys, k).is_some());
        }
        assert_eq!(failures.len(), 3);
        assert!(reserve_attempt(&mut failures, max_keys, "new").is_some());
        assert_eq!(failures.len(), 3);
        assert!(!failures.contains_key("old"), "{failures:?}");

        // Refund removes the exact instant and the key when empty.
        let t = reserve_attempt(&mut failures, max_keys, "gone").unwrap();
        let other = reserve_attempt(&mut failures, max_keys, "gone").unwrap();
        refund_attempt(&mut failures, "gone", t);
        assert_eq!(failures["gone"].len(), 1);
        refund_attempt(&mut failures, "gone", other);
        assert!(!failures.contains_key("gone"));
    }

    #[test]
    fn eviction_prefers_fewest_timestamps() {
        let max_keys = 3;
        let mut failures = HashMap::new();
        // A throttled key keeps its budget: it is never the eviction victim.
        for _ in 0..RATE_LIMIT_MAX_FAILURES {
            assert!(reserve_attempt(&mut failures, max_keys, "throttled").is_some());
        }
        assert!(!attempt_allowed(&mut failures, "throttled"));
        assert!(reserve_attempt(&mut failures, max_keys, "throttled").is_none());
        assert!(reserve_attempt(&mut failures, max_keys, "one-a").is_some());
        std::thread::sleep(Duration::from_millis(2));
        assert!(reserve_attempt(&mut failures, max_keys, "one-b").is_some());
        assert!(reserve_attempt(&mut failures, max_keys, "new").is_some());
        assert!(failures.contains_key("throttled"), "{failures:?}");
        assert!(
            !failures.contains_key("one-a"),
            "oldest 1-failure key evicted"
        );
        assert!(failures.contains_key("one-b"));
    }

    #[test]
    fn global_budget() {
        let w = Duration::from_secs(60);
        let t0 = Instant::now();
        let mut g = GlobalBudget::default();
        // Up to max reserves.
        let mut ts = Vec::new();
        for i in 0..3 {
            match g.reserve(t0 + Duration::from_secs(i), 3, w) {
                GlobalReserve::Reserved(t) => ts.push(t),
                _ => panic!("reserve {i} refused"),
            }
        }
        // The next reserve is refused; the exhaustion transition is
        // reported once, further refusals are plain.
        assert!(matches!(
            g.reserve(t0 + Duration::from_secs(3), 3, w),
            GlobalReserve::NewlyExhausted
        ));
        assert!(matches!(
            g.reserve(t0 + Duration::from_secs(4), 3, w),
            GlobalReserve::Refused
        ));
        // Refunding the middle entry (not the newest) frees a slot, and the
        // recovery transition is reported once.
        g.refund(ts[1]);
        assert!(matches!(
            g.reserve(t0 + Duration::from_secs(5), 3, w),
            GlobalReserve::Recovered(_)
        ));
        // And hitting the cap again reports a fresh exhaustion.
        assert!(matches!(
            g.reserve(t0 + Duration::from_secs(6), 3, w),
            GlobalReserve::NewlyExhausted
        ));
        // Entries older than the window stop counting.
        let mut g = GlobalBudget::default();
        g.reserve(t0, 1, w);
        assert!(matches!(
            g.reserve(t0 + w, 1, w),
            GlobalReserve::Reserved(_)
        ));
        // refund removes the entry equal to t — searching from the back,
        // so an equal earlier instant stays.
        let mut g = GlobalBudget::default();
        g.reserve(t0, 3, w);
        g.reserve(t0, 3, w);
        g.refund(t0);
        assert_eq!(g.entries.len(), 1);
        g.refund(t0 + Duration::from_secs(1)); // no such entry: no-op
        assert_eq!(g.entries.len(), 1);
    }
}
