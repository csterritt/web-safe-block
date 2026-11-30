/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! Per-day counters of security-relevant events, kept in memory only.

use std::collections::VecDeque;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use super::EventKind;

/// Per-day counters of security-relevant events, serialized in this order.
#[derive(Default, Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Counts {
    pub(crate) login_succeeded: u64,
    pub(crate) login_failed: u64,
    /// Unauthenticated requests (login page shown) for a path other than `/`
    /// outside `/__wsb/` — probes looking for the app.
    pub(crate) unauth_non_root: u64,
    pub(crate) rate_limited: u64,
    pub(crate) login_throttled: u64,
    pub(crate) login_busy: u64,
    pub(crate) forbidden: u64,
    pub(crate) reserved: u64,
    pub(crate) other: u64,
    pub(crate) login_error: u64,
    pub(crate) logout_error: u64,
    /// Failed monitor pass phrase attempts.
    pub(crate) monitor_auth_failed: u64,
    /// Events evicted from the queue while no monitor was connected.
    pub(crate) dropped_unseen: u64,
}

/// One retained day's counters, as sent to the monitor.
#[derive(Debug, Serialize)]
pub(crate) struct DayReport {
    kind: &'static str,
    /// `YYYY-MM-DD`.
    day: String,
    /// RFC 3339 of max(day start, process start): a restart mid-day is
    /// visible because `since` is later than midnight.
    since: String,
    /// True for days that have fully ended.
    r#final: bool,
    pub(crate) counts: Counts,
}

/// In-memory counters for the last 7 UTC days. Pure and clock-free: every
/// method takes `now` as unix seconds.
#[derive(Default)]
pub(super) struct DailyCounts {
    /// Process start as unix secs (from the queue's clock).
    started: u64,
    /// (UTC day number, counts), consecutive days, at most 7.
    pub(super) days: VecDeque<(u64, Counts)>,
}

pub(super) const RETAINED_DAYS: usize = 7;

impl DailyCounts {
    pub(super) fn new(started: u64) -> Self {
        DailyCounts {
            started,
            days: VecDeque::new(),
        }
    }

    /// Append zero-filled entries for every day after the last one up to
    /// today, then trim to the newest 7. A forward clock jump never adds
    /// more than 7 days (older entries fall below the retention floor and
    /// are trimmed, so `days` stays consecutive); a step backward before
    /// any event seeds at the earlier of the start day and today. If the
    /// clock went backward while days are already present, nothing is
    /// added — records keep landing in the newest entry until real time
    /// catches up.
    pub(super) fn roll(&mut self, now: u64) {
        let today = now / 86_400;
        let oldest = today.saturating_sub(RETAINED_DAYS as u64 - 1);
        let mut next = match self.days.back() {
            Some((d, _)) => d + 1,
            None => (self.started / 86_400).min(today),
        }
        .max(oldest);
        while next <= today {
            self.days.push_back((next, Counts::default()));
            next += 1;
        }
        while self.days.len() > RETAINED_DAYS {
            self.days.pop_front();
        }
    }

    pub(super) fn record(&mut self, now: u64, kind: EventKind, path: &str) {
        self.roll(now);
        let Some((_, c)) = self.days.back_mut() else {
            return;
        };
        match kind {
            EventKind::LoginSucceeded => c.login_succeeded += 1,
            EventKind::LoginFailed => c.login_failed += 1,
            EventKind::LoginPage => {
                // The recorded path is the bare path plus a possible '?'
                // marker; "/?" is still the root.
                let p = path.strip_suffix('?').unwrap_or(path);
                if p != "/" && !crate::util::is_reserved_path(p) {
                    c.unauth_non_root += 1;
                }
            }
            EventKind::RateLimited => c.rate_limited += 1,
            EventKind::LoginThrottled => c.login_throttled += 1,
            EventKind::LoginBusy => c.login_busy += 1,
            EventKind::Forbidden => c.forbidden += 1,
            EventKind::Reserved => c.reserved += 1,
            EventKind::Other => c.other += 1,
            EventKind::LoginError => c.login_error += 1,
            EventKind::LogoutError => c.logout_error += 1,
            _ => {}
        }
    }

    pub(super) fn monitor_auth_failed(&mut self, now: u64) {
        self.roll(now);
        if let Some((_, c)) = self.days.back_mut() {
            c.monitor_auth_failed += 1;
        }
    }

    pub(super) fn drop_unseen(&mut self, now: u64, n: u64) {
        self.roll(now);
        if let Some((_, c)) = self.days.back_mut() {
            c.dropped_unseen += n;
        }
    }

    pub(super) fn report_for(&self, day: u64, counts: &Counts, today: u64) -> DayReport {
        let day_start = day.saturating_mul(86_400);
        // A day seeded before the start day by a backward clock step gets
        // its own midnight as `since`, not a time in its future.
        let since = if day == self.started / 86_400 {
            self.started
        } else {
            day_start
        };
        DayReport {
            kind: "daily_counts",
            day: rfc3339(UNIX_EPOCH + Duration::from_secs(day_start))[..10].to_string(),
            since: rfc3339(UNIX_EPOCH + Duration::from_secs(since)),
            r#final: day < today,
            counts: counts.clone(),
        }
    }

    /// All retained days, oldest first.
    pub(super) fn report(&mut self, now: u64) -> Vec<DayReport> {
        self.roll(now);
        let today = now / 86_400;
        self.days
            .iter()
            .map(|(d, c)| self.report_for(*d, c, today))
            .collect()
    }

    /// The report for a specific past day, if still retained.
    pub(super) fn finished(&mut self, day: u64, now: u64) -> Option<DayReport> {
        self.roll(now);
        let today = now / 86_400;
        if day >= today {
            return None;
        }
        self.days
            .iter()
            .find(|(d, _)| *d == day)
            .map(|(d, c)| self.report_for(*d, c, today))
    }
}

/// Format as `YYYY-MM-DDTHH:MM:SSZ` (UTC).
pub(super) fn rfc3339(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Civil-from-days, H. Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    #[test]
    fn rfc3339_cases() {
        let at = |s| rfc3339(UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(at(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    #[test]
    fn daily_counts_each_kind() {
        let t0 = 20_000 * DAY + 3600;
        let mut d = DailyCounts::new(t0);
        for kind in [
            EventKind::LoginSucceeded,
            EventKind::LoginFailed,
            EventKind::RateLimited,
            EventKind::LoginThrottled,
            EventKind::LoginBusy,
            EventKind::Forbidden,
            EventKind::Reserved,
            EventKind::Other,
            EventKind::LoginError,
            EventKind::LogoutError,
        ] {
            d.record(t0, kind, "/x");
        }
        let c = &d.days.back().unwrap().1;
        assert_eq!(c.login_succeeded, 1);
        assert_eq!(c.login_failed, 1);
        assert_eq!(c.rate_limited, 1);
        assert_eq!(c.login_throttled, 1);
        assert_eq!(c.login_busy, 1);
        assert_eq!(c.forbidden, 1);
        assert_eq!(c.reserved, 1);
        assert_eq!(c.other, 1);
        assert_eq!(c.login_error, 1);
        assert_eq!(c.logout_error, 1);
    }

    #[test]
    fn daily_counts_unauth_non_root() {
        let t0 = 20_000 * DAY + 3600;
        let mut d = DailyCounts::new(t0);
        for path in ["/wp-admin", "/a?b"] {
            d.record(t0, EventKind::LoginPage, path);
        }
        for path in ["/", "/?", "/__wsb/login", "/__WSB/x", "/%5f%5Fwsb/x"] {
            d.record(t0, EventKind::LoginPage, path);
        }
        assert_eq!(d.days.back().unwrap().1.unauth_non_root, 2);
    }

    #[test]
    fn daily_counts_ignores_uncounted_kinds() {
        let t0 = 20_000 * DAY + 3600;
        let mut d = DailyCounts::new(t0);
        for kind in [
            EventKind::Proxied,
            EventKind::Logout,
            EventKind::LogoutPage,
            EventKind::Upgrade,
            EventKind::Robots,
        ] {
            d.record(t0, kind, "/x");
        }
        d.record(t0, EventKind::LoginPage, "/");
        assert_eq!(d.days.back().unwrap().1, Counts::default());
    }

    #[test]
    fn daily_counts_rolls_at_midnight() {
        let t0 = 20_000 * DAY + 3600;
        let mut d = DailyCounts::new(t0);
        d.record(20_001 * DAY - 1, EventKind::LoginSucceeded, "/x");
        d.record(20_001 * DAY, EventKind::LoginSucceeded, "/x");
        let reports = d.report(20_001 * DAY + 60);
        assert_eq!(reports.len(), 2);
        assert!(reports[0].r#final);
        assert!(!reports[1].r#final);
        assert_eq!(reports[0].counts.login_succeeded, 1);
        assert_eq!(reports[1].counts.login_succeeded, 1);
        assert_eq!(
            d.finished(20_000, 20_001 * DAY + 60)
                .unwrap()
                .counts
                .login_succeeded,
            1
        );
        assert!(d.finished(20_001, 20_001 * DAY + 60).is_none());
    }

    #[test]
    fn daily_counts_gap_days_zero_filled() {
        let t0 = 20_000 * DAY + 3600;
        let mut d = DailyCounts::new(t0);
        d.record(t0, EventKind::Forbidden, "/x");
        d.record(20_005 * DAY, EventKind::Forbidden, "/x");
        let reports = d.report(20_005 * DAY + 60);
        assert_eq!(reports.len(), 6);
        for r in &reports[1..5] {
            assert_eq!(r.counts, Counts::default());
        }
        assert_eq!(reports[5].counts.forbidden, 1);
        assert!(reports[..5].iter().all(|r| r.r#final));
    }

    #[test]
    fn daily_counts_trims_to_seven() {
        let t0 = 20_000 * DAY + 3600;
        let mut d = DailyCounts::new(t0);
        d.record(t0, EventKind::LoginSucceeded, "/x");
        d.record(20_010 * DAY, EventKind::LoginSucceeded, "/x");
        let reports = d.report(20_010 * DAY + 60);
        assert_eq!(reports.len(), 7);
        assert_eq!(reports[0].day, "2024-10-08");
        assert_eq!(reports[6].counts.login_succeeded, 1);
    }

    #[test]
    fn daily_counts_since_is_start_then_midnight() {
        let t0 = 20_000 * DAY + 3600;
        let mut d = DailyCounts::new(t0);
        d.record(t0, EventKind::Other, "/x");
        let reports = d.report(20_001 * DAY + 60);
        assert!(
            reports[0].since.ends_with("T01:00:00Z"),
            "{}",
            reports[0].since
        );
        assert!(
            reports[1].since.ends_with("T00:00:00Z"),
            "{}",
            reports[1].since
        );
    }

    #[test]
    fn day_report_json_shape() {
        let t0 = 20_000 * DAY + 3600;
        let mut d = DailyCounts::new(t0);
        d.record(t0, EventKind::LoginSucceeded, "/x");
        d.record(20_001 * DAY, EventKind::LoginFailed, "/x");
        let reports = d.report(20_001 * DAY + 60);
        let s = serde_json::to_string(&reports[0]).unwrap();
        assert_eq!(
            s,
            "{\"kind\":\"daily_counts\",\"day\":\"2024-10-04\",\"since\":\"2024-10-04T01:00:00Z\",\"final\":true,\"counts\":{\"login_succeeded\":1,\"login_failed\":0,\"unauth_non_root\":0,\"rate_limited\":0,\"login_throttled\":0,\"login_busy\":0,\"forbidden\":0,\"reserved\":0,\"other\":0,\"login_error\":0,\"logout_error\":0,\"monitor_auth_failed\":0,\"dropped_unseen\":0}}"
        );
    }

    #[test]
    fn daily_counts_forward_jump_from_epoch() {
        let mut d = DailyCounts::new(0);
        d.record(20_000 * DAY + 5, EventKind::LoginFailed, "/x");
        assert_eq!(d.days.len(), RETAINED_DAYS);
        for (i, (day, c)) in d.days.iter().enumerate() {
            assert_eq!(*day, 19_994 + i as u64);
            if i == RETAINED_DAYS - 1 {
                continue;
            }
            assert_eq!(*c, Counts::default(), "day {day}");
        }
        assert_eq!(d.days.back().unwrap().1.login_failed, 1);
    }

    #[test]
    fn daily_counts_huge_forward_jump() {
        let mut d = DailyCounts::new(5 * DAY);
        d.record(5 * DAY, EventKind::LoginSucceeded, "/x");
        d.record(1_000_000_000_000 * DAY, EventKind::LoginSucceeded, "/x");
        assert_eq!(d.days.len(), RETAINED_DAYS);
        for (i, (day, _)) in d.days.iter().enumerate() {
            assert_eq!(
                *day,
                1_000_000_000_000 - RETAINED_DAYS as u64 + 1 + i as u64
            );
        }
        assert_eq!(d.days.back().unwrap().1.login_succeeded, 1);
    }

    #[test]
    fn daily_counts_backward_step_before_first_event() {
        let mut d = DailyCounts::new(100 * DAY + 50);
        d.record(99 * DAY + 5, EventKind::LoginFailed, "/x");
        d.drop_unseen(99 * DAY + 6, 1);
        let reports = d.report(99 * DAY + 10);
        assert_eq!(reports.len(), 1);
        let r = &reports[0];
        assert_eq!(
            r.day,
            rfc3339(UNIX_EPOCH + Duration::from_secs(99 * DAY))[..10]
        );
        // `since` is day 99's midnight, not the (later) process start.
        assert_eq!(r.since, rfc3339(UNIX_EPOCH + Duration::from_secs(99 * DAY)));
        assert!(!r.r#final);
        assert_eq!(r.counts.login_failed, 1);
        assert_eq!(r.counts.dropped_unseen, 1);
    }
}
