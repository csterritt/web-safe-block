/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! The bounded event queue: overwrite-oldest, with dropped accounting.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::util::{LockExt, rfc3339_secs};

use super::Event;
#[cfg(test)]
use super::daily::Counts;
use super::daily::{DailyCounts, DayReport};

/// Approximate total bytes the queue may retain (counts included, not just
/// event count): oversized oldest events are dropped first.
pub(super) const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Most events handed to the monitor in one write.
pub(super) const MAX_BATCH: usize = 100;

#[derive(Default)]
struct Inner {
    events: VecDeque<Event>,
    /// Approximate retained bytes across `events`.
    bytes: usize,
    next_seq: u64,
    /// Events overwritten while a monitor was connected, not yet reported.
    dropped: u64,
    /// Highest seq handed to the monitor by `pending`; overwriting those is
    /// not a drop since they were already sent.
    sent_up_to: u64,
    /// In-flight events (seq <= sent_up_to) evicted since the last ack; an
    /// ack forgives them, a disconnect moves them to `dropped_unseen`.
    in_flight_evicted: u64,
    monitor_connected: bool,
    daily: DailyCounts,
}

pub(super) fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub struct EventQueue {
    inner: Mutex<Inner>,
    ready: Condvar,
    capacity: usize,
    /// Unix seconds source; replaceable in tests.
    clock: fn() -> u64,
}

impl EventQueue {
    pub fn new(capacity: usize) -> Self {
        Self::build(capacity, unix_secs)
    }

    #[cfg(test)]
    pub(crate) fn with_clock(capacity: usize, clock: fn() -> u64) -> Self {
        Self::build(capacity, clock)
    }

    fn build(capacity: usize, clock: fn() -> u64) -> Self {
        assert!(capacity > 0, "event queue capacity must be at least 1");
        EventQueue {
            inner: Mutex::new(Inner {
                daily: DailyCounts::new(clock()),
                ..Inner::default()
            }),
            ready: Condvar::new(),
            capacity,
            clock,
        }
    }

    /// Add an event, overwriting the oldest unconsumed ones if the queue is
    /// over its count capacity or its total byte budget.
    pub fn push(&self, mut ev: Event) {
        let mut inner = self.inner.lock_or_recover();
        let now = (self.clock)();
        ev.time = rfc3339_secs(now);
        inner.next_seq += 1;
        ev.seq = inner.next_seq;
        inner.daily.record(now, ev.kind, &ev.path);
        inner.events.push_back(ev);
        inner.bytes += event_bytes(inner.events.back().unwrap());
        while !inner.events.is_empty()
            && (inner.events.len() > self.capacity || inner.bytes > MAX_QUEUE_BYTES)
        {
            let old = inner.events.pop_front().unwrap();
            inner.bytes -= event_bytes(&old);
            if inner.monitor_connected {
                if old.seq > inner.sent_up_to {
                    inner.dropped += 1;
                } else {
                    inner.in_flight_evicted += 1;
                }
            } else {
                inner.daily.drop_unseen(now, 1);
            }
        }
        drop(inner);
        self.ready.notify_one();
    }

    /// Wait up to `timeout` for unconsumed events. Returns copies of them (they
    /// stay queued until [`ack`](Self::ack)) and the number of events
    /// overwritten since the reported count was last acknowledged. The count
    /// is *not* cleared here: an unacknowledged notice is never lost to a
    /// failed write.
    pub fn pending(&self, timeout: Duration) -> (Vec<Event>, u64) {
        self.pending_or_stop(timeout, &AtomicBool::new(false))
    }

    /// `pending` that also returns (empty) once `stop` is set: the flag
    /// is checked under the lock in the wait predicate, so a `wake`
    /// after the flag was stored cannot be lost to a recheck race.
    pub(super) fn pending_or_stop(
        &self,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> (Vec<Event>, u64) {
        let inner = self.inner.lock_or_recover();
        let (mut inner, _) = self
            .ready
            .wait_timeout_while(inner, timeout, |i| {
                i.events.is_empty() && i.dropped == 0 && !stop.load(Ordering::SeqCst)
            })
            .unwrap_or_else(|e| e.into_inner());
        // Woken by stop, not by events: nothing will be written, so do
        // not clone a batch nor mark anything sent.
        if stop.load(Ordering::SeqCst) {
            return (Vec::new(), 0);
        }
        let dropped = inner.dropped;
        let batch: Vec<Event> = inner.events.iter().take(MAX_BATCH).cloned().collect();
        if let Some(last) = batch.last() {
            inner.sent_up_to = last.seq;
        }
        (batch, dropped)
    }

    /// Wake every waiter in `pending_or_stop` so it re-checks its stop
    /// flag. The lock is taken first: a waiter that saw the flag clear
    /// under the lock has registered for this notify before it runs.
    pub(super) fn wake(&self) {
        drop(self.inner.lock_or_recover());
        self.ready.notify_all();
    }

    /// Acknowledge what was written to the monitor: remove all events with
    /// `seq <= up_to` and subtract the `dropped` count already reported.
    pub fn ack(&self, up_to: Option<u64>, dropped: u64) {
        let mut inner = self.inner.lock_or_recover();
        if let Some(up_to) = up_to {
            while inner.events.front().is_some_and(|e| e.seq <= up_to) {
                let ev = inner.events.pop_front().unwrap();
                inner.bytes -= event_bytes(&ev);
            }
        }
        inner.dropped = inner.dropped.saturating_sub(dropped);
        // Acked batches were written and confirmed: in-flight evictions
        // up to this point are not losses.
        inner.in_flight_evicted = 0;
    }

    /// The current UTC day number, per this queue's clock.
    pub(super) fn utc_day(&self) -> u64 {
        (self.clock)() / 86_400
    }

    /// One report per retained day, oldest first, plus the current UTC
    /// day — both from the same clock sample under the lock.
    pub(super) fn daily_report(&self) -> (Vec<DayReport>, u64) {
        let mut inner = self.inner.lock_or_recover();
        let now = (self.clock)();
        (inner.daily.report(now), now / 86_400)
    }

    /// The report for a finished day, if still retained.
    pub(super) fn finished_day(&self, day: u64) -> Option<DayReport> {
        let now = (self.clock)();
        self.inner.lock_or_recover().daily.finished(day, now)
    }

    /// Claim the single monitor slot; false if a monitor is already connected.
    pub(super) fn try_connect(&self) -> bool {
        let mut inner = self.inner.lock_or_recover();
        if inner.monitor_connected {
            return false;
        }
        inner.monitor_connected = true;
        inner.dropped = 0;
        inner.in_flight_evicted = 0;
        inner.sent_up_to = 0;
        true
    }

    /// Bump today's `monitor_auth_failed` counter.
    pub(crate) fn monitor_auth_failed(&self) {
        let now = (self.clock)();
        self.inner.lock_or_recover().daily.monitor_auth_failed(now);
    }

    pub(super) fn disconnect(&self) {
        let mut inner = self.inner.lock_or_recover();
        inner.monitor_connected = false;
        // Drops counted but never acknowledged are not lost: they land in
        // today's dropped_unseen so the next monitor can still see them.
        let unseen = inner.dropped + inner.in_flight_evicted;
        if unseen > 0 {
            inner.daily.drop_unseen((self.clock)(), unseen);
            inner.dropped = 0;
            inner.in_flight_evicted = 0;
        }
    }

    /// Today's counters (test accessor).
    #[cfg(test)]
    pub(crate) fn today_counts(&self) -> Counts {
        let now = (self.clock)();
        let mut inner = self.inner.lock_or_recover();
        inner.daily.roll(now);
        inner
            .daily
            .days
            .back()
            .map(|(_, c)| c.clone())
            .unwrap_or_default()
    }
}

/// Rough retained size: string field contents plus a fixed per-event overhead.
pub(super) fn event_bytes(e: &Event) -> usize {
    128 + e.time.len()
        + e.ip.len()
        + e.method.len()
        + e.path.len()
        + e.user.as_deref().map_or(0, str::len)
        + e.user_agent.as_deref().map_or(0, str::len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use crate::monitor::EventKind;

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

    fn seqs(q: &EventQueue) -> Vec<u64> {
        q.pending(Duration::ZERO).0.iter().map(|e| e.seq).collect()
    }

    #[test]
    fn overwrites_oldest_when_full() {
        let q = EventQueue::new(3);
        for i in 0..5 {
            q.push(ev(&format!("/{i}")));
        }
        let (batch, dropped) = q.pending(Duration::ZERO);
        assert_eq!(batch.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 4, 5]);
        assert_eq!(batch[0].path, "/2");
        assert_eq!(dropped, 0, "drops without a monitor are not reported");
    }

    #[test]
    fn reports_drops_while_connected() {
        let q = EventQueue::new(2);
        assert!(q.try_connect());
        for _ in 0..5 {
            q.push(ev("/"));
        }
        let (batch, dropped) = q.pending(Duration::ZERO);
        assert_eq!(dropped, 3);
        // pending does not clear the count: only ack after a write does.
        assert_eq!(q.pending(Duration::ZERO).1, 3);
        q.ack(batch.last().map(|e| e.seq), dropped);
        assert_eq!(q.pending(Duration::ZERO).1, 0);
        // Seqs 4 and 5 were handed out above; overwriting them is not a drop.
        q.push(ev("/"));
        q.push(ev("/"));
        assert_eq!(q.pending(Duration::ZERO).1, 0);
        q.push(ev("/"));
        assert_eq!(q.pending(Duration::ZERO).1, 0);
        // Seq 7 was handed out but seq 8 was not.
        q.push(ev("/"));
        q.push(ev("/"));
        q.push(ev("/"));
        assert_eq!(q.pending(Duration::ZERO).1, 1);
    }

    #[test]
    fn mark_consumed_keeps_newer_events() {
        let q = EventQueue::new(10);
        q.push(ev("/a"));
        q.push(ev("/b"));
        let (batch, _) = q.pending(Duration::ZERO);
        q.push(ev("/c"));
        q.ack(Some(batch.last().unwrap().seq), 0);
        assert_eq!(seqs(&q), [3]);
    }

    #[test]
    fn pending_wakes_on_push() {
        let q = Arc::new(EventQueue::new(10));
        let q2 = q.clone();
        let t = thread::spawn(move || q2.pending(Duration::from_secs(10)).0.len());
        thread::sleep(Duration::from_millis(50));
        q.push(ev("/"));
        assert_eq!(t.join().unwrap(), 1);
    }

    #[test]
    fn single_monitor_slot() {
        let q = EventQueue::new(1);
        assert!(q.try_connect());
        assert!(!q.try_connect());
        q.disconnect();
        assert!(q.try_connect());
    }

    #[test]
    fn evicts_over_byte_budget() {
        let q = EventQueue::new(usize::MAX);
        let big = "x".repeat(1024 * 1024);
        for _ in 0..5 {
            let mut e = ev(&big);
            e.user_agent = Some(big.clone());
            q.push(e);
        }
        // ~2.1 MiB per event: the oldest were evicted to stay under 4 MiB.
        let (batch, _) = q.pending(Duration::ZERO);
        assert_eq!(
            batch.len(),
            1,
            "{:?}",
            batch.iter().map(|e| e.seq).collect::<Vec<_>>()
        );
        assert_eq!(batch[0].seq, 5);
        q.ack(Some(5), 0);
        for i in 0..4 {
            q.push(ev(&format!("/{i}")));
        }
        let (batch, _) = q.pending(Duration::ZERO);
        assert_eq!(batch.len(), 4, "small events are unaffected");
    }

    #[test]
    fn pending_capped_at_max_batch() {
        let q = EventQueue::new(1000);
        for i in 0..250 {
            q.push(ev(&format!("/{i}")));
        }
        let (b1, _) = q.pending(Duration::ZERO);
        assert_eq!(b1.len(), 100);
        assert_eq!(b1[0].seq, 1);
        q.ack(Some(b1.last().unwrap().seq), 0);
        let (b2, _) = q.pending(Duration::ZERO);
        assert_eq!(b2.len(), 100);
        assert_eq!(b2[0].seq, 101);
        q.ack(Some(b2.last().unwrap().seq), 0);
        let (b3, _) = q.pending(Duration::ZERO);
        assert_eq!(b3.len(), 50);
        assert_eq!(b3[0].seq, 201);
    }

    #[test]
    fn event_json_shape() {
        let mut e = ev("/x?y=1");
        e.kind = EventKind::LoginSucceeded;
        e.user = Some("alice".into());
        let v: serde_json::Value = serde_json::to_value(&e).unwrap();
        assert_eq!(v["kind"], "login_succeeded");
        assert_eq!(v["user"], "alice");
        assert_eq!(v["path"], "/x?y=1");
        assert!(v["user_agent"].is_null());
    }

    #[test]
    fn dropped_unseen_counts_only_without_monitor() {
        static NOW: AtomicU64 = AtomicU64::new(0);
        fn clk() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        NOW.store(20_100 * DAY + 60, Ordering::SeqCst);
        let q = EventQueue::with_clock(2, clk);
        for _ in 0..4 {
            q.push(ev("/x"));
        }
        assert_eq!(q.daily_report().0[0].counts.dropped_unseen, 2);
        assert!(q.try_connect());
        for _ in 0..3 {
            q.push(ev("/x"));
        }
        // Queue still holds seqs 3 and 4, so each push evicts one.
        assert_eq!(q.pending(Duration::ZERO).1, 3);
        assert_eq!(q.daily_report().0[0].counts.dropped_unseen, 2);
    }

    /// Drops that were handed to a monitor but never acknowledged (the write
    /// failed or the client went away) land in dropped_unseen on disconnect.
    #[test]
    fn unacked_drops_move_to_dropped_unseen() {
        static NOW: AtomicU64 = AtomicU64::new(0);
        fn clk() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        NOW.store(20_100 * DAY + 60, Ordering::SeqCst);
        let q = EventQueue::with_clock(2, clk);
        assert!(q.try_connect());
        for _ in 0..5 {
            q.push(ev("/x"));
        }
        let (_batch, dropped) = q.pending(Duration::ZERO);
        assert_eq!(dropped, 3);
        q.disconnect();
        assert_eq!(q.daily_report().0[0].counts.dropped_unseen, 3);
        // Acked drops do not move.
        assert!(q.try_connect());
        let (_batch, dropped) = q.pending(Duration::ZERO);
        q.ack(None, dropped);
        q.disconnect();
        assert_eq!(q.daily_report().0[0].counts.dropped_unseen, 3);
    }

    #[test]
    fn push_uses_queue_clock_for_time() {
        static NOW: AtomicU64 = AtomicU64::new(0);
        fn clk() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        NOW.store(20_000 * DAY + 3600, Ordering::SeqCst);
        let q = EventQueue::with_clock(10, clk);
        q.push(ev("/x"));
        assert_eq!(q.pending(Duration::ZERO).0[0].time, "2024-10-04T01:00:00Z");
    }

    /// A clock reading past SystemTime's range must not panic `push`
    /// (which also runs inside PendingEvent::drop during unwinding).
    #[test]
    fn push_survives_extreme_clock() {
        let q = EventQueue::with_clock(10, || u64::MAX);
        q.push(ev("/x"));
        let time = q.pending(Duration::ZERO).0[0].time.clone();
        assert!(time.ends_with('Z'), "{time}");
        let (_, today) = q.daily_report();
        assert_eq!(today, u64::MAX / 86_400);
    }

    #[test]
    fn daily_report_returns_today() {
        static NOW: AtomicU64 = AtomicU64::new(0);
        fn clk() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        NOW.store(20_000 * DAY + 3600, Ordering::SeqCst);
        let q = EventQueue::with_clock(10, clk);
        let (_, today) = q.daily_report();
        assert_eq!(today, 20_000);
    }

    /// Events evicted after `pending` handed them to the monitor but before
    /// any ack count as unseen on disconnect; an ack forgives them.
    #[test]
    fn in_flight_evictions_move_to_dropped_unseen() {
        static NOW: AtomicU64 = AtomicU64::new(0);
        fn clk() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        NOW.store(20_100 * DAY + 60, Ordering::SeqCst);
        let q = EventQueue::with_clock(2, clk);
        assert!(q.try_connect());
        for _ in 0..3 {
            q.push(ev("/x"));
        }
        // Seqs 2 and 3 are in flight; seq 1 was dropped before sending.
        let (_batch, dropped) = q.pending(Duration::ZERO);
        assert_eq!(dropped, 1);
        // Evict the in-flight events.
        q.push(ev("/x"));
        q.push(ev("/x"));
        q.disconnect();
        assert_eq!(q.daily_report().0[0].counts.dropped_unseen, 3);

        // With the batch acked, the evictions are not losses.
        let q = EventQueue::with_clock(2, clk);
        assert!(q.try_connect());
        for _ in 0..3 {
            q.push(ev("/x"));
        }
        let (batch, dropped) = q.pending(Duration::ZERO);
        q.push(ev("/x"));
        q.push(ev("/x"));
        q.ack(batch.last().map(|e| e.seq), dropped);
        q.disconnect();
        assert_eq!(q.daily_report().0[0].counts.dropped_unseen, 0);
        let _ = batch;
    }
}
