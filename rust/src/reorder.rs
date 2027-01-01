//! Small RTP reorder buffer: delivers payloads in sequence order,
//! drops duplicates/late packets, and skips gaps after a timeout or
//! when the window fills up. Mirrors the intent of src/rtp_reorder.c
//! with simpler policy (window 64 packets / 200ms by default).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::rtp::seq_diff;

pub struct ReorderBuffer {
    window: usize,
    timeout: Duration,
    /// Next sequence number to deliver; None before the first packet.
    next: Option<u16>,
    /// Buffered out-of-order payloads keyed by distance from `next`.
    buf: BTreeMap<i32, Arc<[u8]>>,
    /// When the current gap was first observed.
    gap_since: Option<Instant>,
    pub delivered: u64,
    pub dropped_late: u64,
    pub dropped_dup: u64,
    pub skipped_gap: u64,
}

impl ReorderBuffer {
    pub fn new(window: usize, timeout: Duration) -> Self {
        ReorderBuffer {
            window: window.max(1),
            timeout,
            next: None,
            buf: BTreeMap::new(),
            gap_since: None,
            delivered: 0,
            dropped_late: 0,
            dropped_dup: 0,
            skipped_gap: 0,
        }
    }

    /// Push one packet; returns payloads that become deliverable, in order.
    pub fn push(&mut self, seq: u16, payload: Arc<[u8]>) -> Vec<Arc<[u8]>> {
        let next = match self.next {
            Some(n) => n,
            None => {
                // First packet establishes the base sequence and is
                // delivered immediately (low startup latency).
                self.next = Some(seq.wrapping_add(1));
                self.delivered += 1;
                return vec![payload];
            }
        };
        let diff = seq_diff(seq, next);
        if diff < 0 {
            self.dropped_late += 1;
            return Vec::new();
        }
        if diff == 0 {
            self.next = Some(next.wrapping_add(1));
            self.delivered += 1;
            let mut out = vec![payload];
            out.extend(self.drain_contiguous());
            return out;
        }
        // diff > 0: out of order.
        if self.buf.contains_key(&diff) {
            self.dropped_dup += 1;
            return Vec::new();
        }
        if diff as usize >= self.window {
            // Too far ahead: the gap is not going to fill. Skip to the
            // oldest buffered packet (or this one) and continue.
            // NOTE: must not recurse into push() here -- with an empty
            // buffer skip_gap() changes nothing and the same diff would
            // recurse until the stack overflows (seen in the field).
            let mut out = self.skip_gap();
            let next = self.next.unwrap();
            let diff = seq_diff(seq, next);
            if diff < 0 {
                self.dropped_late += 1;
                return out;
            }
            if diff == 0 {
                self.next = Some(next.wrapping_add(1));
                self.delivered += 1;
                out.push(payload);
                out.extend(self.drain_contiguous());
                return out;
            }
            if diff as usize >= self.window {
                // Buffer was empty (or still far behind): resync to
                // this packet and deliver it immediately.
                self.skipped_gap += diff as u64;
                self.next = Some(seq.wrapping_add(1));
                self.delivered += 1;
                self.gap_since = None;
                out.push(payload);
                return out;
            }
            if self.buf.contains_key(&diff) {
                self.dropped_dup += 1;
                return out;
            }
            if self.gap_since.is_none() {
                self.gap_since = Some(Instant::now());
            }
            self.buf.insert(diff, payload);
            return out;
        }
        if self.gap_since.is_none() {
            self.gap_since = Some(Instant::now());
        }
        self.buf.insert(diff, payload);
        Vec::new()
    }

    fn drain_contiguous(&mut self) -> Vec<Arc<[u8]>> {
        let mut out = Vec::new();
        loop {
            // Keys are distances from the *old* next; after advancing,
            // re-key by checking for the packet that is now expected.
            // We store absolute seq in a parallel way: distance 1 from old
            // next == new next. So repeatedly take key==1, then shift keys.
            match self.buf.remove(&1) {
                Some(p) => {
                    self.next = Some(self.next.unwrap().wrapping_add(1));
                    self.delivered += 1;
                    out.push(p);
                    self.shift_keys();
                }
                None => break,
            }
        }
        if self.buf.is_empty() {
            self.gap_since = None;
        }
        out
    }

    fn shift_keys(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let old = std::mem::take(&mut self.buf);
        self.buf = old.into_iter().map(|(k, v)| (k - 1, v)).collect();
    }

    /// Give up on the current gap: jump `next` to the oldest buffered
    /// packet and drain everything contiguous from there.
    pub fn skip_gap(&mut self) -> Vec<Arc<[u8]>> {
        let Some((&first_diff, _)) = self.buf.iter().next() else {
            self.gap_since = None;
            return Vec::new();
        };
        self.skipped_gap += first_diff as u64;
        let next = self.next.unwrap();
        self.next = Some(next.wrapping_add(first_diff as u16));
        // Re-key so the oldest packet is distance 0, then deliver it.
        let old = std::mem::take(&mut self.buf);
        self.buf = old.into_iter().map(|(k, v)| (k - first_diff, v)).collect();
        let mut out = Vec::new();
        if let Some(p) = self.buf.remove(&0) {
            self.next = Some(self.next.unwrap().wrapping_add(1));
            self.delivered += 1;
            out.push(p);
            self.shift_keys();
            out.extend(self.drain_contiguous());
        }
        if self.buf.is_empty() {
            self.gap_since = None;
        } else {
            self.gap_since = Some(Instant::now());
        }
        out
    }

    /// Called periodically; skips the gap if it is older than the timeout.
    pub fn poll_timeout(&mut self) -> Vec<Arc<[u8]>> {
        if let Some(since) = self.gap_since {
            if since.elapsed() >= self.timeout {
                return self.skip_gap();
            }
        }
        Vec::new()
    }

    /// Deliver everything buffered, in order, ignoring gaps (FCC handoff).
    pub fn drain_all(&mut self) -> Vec<Arc<[u8]>> {
        let mut out = Vec::new();
        while !self.buf.is_empty() {
            out.extend(self.skip_gap());
        }
        self.gap_since = None;
        out
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(b: u8) -> Arc<[u8]> {
        Arc::from(vec![b].into_boxed_slice())
    }
    fn bytes(v: Vec<Arc<[u8]>>) -> Vec<u8> {
        v.iter().map(|x| x[0]).collect()
    }

    #[test]
    fn in_order() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(bytes(r.push(10, p(10))), vec![10]);
        assert_eq!(bytes(r.push(11, p(11))), vec![11]);
        assert_eq!(bytes(r.push(12, p(12))), vec![12]);
    }

    #[test]
    fn reorders_small_window() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(bytes(r.push(10, p(10))), vec![10]);
        assert!(r.push(12, p(12)).is_empty());
        assert!(r.push(13, p(13)).is_empty());
        assert_eq!(bytes(r.push(11, p(11))), vec![11, 12, 13]);
    }

    #[test]
    fn drops_late_and_dup() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        r.push(10, p(10));
        r.push(11, p(11));
        assert!(r.push(10, p(10)).is_empty()); // late
        assert_eq!(r.dropped_late, 1);
        assert!(r.push(13, p(13)).is_empty());
        assert!(r.push(13, p(13)).is_empty()); // dup in buffer
        assert_eq!(r.dropped_dup, 1);
        assert_eq!(bytes(r.push(12, p(12))), vec![12, 13]);
    }

    #[test]
    fn gap_timeout_skips() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(0));
        r.push(10, p(10));
        assert!(r.push(12, p(12)).is_empty());
        assert_eq!(bytes(r.poll_timeout()), vec![12]);
        assert_eq!(r.skipped_gap, 1);
        // Stream continues after the skipped gap.
        assert_eq!(bytes(r.push(13, p(13))), vec![13]);
    }

    #[test]
    fn window_overflow_skips() {
        let mut r = ReorderBuffer::new(4, Duration::from_secs(60));
        r.push(10, p(10));
        assert!(r.push(12, p(12)).is_empty());
        // 16 is >= window(4) ahead of next=11 -> skip gap, deliver 12, then 16 buffered? 
        // diff after skip: next=13, 16 is 3 ahead, within window.
        assert_eq!(bytes(r.push(16, p(16))), vec![12]);
        assert_eq!(r.buffered(), 1);
    }

    #[test]
    fn wrap_around() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(bytes(r.push(65534, p(1))), vec![1]);
        assert!(r.push(0, p(3)).is_empty());
        assert_eq!(bytes(r.push(65535, p(2))), vec![2, 3]);
        assert_eq!(bytes(r.push(1, p(4))), vec![4]);
    }

    #[test]
    fn drain_all_for_handoff() {
        let mut r = ReorderBuffer::new(64, Duration::from_secs(60));
        r.push(10, p(10));
        r.push(12, p(12));
        r.push(14, p(14));
        assert_eq!(bytes(r.drain_all()), vec![12, 14]);
    }

    #[test]
    fn far_jump_with_empty_buffer_resyncs() {
        // Regression: diff >= window with an empty buffer used to
        // recurse into push() forever (stack overflow in the field).
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(bytes(r.push(10, p(10))), vec![10]);
        assert_eq!(bytes(r.push(500, p(1))), vec![1]);
        assert_eq!(bytes(r.push(501, p(2))), vec![2]);
    }
}
