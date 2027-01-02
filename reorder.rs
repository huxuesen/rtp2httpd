//! Small RTP reorder buffer: delivers payloads in sequence order,
//! drops duplicates/late packets, and skips gaps after a timeout or
//! when the window fills up. Mirrors the intent of src/rtp_reorder.c
//! with simpler policy (window 64 packets / 200ms by default).
//!
//! Hot-path design: deliverable payload bytes are appended straight
//! into the caller's batch buffer (no per-packet allocation in the
//! common in-order case). Out-of-order packets are parked in a
//! fixed ring of slots indexed by `seq & mask`, like the C version.

use std::time::{Duration, Instant};

use crate::rtp::seq_diff;

pub struct ReorderBuffer {
    window: usize,
    mask: usize,
    timeout: Duration,
    /// Next sequence number to deliver; None before the first packet.
    next: Option<u16>,
    /// Ring slots for out-of-order payloads, indexed by seq & mask.
    slots: Vec<Option<Box<[u8]>>>,
    buffered: usize,
    /// When the current gap was first observed.
    gap_since: Option<Instant>,
    pub delivered: u64,
    pub dropped_late: u64,
    pub dropped_dup: u64,
    pub skipped_gap: u64,
}

impl ReorderBuffer {
    pub fn new(window: usize, timeout: Duration) -> Self {
        let window = window.max(2);
        let size = window.next_power_of_two().max(64);
        ReorderBuffer {
            window,
            mask: size - 1,
            timeout,
            next: None,
            slots: (0..size).map(|_| None).collect(),
            buffered: 0,
            gap_since: None,
            delivered: 0,
            dropped_late: 0,
            dropped_dup: 0,
            skipped_gap: 0,
        }
    }

    fn slot(&self, seq: u16) -> usize {
        seq as usize & self.mask
    }

    /// Push one packet; deliverable payload bytes are appended to `out`
    /// in sequence order.
    pub fn push(&mut self, seq: u16, payload: &[u8], out: &mut Vec<u8>) {
        let next = match self.next {
            Some(n) => n,
            None => {
                // First packet establishes the base sequence and is
                // delivered immediately (low startup latency).
                self.next = Some(seq.wrapping_add(1));
                self.delivered += 1;
                out.extend_from_slice(payload);
                return;
            }
        };
        let diff = seq_diff(seq, next);
        if diff < 0 {
            self.dropped_late += 1;
            return;
        }
        if diff == 0 {
            self.deliver(seq, payload, out);
            self.drain_contiguous(out);
            return;
        }
        // diff > 0: out of order.
        if diff as usize >= self.window {
            // Too far ahead: the gap is not going to fill. Skip to the
            // oldest buffered packet (or resync to this one).
            // NOTE: must not recurse into push() here -- with an empty
            // buffer skip_gap() changes nothing and the same diff would
            // recurse until the stack overflows (seen in the field).
            self.skip_gap(out);
            let next = self.next.unwrap();
            let diff = seq_diff(seq, next);
            if diff < 0 {
                self.dropped_late += 1;
                return;
            }
            if diff == 0 {
                self.deliver(seq, payload, out);
                self.drain_contiguous(out);
                return;
            }
            if diff as usize >= self.window {
                // Buffer was empty (or still far behind): resync to
                // this packet and deliver it immediately. Any parked
                // packets are now behind us; drop them.
                self.skipped_gap += diff as u64;
                self.clear_slots();
                self.next = Some(seq.wrapping_add(1));
                self.delivered += 1;
                self.gap_since = None;
                out.extend_from_slice(payload);
                return;
            }
            // fall through to buffering below
        }
        let idx = self.slot(seq);
        if self.slots[idx].is_some() {
            self.dropped_dup += 1;
            return;
        }
        if self.gap_since.is_none() {
            self.gap_since = Some(Instant::now());
        }
        self.slots[idx] = Some(payload.into());
        self.buffered += 1;
    }

    fn deliver(&mut self, seq: u16, payload: &[u8], out: &mut Vec<u8>) {
        debug_assert_eq!(self.next, Some(seq));
        self.next = Some(seq.wrapping_add(1));
        self.delivered += 1;
        out.extend_from_slice(payload);
    }

    fn drain_contiguous(&mut self, out: &mut Vec<u8>) {
        while self.buffered > 0 {
            let next = self.next.unwrap();
            let idx = self.slot(next);
            match self.slots[idx].take() {
                Some(p) => {
                    self.buffered -= 1;
                    self.next = Some(next.wrapping_add(1));
                    self.delivered += 1;
                    out.extend_from_slice(&p);
                }
                None => break,
            }
        }
        if self.buffered == 0 {
            self.gap_since = None;
        }
    }

    fn clear_slots(&mut self) {
        if self.buffered == 0 {
            return;
        }
        for s in self.slots.iter_mut() {
            *s = None;
        }
        self.buffered = 0;
    }

    /// Oldest (lowest seq relative to next) buffered packet distance.
    fn oldest_diff(&self) -> Option<i32> {
        let next = self.next?;
        let mut best: Option<i32> = None;
        for (i, s) in self.slots.iter().enumerate() {
            if s.is_none() {
                continue;
            }
            // Reconstruct the seq in this slot: the unique value with
            // this index within (next, next+window).
            let base = next.wrapping_add(1);
            let delta = (i as u16).wrapping_sub(base & self.mask as u16) & self.mask as u16;
            let seq = base.wrapping_add(delta);
            let diff = seq_diff(seq, next);
            if diff > 0 && best.map(|b| diff < b).unwrap_or(true) {
                best = Some(diff);
            }
        }
        best
    }

    /// Give up on the current gap: jump `next` to the oldest buffered
    /// packet and drain everything contiguous from there.
    pub fn skip_gap(&mut self, out: &mut Vec<u8>) {
        let Some(first_diff) = self.oldest_diff() else {
            self.gap_since = None;
            return;
        };
        self.skipped_gap += first_diff as u64;
        let next = self.next.unwrap();
        self.next = Some(next.wrapping_add(first_diff as u16));
        self.drain_contiguous(out);
        if self.buffered == 0 {
            self.gap_since = None;
        } else {
            self.gap_since = Some(Instant::now());
        }
    }

    /// Called periodically; skips the gap if it is older than the timeout.
    pub fn poll_timeout(&mut self, out: &mut Vec<u8>) {
        if let Some(since) = self.gap_since {
            if since.elapsed() >= self.timeout {
                self.skip_gap(out);
            }
        }
    }

    /// Deliver everything buffered, in order, ignoring gaps (FCC handoff).
    pub fn drain_all(&mut self, out: &mut Vec<u8>) {
        while self.buffered > 0 {
            self.skip_gap(out);
        }
        self.gap_since = None;
    }

    pub fn buffered(&self) -> usize {
        self.buffered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(r: &mut ReorderBuffer, seq: u16, b: u8) -> Vec<u8> {
        let mut out = Vec::new();
        r.push(seq, &[b], &mut out);
        out
    }

    #[test]
    fn in_order() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(run(&mut r, 10, 10), vec![10]);
        assert_eq!(run(&mut r, 11, 11), vec![11]);
        assert_eq!(run(&mut r, 12, 12), vec![12]);
    }

    #[test]
    fn reorders_small_window() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(run(&mut r, 10, 10), vec![10]);
        assert!(run(&mut r, 12, 12).is_empty());
        assert!(run(&mut r, 13, 13).is_empty());
        assert_eq!(run(&mut r, 11, 11), vec![11, 12, 13]);
    }

    #[test]
    fn drops_late_and_dup() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        run(&mut r, 10, 10);
        run(&mut r, 11, 11);
        assert!(run(&mut r, 10, 10).is_empty()); // late
        assert_eq!(r.dropped_late, 1);
        assert!(run(&mut r, 13, 13).is_empty());
        assert!(run(&mut r, 13, 13).is_empty()); // dup in buffer
        assert_eq!(r.dropped_dup, 1);
        assert_eq!(run(&mut r, 12, 12), vec![12, 13]);
    }

    #[test]
    fn gap_timeout_skips() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(0));
        run(&mut r, 10, 10);
        assert!(run(&mut r, 12, 12).is_empty());
        let mut out = Vec::new();
        r.poll_timeout(&mut out);
        assert_eq!(out, vec![12]);
        assert_eq!(r.skipped_gap, 1);
        // Stream continues after the skipped gap.
        assert_eq!(run(&mut r, 13, 13), vec![13]);
    }

    #[test]
    fn window_overflow_skips() {
        let mut r = ReorderBuffer::new(4, Duration::from_secs(60));
        run(&mut r, 10, 10);
        assert!(run(&mut r, 12, 12).is_empty());
        // 16 is >= window(4) ahead of next=11 -> skip gap, deliver 12, then 16 buffered?
        // diff after skip: next=13, 16 is 3 ahead, within window.
        assert_eq!(run(&mut r, 16, 16), vec![12]);
        assert_eq!(r.buffered(), 1);
    }

    #[test]
    fn wrap_around() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(run(&mut r, 65534, 1), vec![1]);
        assert!(run(&mut r, 0, 3).is_empty());
        assert_eq!(run(&mut r, 65535, 2), vec![2, 3]);
        assert_eq!(run(&mut r, 1, 4), vec![4]);
    }

    #[test]
    fn drain_all_for_handoff() {
        let mut r = ReorderBuffer::new(64, Duration::from_secs(60));
        run(&mut r, 10, 10);
        run(&mut r, 12, 12);
        run(&mut r, 14, 14);
        let mut out = Vec::new();
        r.drain_all(&mut out);
        assert_eq!(out, vec![12, 14]);
    }

    #[test]
    fn far_jump_with_empty_buffer_resyncs() {
        // Regression: diff >= window with an empty buffer used to
        // recurse into push() forever (stack overflow in the field).
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(run(&mut r, 10, 10), vec![10]);
        assert_eq!(run(&mut r, 500, 1), vec![1]);
        assert_eq!(run(&mut r, 501, 2), vec![2]);
    }

    #[test]
    fn far_jump_with_buffered_packets_resyncs() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        assert_eq!(run(&mut r, 10, 10), vec![10]);
        assert!(run(&mut r, 12, 12).is_empty());
        // 500 is far beyond the window even after skipping to 12.
        assert_eq!(run(&mut r, 500, 1), vec![12, 1]);
        assert_eq!(r.buffered(), 0);
        assert_eq!(run(&mut r, 501, 2), vec![2]);
    }

    #[test]
    fn payload_bytes_preserved() {
        let mut r = ReorderBuffer::new(64, Duration::from_millis(200));
        let mut out = Vec::new();
        r.push(10, &[1, 2, 3], &mut out);
        r.push(12, &[7, 8], &mut out);
        r.push(11, &[4, 5, 6], &mut out);
        assert_eq!(out, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }
}
