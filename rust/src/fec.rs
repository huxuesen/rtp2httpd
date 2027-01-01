//! RTP FEC parity packets and Reed-Solomon erasure recovery.
//!
//! Mirrors `src/rtp_fec.c` + `src/rs_fec.c`. This is *not* SMPTE 2022-1 /
//! Pro-MPEG COP3 (no row/column XOR matrix, no L/D fields, no +2/+4 port
//! convention): it is the proprietary scheme used by some Chinese IPTV
//! headends, reverse-engineered in the C version from captures.
//!
//! Wire format: a normal RTP packet whose payload type is 97 or 127,
//! followed by a 12-byte FEC header and `fec_len` parity bytes:
//!
//! ```text
//! RTP header (12 + CSRCs + optional extension)
//! FEC header (12 bytes, all big-endian):
//!   u16 rtp_begin_seq   first media sequence covered
//!   u16 rtp_end_seq     last media sequence covered (k = end-begin+1)
//!   u8  redund_num      m, number of parity packets in the group
//!   u8  redund_idx      this parity packet's index, 0..m
//!   u16 fec_len         parity length in bytes
//!   u16 rtp_len         original media packet length (header+payload)
//!   u16 reserved
//! parity bytes (fec_len)
//! ```
//!
//! One group covers k consecutive media packets (typically k=100) with
//! m parity packets (typically m=5). Parity is computed over the
//! *complete* media RTP packets (header + payload), zero-padded to
//! `rtp_len`. Any k of the k+m packets reconstruct the group.
//!
//! The code is Reed-Solomon over GF(256), polynomial
//! x^8+x^4+x^3+x^2+1 (0x11d), generator 2. For k=100, m=5 the generator
//! matrix is the hardcoded reverse-engineered one from `src/rs_fec.c`
//! (rows 0..4 are XOR-column-permutations of a base row, row 4 is a
//! separate table); other (k, m) fall back to the C version's
//! Vandermonde-derived matrix, which is *not* known to match any real
//! headend. FEC packets arrive either on a separate multicast port
//! (`?fec=<port>` in the service URL, same group address) or mixed into
//! the media port; detection is by payload type plus header validation.
//!
//! This module is pure: packet parsing, group bookkeeping and the RS
//! codec. Reorder-buffer integration (retaining delivered packets,
//! widening the window to 512, expiry) stays with the caller.

/// RTP payload types that carry FEC parity instead of media.
pub const PAYLOAD_TYPE_1: u8 = 127;
pub const PAYLOAD_TYPE_2: u8 = 97;

/// FEC header length after the RTP header.
pub const HEADER_LEN: usize = 12;

/// Largest k GF(256) can decode (`RS_FEC_MAX_DATA`).
pub const MAX_DATA: usize = 255;

/// Groups tracked per stream in the C version (`FEC_MAX_GROUPS`);
/// eviction policy (oldest begin_seq) is the caller's concern.
pub const MAX_GROUPS: usize = 32;

/// Upper bound the C version accepts for `rtp_len`
/// (`BUFFER_POOL_BUFFER_SIZE`).
pub const MAX_RTP_LEN: u16 = 1536;

pub fn is_fec_payload_type(payload_type: u8) -> bool {
    payload_type == PAYLOAD_TYPE_1 || payload_type == PAYLOAD_TYPE_2
}

/// Signed sequence difference `a - b` with 16-bit wraparound.
pub fn seq_diff(a: u16, b: u16) -> i16 {
    a.wrapping_sub(b) as i16
}

/// Whether `seq` lies in the inclusive range `begin..=end` (wrapping).
pub fn seq_in_range(seq: u16, begin: u16, end: u16) -> bool {
    seq_diff(seq, begin) >= 0 && seq_diff(end, seq) >= 0
}

/// A validated FEC packet. `parity` borrows from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecPacket<'a> {
    /// Outer RTP payload type (97 or 127, marker bit stripped).
    pub payload_type: u8,
    /// Outer RTP sequence number (parity packets are numbered separately
    /// from the media; the C version ignores it).
    pub rtp_seq: u16,
    /// First media sequence covered.
    pub begin_seq: u16,
    /// Last media sequence covered.
    pub end_seq: u16,
    /// Number of media packets in the group: `end - begin + 1`.
    pub k: usize,
    /// Number of parity packets in the group (`redund_num`).
    pub m: usize,
    /// This parity packet's index, `0..m`.
    pub redund_idx: usize,
    /// Declared parity length (`fec_len`); equals `parity.len()`.
    pub fec_len: u16,
    /// Original media packet length, header + payload.
    pub rtp_len: u16,
    /// Reserved header field, passed through uninterpreted.
    pub reserved: u16,
    /// Parity bytes.
    pub parity: &'a [u8],
}

/// Parse and validate an FEC packet (full RTP packet in `buf`), with the
/// same checks as `fec_parse_packet` in the C version: RTP version 2,
/// payload type 97/127, CSRC/extension skipped, `12 <= rtp_len <= 1536`,
/// `k > 0`, `m > 0`, `redund_idx < m`, parity not truncated. Extra
/// trailing bytes beyond `fec_len` are ignored, as in C.
pub fn parse_packet(buf: &[u8]) -> Option<FecPacket<'_>> {
    if buf.len() < 24 {
        return None;
    }
    if buf[0] & 0xc0 != 0x80 || !is_fec_payload_type(buf[1] & 0x7f) {
        return None;
    }
    let mut rtp_header_len = 12 + (buf[0] & 0x0f) as usize * 4;
    if buf[0] & 0x10 != 0 {
        // Extension: 4-byte header + ext_len 32-bit words.
        if rtp_header_len + 4 > buf.len() {
            return None;
        }
        let ext_len = u16::from_be_bytes([buf[rtp_header_len + 2], buf[rtp_header_len + 3]]);
        rtp_header_len += 4 + 4 * ext_len as usize;
    }
    let parity_offset = rtp_header_len + HEADER_LEN;
    if parity_offset > buf.len() {
        return None;
    }
    let hdr = &buf[rtp_header_len..parity_offset];
    let u16_at = |o: usize| u16::from_be_bytes([hdr[o], hdr[o + 1]]);
    let begin_seq = u16_at(0);
    let end_seq = u16_at(2);
    let k = seq_diff(end_seq, begin_seq) as i32 + 1;
    let m = hdr[4] as usize;
    let redund_idx = hdr[5] as usize;
    let fec_len = u16_at(6);
    let rtp_len = u16_at(8);
    if !(12..=MAX_RTP_LEN).contains(&rtp_len) || k <= 0 || m == 0 || redund_idx >= m {
        return None;
    }
    if parity_offset + fec_len as usize > buf.len() {
        return None;
    }
    Some(FecPacket {
        payload_type: buf[1] & 0x7f,
        rtp_seq: u16::from_be_bytes([buf[2], buf[3]]),
        begin_seq,
        end_seq,
        k: k as usize,
        m,
        redund_idx,
        fec_len,
        rtp_len,
        reserved: u16_at(10),
        parity: &buf[parity_offset..parity_offset + fec_len as usize],
    })
}

/// Whether `buf` is well-formed FEC parity (payload type alone is not
/// proof: 97/127 are dynamic types that can carry anything).
pub fn is_valid_packet(buf: &[u8]) -> bool {
    parse_packet(buf).is_some()
}

// ---------------------------------------------------------------------------
// GF(256) arithmetic, polynomial 0x11d, generator 2 (as in rs_fec.c).
// ---------------------------------------------------------------------------

struct Gf {
    exp: [u8; 255],
    log: [u8; 256],
}

impl Gf {
    fn new() -> Self {
        let mut exp = [0u8; 255];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for e in exp.iter_mut() {
            *e = x as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
            x &= 0xff;
        }
        for (i, &e) in exp.iter().enumerate() {
            log[e as usize] = i as u8;
        }
        Gf { exp, log }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[(self.log[a as usize] as usize + self.log[b as usize] as usize) % 255]
        }
    }

    fn div(&self, a: u8, b: u8) -> u8 {
        debug_assert!(b != 0);
        if a == 0 {
            0
        } else {
            self.exp[(self.log[a as usize] as usize + 255 - self.log[b as usize] as usize) % 255]
        }
    }
}

/// Invert a square GF(256) matrix in place (row-major, n x n).
/// Returns false when singular. Gauss-Jordan with row pivoting; the C
/// version uses complete pivoting, which decides the same matrices.
fn matrix_inv(gf: &Gf, matrix: &mut [u8], n: usize) -> bool {
    // Augment with identity on the right, stored in a separate buffer.
    let mut inv = vec![0u8; n * n];
    for i in 0..n {
        inv[i * n + i] = 1;
    }
    for col in 0..n {
        // Find a pivot row at or below `col` with a nonzero entry.
        let Some(pivot) = (col..n).find(|&r| matrix[r * n + col] != 0) else {
            return false;
        };
        if pivot != col {
            for j in 0..n {
                matrix.swap(col * n + j, pivot * n + j);
                inv.swap(col * n + j, pivot * n + j);
            }
        }
        let piv = matrix[col * n + col];
        for j in 0..n {
            matrix[col * n + j] = gf.div(matrix[col * n + j], piv);
            inv[col * n + j] = gf.div(inv[col * n + j], piv);
        }
        for row in 0..n {
            if row == col {
                continue;
            }
            let factor = matrix[row * n + col];
            if factor == 0 {
                continue;
            }
            for j in 0..n {
                matrix[row * n + j] ^= gf.mul(factor, matrix[col * n + j]);
                inv[row * n + j] ^= gf.mul(factor, inv[col * n + j]);
            }
        }
    }
    matrix.copy_from_slice(&inv);
    true
}

// Hardcoded generator rows for k=100, m=5, copied verbatim from
// src/rs_fec.c (reverse-engineered from captures). Rows 0..4 are column
// permutations of G0: G[i][j] = G0[(j/4)*4 + ((j%4) ^ i)]; row 4 is G4.
const G0_K100: [u8; 100] = [
    0x20, 0x85, 0x89, 0xdf, 0xd0, 0x65, 0xb2, 0xf4, 0x44, 0x56,
    0x3f, 0x25, 0x73, 0x51, 0x48, 0x62, 0x75, 0x74, 0x91, 0x7d,
    0xfa, 0xaf, 0x25, 0x9d, 0xdf, 0x9b, 0x94, 0xc7, 0x53, 0x65,
    0xa0, 0x81, 0xde, 0x07, 0xf8, 0x3f, 0x09, 0x94, 0xdf, 0x5c,
    0x7d, 0x3e, 0x24, 0xc5, 0xd4, 0x7c, 0xf4, 0xfe, 0x71, 0x7f,
    0x2d, 0x46, 0x43, 0x0e, 0x10, 0x38, 0xe6, 0xeb, 0x45, 0x90,
    0x25, 0xc2, 0x08, 0x37, 0xe0, 0x9e, 0xb7, 0x84, 0x55, 0x98,
    0x50, 0xd0, 0xf1, 0x15, 0x30, 0xdf, 0xa2, 0x7c, 0x3b, 0xee,
    0x6b, 0xaa, 0xc8, 0x20, 0xce, 0xf9, 0x38, 0x26, 0xb7, 0x80,
    0x76, 0x2f, 0xa5, 0xeb, 0x33, 0x13, 0x1b, 0x1c, 0x12, 0x14,
];
const G4_K100: [u8; 100] = [
    0x3c, 0x66, 0xa8, 0x11, 0xcc, 0xfa, 0x41, 0x6f, 0x0a, 0x26,
    0x39, 0xf6, 0xa0, 0xab, 0x97, 0x84, 0x82, 0x69, 0xd4, 0x43,
    0xb9, 0xdc, 0x1d, 0xfe, 0xb0, 0xe2, 0x4e, 0x60, 0x08, 0x83,
    0x29, 0x24, 0xdb, 0xd8, 0xce, 0x12, 0x8d, 0x99, 0x4b, 0x3c,
    0x8b, 0x14, 0x0d, 0x4d, 0xa4, 0x60, 0xe0, 0x47, 0xeb, 0xe8,
    0x70, 0x17, 0x20, 0xfd, 0x61, 0x65, 0x45, 0xc2, 0xcc, 0x2f,
    0xc7, 0xce, 0xb5, 0x65, 0x0d, 0x74, 0x26, 0x32, 0x39, 0x76,
    0x3a, 0x5e, 0x21, 0x20, 0xb5, 0xd9, 0x75, 0x59, 0xf5, 0xf2,
    0x3d, 0xb4, 0x91, 0x50, 0x23, 0xaa, 0x74, 0xf2, 0xae, 0x94,
    0x03, 0x71, 0xcd, 0xf0, 0x97, 0xa5, 0xf5, 0xe8, 0xc4, 0xd8,
];

fn build_generator(gf: &Gf, k: usize, m: usize) -> Option<Vec<u8>> {
    if k == 0 || k > MAX_DATA || m == 0 || m > 255 {
        return None;
    }
    let mut g = vec![0u8; m * k];
    if k == 100 && m == 5 {
        for i in 0..m {
            for j in 0..k {
                g[i * k + j] = if i < 4 {
                    G0_K100[(j / 4) * 4 + ((j % 4) ^ i)]
                } else {
                    G4_K100[j]
                };
            }
        }
        return Some(g);
    }
    // Vandermonde fallback, same construction as rs_fec.c:
    // G = L * R^-1 with L[i][j] = a^((k+i)*j), R[i][j] = a^(i*j), a = 2.
    let mut right = vec![0u8; k * k];
    for i in 0..k {
        for j in 0..k {
            right[i * k + j] = gf.exp[(i * j) % 255];
        }
    }
    if !matrix_inv(gf, &mut right, k) {
        return None;
    }
    for i in 0..m {
        for j in 0..k {
            let mut acc = 0u8;
            for t in 0..k {
                let l = gf.exp[((k + i) * t) % 255];
                acc ^= gf.mul(l, right[t * k + j]);
            }
            g[i * k + j] = acc;
        }
    }
    Some(g)
}

/// The m x k generator matrix for (k, m), row-major per parity packet.
/// `None` for out-of-range parameters or a singular Vandermonde system.
pub fn generator_matrix(k: usize, m: usize) -> Option<Vec<Vec<u8>>> {
    let gf = Gf::new();
    let g = build_generator(&gf, k, m)?;
    Some(g.chunks(k).map(|row| row.to_vec()).collect())
}

/// Reed-Solomon erasure codec for one (k, m) group shape. Cheap to
/// rebuild, but the C version caches one decoder per stream and rebuilds
/// only when (k, m) changes; do the same.
pub struct RsDecoder {
    k: usize,
    m: usize,
    generator: Vec<u8>, // m x k, row-major
    gf: Gf,
}

impl RsDecoder {
    pub fn new(k: usize, m: usize) -> Option<Self> {
        let gf = Gf::new();
        let generator = build_generator(&gf, k, m)?;
        Some(RsDecoder {
            k,
            m,
            generator,
            gf,
        })
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn m(&self) -> usize {
        self.m
    }

    /// Generator coefficient for parity packet `row`, data packet `col`.
    pub fn coefficient(&self, row: usize, col: usize) -> u8 {
        self.generator[row * self.k + col]
    }

    /// Compute the m parity packets for k data packets, each treated as
    /// `packet_len` bytes (shorter inputs zero-padded, longer truncated).
    /// The headend does this; provided for tests and completeness.
    pub fn encode_parity(&self, data: &[&[u8]], packet_len: usize) -> Option<Vec<Vec<u8>>> {
        if data.len() != self.k {
            return None;
        }
        let mut parity = vec![vec![0u8; packet_len]; self.m];
        for (row, out) in parity.iter_mut().enumerate() {
            for (col, pkt) in data.iter().enumerate() {
                let coef = self.coefficient(row, col);
                if coef == 0 {
                    continue;
                }
                for (o, &b) in out.iter_mut().zip(pkt.iter()) {
                    *o ^= self.gf.mul(coef, b);
                }
            }
        }
        Some(parity)
    }

    /// Recover the k data packets from any k of the k+m packets.
    ///
    /// `data` has k slots (`None` = lost), `fec` has m slots. Received
    /// data shorter than `packet_len` is zero-padded (it was padded at
    /// encode time); a received parity packet shorter than `packet_len`
    /// fails the whole recovery, as in the C version. Returns all k
    /// packets at `packet_len` bytes, or `None` when fewer than k
    /// packets are available, more than m data packets are lost, the
    /// shapes are wrong, or the system is singular.
    ///
    /// Packet selection mirrors `rs_fec_decode`: received data first (in
    /// order), then parity in index order, until k equations are filled.
    pub fn decode(
        &self,
        data: &[Option<&[u8]>],
        fec: &[Option<&[u8]>],
        packet_len: usize,
    ) -> Option<Vec<Vec<u8>>> {
        if data.len() != self.k || fec.len() != self.m {
            return None;
        }
        if fec.iter().flatten().any(|p| p.len() < packet_len) {
            return None;
        }
        let lost: Vec<usize> = (0..self.k).filter(|&i| data[i].is_none()).collect();
        if lost.len() > self.m {
            return None;
        }
        // Build the k x k submatrix of received equations.
        let mut sub = vec![0u8; self.k * self.k];
        let mut recv: Vec<&[u8]> = Vec::with_capacity(self.k);
        for i in 0..self.k {
            if let Some(pkt) = data[i] {
                sub[recv.len() * self.k + i] = 1;
                recv.push(pkt);
            }
        }
        for i in 0..self.m {
            if recv.len() >= self.k {
                break;
            }
            if let Some(pkt) = fec[i] {
                sub[recv.len() * self.k..(recv.len() + 1) * self.k]
                    .copy_from_slice(&self.generator[i * self.k..(i + 1) * self.k]);
                recv.push(pkt);
            }
        }
        if recv.len() < self.k {
            return None;
        }
        if !matrix_inv(&self.gf, &mut sub, self.k) {
            return None;
        }
        // Materialise received data (padded/truncated), fill the holes.
        let mut out: Vec<Vec<u8>> = data
            .iter()
            .map(|slot| {
                let mut pkt = vec![0u8; packet_len];
                if let Some(src) = slot {
                    let n = src.len().min(packet_len);
                    pkt[..n].copy_from_slice(&src[..n]);
                }
                pkt
            })
            .collect();
        for &target in &lost {
            let row = &sub[target * self.k..(target + 1) * self.k];
            let mut pkt = vec![0u8; packet_len];
            for (col, &coef) in row.iter().enumerate() {
                if coef == 0 {
                    continue;
                }
                for (o, &b) in pkt.iter_mut().zip(recv[col].iter()) {
                    *o ^= self.gf.mul(coef, b);
                }
            }
            out[target] = pkt;
        }
        Some(out)
    }
}

/// One FEC group: parity slots for a `begin_seq..=end_seq` media range.
/// Data packets stay in the caller's reorder buffer, as in C.
#[derive(Debug, Clone)]
pub struct FecGroup {
    pub begin_seq: u16,
    pub end_seq: u16,
    pub k: usize,
    pub m: usize,
    /// Original media packet length for this group.
    pub rtp_len: u16,
    slots: Vec<Option<Vec<u8>>>,
    received: usize,
}

impl FecGroup {
    /// Start a group from its first parity packet, storing that packet.
    pub fn new(first: &FecPacket<'_>) -> Self {
        let mut group = FecGroup {
            begin_seq: first.begin_seq,
            end_seq: first.end_seq,
            k: first.k,
            m: first.m,
            rtp_len: first.rtp_len,
            slots: vec![None; first.m],
            received: 0,
        };
        group.add(first);
        group
    }

    /// Whether a packet belongs to this group (same range). The C
    /// version keys groups on (begin, end) only; a later packet may
    /// announce a smaller m, in which case out-of-range indices are
    /// dropped by [`FecGroup::add`].
    pub fn matches(&self, pkt: &FecPacket<'_>) -> bool {
        pkt.begin_seq == self.begin_seq && pkt.end_seq == self.end_seq
    }

    pub fn contains(&self, seq: u16) -> bool {
        seq_in_range(seq, self.begin_seq, self.end_seq)
    }

    /// Store a parity packet. Returns true when it filled an empty slot
    /// (duplicates and out-of-range indices return false).
    pub fn add(&mut self, pkt: &FecPacket<'_>) -> bool {
        if !self.matches(pkt) || pkt.redund_idx >= self.m {
            return false;
        }
        let slot = &mut self.slots[pkt.redund_idx];
        if slot.is_some() {
            return false;
        }
        *slot = Some(pkt.parity.to_vec());
        self.received += 1;
        true
    }

    pub fn received_count(&self) -> usize {
        self.received
    }

    /// Whether recovery is arithmetically possible given how many of
    /// the k data packets the caller still holds.
    pub fn can_recover(&self, data_available: usize) -> bool {
        self.k <= MAX_DATA && data_available + self.received >= self.k
    }

    /// Attempt recovery. `data` holds the k media packets in sequence
    /// order (`None` = lost), as complete RTP packets. On success
    /// returns all k packets at `rtp_len` bytes; the caller extracts
    /// the payload of the ones it was missing (and should validate the
    /// recovered RTP header, as the C version does).
    pub fn attempt_recovery(&self, data: &[Option<&[u8]>]) -> Option<Vec<Vec<u8>>> {
        if data.len() != self.k {
            return None;
        }
        let available = data.iter().filter(|s| s.is_some()).count();
        if !self.can_recover(available) {
            return None;
        }
        let decoder = RsDecoder::new(self.k, self.m)?;
        let fec: Vec<Option<&[u8]>> = self.slots.iter().map(|s| s.as_deref()).collect();
        decoder.decode(data, &fec, self.rtp_len as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fec_wire(
        pt: u8,
        begin: u16,
        end: u16,
        m: u8,
        idx: u8,
        rtp_len: u16,
        parity: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 12 + HEADER_LEN + parity.len()];
        buf[0] = 0x80;
        buf[1] = pt;
        buf[2..4].copy_from_slice(&777u16.to_be_bytes());
        let hdr = 12;
        buf[hdr..hdr + 2].copy_from_slice(&begin.to_be_bytes());
        buf[hdr + 2..hdr + 4].copy_from_slice(&end.to_be_bytes());
        buf[hdr + 4] = m;
        buf[hdr + 5] = idx;
        buf[hdr + 6..hdr + 8].copy_from_slice(&(parity.len() as u16).to_be_bytes());
        buf[hdr + 8..hdr + 10].copy_from_slice(&rtp_len.to_be_bytes());
        buf[hdr + HEADER_LEN..].copy_from_slice(parity);
        buf
    }

    #[test]
    fn parse_basic_and_wraparound() {
        let parity = [0xaau8; 1316];
        let buf = fec_wire(127, 1000, 1099, 5, 3, 1316, &parity);
        let pkt = parse_packet(&buf).unwrap();
        assert_eq!(pkt.payload_type, 127);
        assert_eq!(pkt.rtp_seq, 777);
        assert_eq!(pkt.k, 100);
        assert_eq!(pkt.m, 5);
        assert_eq!(pkt.redund_idx, 3);
        assert_eq!(pkt.fec_len, 1316);
        assert_eq!(pkt.rtp_len, 1316);
        assert_eq!(pkt.parity, &parity[..]);
        assert!(is_valid_packet(&buf));

        // Group crossing the sequence wraparound.
        let buf = fec_wire(97, 65530, 29, 5, 0, 188, &[1, 2, 3]);
        let pkt = parse_packet(&buf).unwrap();
        assert_eq!(pkt.k, 36);
        assert!(seq_in_range(0, pkt.begin_seq, pkt.end_seq));
        assert!(!seq_in_range(30, pkt.begin_seq, pkt.end_seq));
    }

    #[test]
    fn parse_rejects_invalid() {
        let good = fec_wire(127, 0, 99, 5, 0, 1316, &[0u8; 16]);
        assert!(parse_packet(&good).is_some());

        let mut bad = good.clone();
        bad[1] = 33; // media PT
        assert!(parse_packet(&bad).is_none());

        let mut bad = good.clone();
        bad[0] = 0x40; // RTP version 1
        assert!(parse_packet(&bad).is_none());

        // redund_idx >= m
        assert!(parse_packet(&fec_wire(127, 0, 99, 5, 5, 1316, &[0u8; 16])).is_none());
        // m = 0
        assert!(parse_packet(&fec_wire(127, 0, 99, 0, 0, 1316, &[0u8; 16])).is_none());
        // rtp_len too small / too large
        assert!(parse_packet(&fec_wire(127, 0, 99, 5, 0, 11, &[0u8; 16])).is_none());
        assert!(parse_packet(&fec_wire(127, 0, 99, 5, 0, 1537, &[0u8; 16])).is_none());
        // end before begin (k <= 0)
        assert!(parse_packet(&fec_wire(127, 100, 99, 5, 0, 1316, &[0u8; 16])).is_none());
        // truncated parity
        let mut trunc = fec_wire(127, 0, 99, 5, 0, 1316, &[0u8; 16]);
        trunc.truncate(trunc.len() - 1);
        assert!(parse_packet(&trunc).is_none());
        // too short overall
        assert!(parse_packet(&good[..23]).is_none());
    }

    #[test]
    fn parse_skips_csrc_and_extension() {
        // 1 CSRC + extension of 2 words between RTP and FEC headers.
        let mut buf = vec![0u8; 12 + 4 + 4 + 8 + HEADER_LEN + 4];
        buf[0] = 0x80 | 0x10 | 1;
        buf[1] = 97;
        buf[18..20].copy_from_slice(&2u16.to_be_bytes()); // ext_len at 16+2
        let hdr = 28;
        buf[hdr..hdr + 2].copy_from_slice(&10u16.to_be_bytes());
        buf[hdr + 2..hdr + 4].copy_from_slice(&19u16.to_be_bytes());
        buf[hdr + 4] = 2;
        buf[hdr + 6..hdr + 8].copy_from_slice(&4u16.to_be_bytes());
        buf[hdr + 8..hdr + 10].copy_from_slice(&188u16.to_be_bytes());
        buf[hdr + HEADER_LEN..].copy_from_slice(&[9, 8, 7, 6]);
        let pkt = parse_packet(&buf).unwrap();
        assert_eq!(pkt.k, 10);
        assert_eq!(pkt.parity, &[9, 8, 7, 6]);
    }

    fn sample_data(k: usize, len: usize) -> Vec<Vec<u8>> {
        (0..k)
            .map(|i| {
                (0..len)
                    .map(|j| ((i * 31 + j * 17 + (i ^ j)) & 0xff) as u8)
                    .collect()
            })
            .collect()
    }

    fn recover_with_losses(k: usize, m: usize, len: usize, lost: &[usize], lost_fec: &[usize]) {
        let decoder = RsDecoder::new(k, m).unwrap();
        let data = sample_data(k, len);
        let refs: Vec<&[u8]> = data.iter().map(|p| p.as_slice()).collect();
        let parity = decoder.encode_parity(&refs, len).unwrap();
        let data_slots: Vec<Option<&[u8]>> = (0..k)
            .map(|i| {
                if lost.contains(&i) {
                    None
                } else {
                    Some(data[i].as_slice())
                }
            })
            .collect();
        let fec_slots: Vec<Option<&[u8]>> = (0..m)
            .map(|i| {
                if lost_fec.contains(&i) {
                    None
                } else {
                    Some(parity[i].as_slice())
                }
            })
            .collect();
        let recovered = decoder.decode(&data_slots, &fec_slots, len).unwrap();
        assert_eq!(recovered, data);
    }

    #[test]
    fn rs_roundtrip_vandermonde() {
        recover_with_losses(4, 2, 32, &[1, 3], &[]);
        recover_with_losses(10, 3, 188, &[0, 5, 9], &[]);
        recover_with_losses(10, 3, 188, &[2], &[0, 2]);
        recover_with_losses(1, 1, 12, &[0], &[]);
        recover_with_losses(20, 4, 64, &[], &[]); // nothing lost
    }

    #[test]
    fn rs_roundtrip_k100_m5_hardcoded_matrix() {
        // Full-size group, lose the maximum 5 data packets.
        recover_with_losses(100, 5, 64, &[0, 1, 50, 98, 99], &[]);
        // Lose 3 data + 2 parity.
        recover_with_losses(100, 5, 64, &[10, 20, 30], &[1, 4]);
        // Generator rows 0..4 follow the XOR permutation of row 0's base.
        let g = generator_matrix(100, 5).unwrap();
        for j in 0..100 {
            assert_eq!(g[1][j], g[0][(j / 4) * 4 + ((j % 4) ^ 1)]);
            assert_eq!(g[3][j], g[0][(j / 4) * 4 + ((j % 4) ^ 3)]);
        }
        assert_eq!(g[0][0], 0x20);
        assert_eq!(g[4][0], 0x3c);
        assert_eq!(g[4][99], 0xd8);
    }

    #[test]
    fn rs_decode_failures() {
        let decoder = RsDecoder::new(10, 3).unwrap();
        let data = sample_data(10, 32);
        let refs: Vec<&[u8]> = data.iter().map(|p| p.as_slice()).collect();
        let parity = decoder.encode_parity(&refs, 32).unwrap();

        // 4 lost > m=3.
        let slots: Vec<Option<&[u8]>> = (0..10)
            .map(|i| if i < 4 { None } else { Some(data[i].as_slice()) })
            .collect();
        let fec: Vec<Option<&[u8]>> = parity.iter().map(|p| Some(p.as_slice())).collect();
        assert!(decoder.decode(&slots, &fec, 32).is_none());

        // Enough parity in count but a short parity packet fails all.
        let slots: Vec<Option<&[u8]>> = (0..10)
            .map(|i| if i == 0 { None } else { Some(data[i].as_slice()) })
            .collect();
        let short = &parity[0][..31];
        let fec: Vec<Option<&[u8]>> = vec![Some(short), None, None];
        assert!(decoder.decode(&slots, &fec, 32).is_none());

        // Wrong shapes.
        assert!(decoder.decode(&slots[..9], &fec, 32).is_none());
        assert!(RsDecoder::new(0, 5).is_none());
        assert!(RsDecoder::new(256, 5).is_none());
        assert!(RsDecoder::new(100, 0).is_none());
    }

    #[test]
    fn short_data_packet_zero_padded() {
        // A media packet shorter than rtp_len was zero-padded at encode
        // time; recovery of a *different* lost packet must still work
        // when the short packet is among the received ones.
        let (k, m, len) = (6, 2, 40);
        let decoder = RsDecoder::new(k, m).unwrap();
        let mut data = sample_data(k, len);
        data[2].truncate(20);
        let padded: Vec<Vec<u8>> = data
            .iter()
            .map(|p| {
                let mut v = p.clone();
                v.resize(len, 0);
                v
            })
            .collect();
        let refs: Vec<&[u8]> = padded.iter().map(|p| p.as_slice()).collect();
        let parity = decoder.encode_parity(&refs, len).unwrap();
        let slots: Vec<Option<&[u8]>> = (0..k)
            .map(|i| if i == 4 { None } else { Some(data[i].as_slice()) })
            .collect();
        let fec: Vec<Option<&[u8]>> = parity.iter().map(|p| Some(p.as_slice())).collect();
        let recovered = decoder.decode(&slots, &fec, len).unwrap();
        assert_eq!(recovered, padded);
    }

    #[test]
    fn group_bookkeeping_and_recovery() {
        let (k, m, len) = (8usize, 2usize, 48usize);
        let decoder = RsDecoder::new(k, m).unwrap();
        let data = sample_data(k, len);
        let refs: Vec<&[u8]> = data.iter().map(|p| p.as_slice()).collect();
        let parity = decoder.encode_parity(&refs, len).unwrap();

        let wire0 = fec_wire(127, 500, 507, m as u8, 0, len as u16, &parity[0]);
        let wire1 = fec_wire(127, 500, 507, m as u8, 1, len as u16, &parity[1]);
        let p0 = parse_packet(&wire0).unwrap();
        let p1 = parse_packet(&wire1).unwrap();

        let mut group = FecGroup::new(&p0);
        assert_eq!(group.received_count(), 1);
        assert!(!group.add(&p0)); // duplicate
        assert!(group.add(&p1));
        assert_eq!(group.received_count(), 2);
        assert!(group.contains(507));
        assert!(!group.contains(508));
        assert!(group.can_recover(6));
        assert!(!group.can_recover(5));

        let slots: Vec<Option<&[u8]>> = (0..k)
            .map(|i| {
                if i == 3 || i == 7 {
                    None
                } else {
                    Some(data[i].as_slice())
                }
            })
            .collect();
        assert_eq!(group.attempt_recovery(&slots).unwrap(), data);
    }
}
