//! Minimal RTP header parsing (RFC 3550), mirroring src/rtp.c behavior:
//! strip fixed header + CSRC list + extension header + padding.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub marker: bool,
    /// Byte offset where the payload starts.
    pub payload_offset: usize,
    /// Payload length after removing padding.
    pub payload_len: usize,
}

/// Parse an RTP packet. Returns None if it is not a plausible RTP packet.
pub fn parse_rtp(buf: &[u8]) -> Option<RtpHeader> {
    if buf.len() < 12 {
        return None;
    }
    let b0 = buf[0];
    let version = b0 >> 6;
    if version != 2 {
        return None;
    }
    let padding = b0 & 0x20 != 0;
    let extension = b0 & 0x10 != 0;
    let cc = (b0 & 0x0f) as usize;
    let marker = buf[1] & 0x80 != 0;
    let payload_type = buf[1] & 0x7f;
    let sequence = u16::from_be_bytes([buf[2], buf[3]]);
    let timestamp = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ssrc = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);

    let mut offset = 12 + cc * 4;
    if buf.len() < offset {
        return None;
    }
    if extension {
        if buf.len() < offset + 4 {
            return None;
        }
        let ext_words = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4 + ext_words * 4;
        if buf.len() < offset {
            return None;
        }
    }
    let mut payload_len = buf.len() - offset;
    if padding {
        if payload_len == 0 {
            return None;
        }
        let pad = buf[buf.len() - 1] as usize;
        if pad == 0 || pad > payload_len {
            return None;
        }
        payload_len -= pad;
    }
    Some(RtpHeader {
        payload_type,
        sequence,
        timestamp,
        ssrc,
        marker,
        payload_offset: offset,
        payload_len,
    })
}

pub fn payload<'a>(buf: &'a [u8], hdr: &RtpHeader) -> &'a [u8] {
    &buf[hdr.payload_offset..hdr.payload_offset + hdr.payload_len]
}

/// Signed distance from `b` to `a` in sequence space (wrap-aware).
/// Positive means `a` is ahead of `b`.
pub fn seq_diff(a: u16, b: u16) -> i32 {
    (a.wrapping_sub(b) as i16) as i32
}

/// Heuristic from the C version: bare MPEG-TS (sync byte 0x47, 188-byte
/// multiples) is also accepted on the media socket.
pub fn looks_like_ts(buf: &[u8]) -> bool {
    !buf.is_empty() && buf[0] == 0x47 && buf.len() % 188 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtp_packet(seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x80, 33]; // V=2, PT=33 (MP2T)
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes()); // timestamp
        p.extend_from_slice(&0x11223344u32.to_be_bytes()); // ssrc
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn basic_header() {
        let pkt = rtp_packet(42, &[0x47; 188]);
        let h = parse_rtp(&pkt).unwrap();
        assert_eq!(h.sequence, 42);
        assert_eq!(h.payload_type, 33);
        assert_eq!(payload(&pkt, &h).len(), 188);
    }

    #[test]
    fn csrc_and_extension() {
        let mut pkt = vec![0x92, 33]; // V=2, X=1, CC=2
        pkt.extend_from_slice(&7u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 8]); // 2 CSRC
        pkt.extend_from_slice(&[0xbe, 0xde, 0, 1]); // ext profile + 1 word
        pkt.extend_from_slice(&[0u8; 4]);
        pkt.extend_from_slice(&[0x47; 188]);
        let h = parse_rtp(&pkt).unwrap();
        assert_eq!(h.sequence, 7);
        assert_eq!(payload(&pkt, &h).len(), 188);
        assert_eq!(payload(&pkt, &h)[0], 0x47);
    }

    #[test]
    fn padding_stripped() {
        let mut pkt = vec![0xa0, 33]; // V=2, P=1
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&[0x47; 188]);
        pkt.extend_from_slice(&[0, 0, 3]); // 3 bytes padding incl. count
        let h = parse_rtp(&pkt).unwrap();
        assert_eq!(payload(&pkt, &h).len(), 188);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_rtp(&[0u8; 4]).is_none());
        assert!(parse_rtp(&[0x47; 188]).is_none()); // TS sync is not RTP v2 with sane len? 0x47>>6=1
    }

    #[test]
    fn seq_wrap() {
        assert_eq!(seq_diff(0, 65535), 1);
        assert_eq!(seq_diff(65535, 0), -1);
        assert_eq!(seq_diff(10, 10), 0);
    }
}
