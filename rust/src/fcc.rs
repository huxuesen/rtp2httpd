//! Telecom/ZTE/FiberHome FCC (Fast Channel Change) protocol codec.
//!
//! Wire format mirrors src/fcc.c + src/fcc_telecom.c: RTCP Generic RTP
//! Feedback (PT=205), FMT 2=request, 3=response, 4=sync notification,
//! 5=termination. All client->server packets are sent three times.
//! Huawei FCC (FMT layout differs, separate media socket) is not
//! implemented in the MVP.

use std::net::Ipv4Addr;

pub const FMT_REQUEST: u8 = 2;
pub const FMT_RESPONSE: u8 = 3;
pub const FMT_SYNC: u8 = 4;
pub const FMT_TERMINATION: u8 = 5;
pub const MAX_REDIRECTS: u32 = 5;

fn rtcp_header(pk: &mut [u8], fmt: u8, mcast_ip: Ipv4Addr) {
    pk.fill(0);
    pk[0] = 0x80 | fmt;
    pk[1] = 205;
    let len_words = (pk.len() / 4 - 1) as u16;
    pk[2..4].copy_from_slice(&len_words.to_be_bytes());
    // pk[4..8] sender SSRC = 0
    pk[8..12].copy_from_slice(&mcast_ip.octets());
}

/// 40-byte FMT 2 request. `client_port` is our local UDP port; the server
/// sends the response and the unicast burst back to it.
pub fn build_request(client_port: u16, mcast_ip: Ipv4Addr, mcast_port: u16) -> [u8; 40] {
    let mut pk = [0u8; 40];
    rtcp_header(&mut pk, FMT_REQUEST, mcast_ip);
    // pk[12..16] FCI version + reserved = 0
    pk[16..18].copy_from_slice(&client_port.to_be_bytes());
    pk[18..20].copy_from_slice(&mcast_port.to_be_bytes());
    pk[20..24].copy_from_slice(&mcast_ip.octets());
    // pk[24..40] STB ID = 0 (no set-top-box identity, same as C version)
    pk
}

/// 16-byte FMT 5 termination. seqn=0 means "stop immediately"
/// (stop_bit=1); otherwise the server may send up to `seqn`.
pub fn build_termination(seqn: u16, mcast_ip: Ipv4Addr) -> [u8; 16] {
    let mut pk = [0u8; 16];
    rtcp_header(&mut pk, FMT_TERMINATION, mcast_ip);
    pk[12] = if seqn == 0 { 1 } else { 0 };
    pk[14..16].copy_from_slice(&seqn.to_be_bytes());
    pk
}

/// Classify a packet received on the FCC socket, same rule as the C
/// version: RTCP if version=2, PT in [200,211] and the RTCP length field
/// does not exceed the actual packet length; otherwise RTP media.
pub fn is_rtcp(buf: &[u8]) -> bool {
    if buf.len() < 8 {
        return false;
    }
    if buf[0] >> 6 != 2 {
        return false;
    }
    // TS RTP uses PT=33 (0x21, or 0xa1 with marker), far from the RTCP
    // PT range 200-211, so this distinction is safe in practice.
    if !(200..=211).contains(&buf[1]) {
        return false;
    }
    let rtcp_len = (u16::from_be_bytes([buf[2], buf[3]]) as usize + 1) * 4;
    rtcp_len <= buf.len()
}

pub fn rtcp_fmt(buf: &[u8]) -> u8 {
    buf[0] & 0x1f
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FccResponse {
    pub result_code: u8,
    /// 1 = no unicast needed, 2 = unicast starting, 3 = redirect.
    pub action: u8,
    pub new_signal_port: u16,
    pub new_media_port: u16,
    pub new_fcc_ip: Ipv4Addr,
    pub valid_time_secs: u32,
    pub speed_bps: u32,
    pub speed_after_sync_bps: u32,
}

/// Parse a FMT 3 response (>= 36 bytes).
pub fn parse_response(buf: &[u8]) -> Option<FccResponse> {
    if buf.len() < 36 || buf[1] != 205 || rtcp_fmt(buf) != FMT_RESPONSE {
        return None;
    }
    let u16_at = |o: usize| u16::from_be_bytes([buf[o], buf[o + 1]]);
    let u32_at = |o: usize| u32::from_be_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
    Some(FccResponse {
        result_code: buf[12],
        action: buf[13],
        new_signal_port: u16_at(14),
        new_media_port: u16_at(16),
        new_fcc_ip: Ipv4Addr::from([buf[20], buf[21], buf[22], buf[23]]),
        valid_time_secs: u32_at(24),
        speed_bps: u32_at(28),
        speed_after_sync_bps: u32_at(32),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout() {
        let pk = build_request(40001, Ipv4Addr::new(239, 253, 238, 235), 8000);
        assert_eq!(pk.len(), 40);
        assert_eq!(pk[0], 0x82);
        assert_eq!(pk[1], 205);
        assert_eq!(u16::from_be_bytes([pk[2], pk[3]]), 9);
        assert_eq!(&pk[4..8], &[0, 0, 0, 0]);
        assert_eq!(&pk[8..12], &[239, 253, 238, 235]);
        assert_eq!(u16::from_be_bytes([pk[16], pk[17]]), 40001);
        assert_eq!(u16::from_be_bytes([pk[18], pk[19]]), 8000);
        assert_eq!(&pk[20..24], &[239, 253, 238, 235]);
        assert!(pk[24..40].iter().all(|&b| b == 0));
    }

    #[test]
    fn termination_layout() {
        let pk = build_termination(1002, Ipv4Addr::new(239, 1, 2, 3));
        assert_eq!(pk[0], 0x85);
        assert_eq!(pk[1], 205);
        assert_eq!(u16::from_be_bytes([pk[2], pk[3]]), 3);
        assert_eq!(pk[12], 0); // normal stop at seqn
        assert_eq!(u16::from_be_bytes([pk[14], pk[15]]), 1002);

        let force = build_termination(0, Ipv4Addr::new(239, 1, 2, 3));
        assert_eq!(force[12], 1); // stop immediately
    }

    #[test]
    fn response_parse() {
        let mut buf = [0u8; 36];
        buf[0] = 0x83;
        buf[1] = 205;
        buf[2..4].copy_from_slice(&8u16.to_be_bytes());
        buf[12] = 0; // result ok
        buf[13] = 2; // unicast starting
        buf[14..16].copy_from_slice(&15970u16.to_be_bytes());
        buf[16..18].copy_from_slice(&40000u16.to_be_bytes());
        buf[20..24].copy_from_slice(&[124, 132, 240, 66]);
        buf[24..28].copy_from_slice(&60u32.to_be_bytes());
        let r = parse_response(&buf).unwrap();
        assert_eq!(r.action, 2);
        assert_eq!(r.new_signal_port, 15970);
        assert_eq!(r.new_media_port, 40000);
        assert_eq!(r.new_fcc_ip, Ipv4Addr::new(124, 132, 240, 66));
        assert_eq!(r.valid_time_secs, 60);
        assert!(is_rtcp(&buf));
    }

    #[test]
    fn rtp_media_not_rtcp() {
        let mut pkt = vec![0x80, 33];
        pkt.extend_from_slice(&[0u8; 10]);
        pkt.extend_from_slice(&[0x47; 188]);
        assert!(!is_rtcp(&pkt));
        // Marker bit set: 0xa1 = 161, still not RTCP range.
        pkt[1] = 0xa1;
        assert!(!is_rtcp(&pkt));
    }
}
