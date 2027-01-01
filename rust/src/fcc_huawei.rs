//! Huawei FCC (Fast Channel Change) protocol codec.
//!
//! Wire format mirrors `src/fcc_huawei.c` (plus the shared state machine in
//! `src/fcc.c`). Like telecom FCC it is RTCP Generic RTP Feedback (PT=205)
//! with the multicast group address in the media-source SSRC field, but the
//! FMT numbering and the FCI layouts differ:
//!
//! | FMT | direction      | meaning                                   |
//! |-----|----------------|-------------------------------------------|
//! | 5   | client->server | request (32 bytes)                        |
//! | 6   | server->client | response (16/24/36+ bytes)                |
//! | 8   | server->client | sync notification: join multicast now     |
//! | 9   | client->server | termination (16 bytes)                    |
//! | -   | client->server | NAT traversal punch (8 bytes, not RTCP;   |
//! |     |                | the C header calls it "FMT 12")           |
//!
//! Unlike telecom (one socket for signalling + unicast media), Huawei uses
//! a socket *pair*: media on port P, signalling on P+1. The request
//! advertises the signalling port (P+1) and the client's local IPv4; the
//! server sends the FMT 6/8 control messages to P+1 and the unicast RTP
//! burst to P. All client->server packets are sent three times
//! (`sendto_triple` in the C version); that is the caller's job here.
//!
//! This module is pure encode/decode plus the response decision table of
//! `fcc_huawei_handle_server_response`; sockets, timers and the multicast
//! join live in the channel state machine.

use std::net::Ipv4Addr;

pub const FMT_REQUEST: u8 = 5;
pub const FMT_RESPONSE: u8 = 6;
pub const FMT_SYNC: u8 = 8;
pub const FMT_TERMINATION: u8 = 9;

pub const REQUEST_LEN: usize = 32;
pub const NAT_PACKET_LEN: usize = 8;
pub const TERMINATION_LEN: usize = 16;

/// Same limit as telecom FCC (`FCC_MAX_REDIRECTS` in `src/fcc.h`).
pub const MAX_REDIRECTS: u32 = 5;

/// Response `type` values (FCI offset 14, big-endian u16).
pub const TYPE_NO_UNICAST: u16 = 1;
pub const TYPE_UNICAST: u16 = 2;
pub const TYPE_REDIRECT: u16 = 3;

fn rtcp_header(pk: &mut [u8], fmt: u8, mcast_ip: Ipv4Addr) {
    pk.fill(0);
    pk[0] = 0x80 | fmt; // V=2, P=0, FMT
    pk[1] = 205; // PT=205 (Generic RTP Feedback)
    let len_words = (pk.len() / 4 - 1) as u16;
    pk[2..4].copy_from_slice(&len_words.to_be_bytes());
    // pk[4..8] sender SSRC = 0
    pk[8..12].copy_from_slice(&mcast_ip.octets()); // media source SSRC
}

/// 32-byte FMT 5 request.
///
/// `local_ip` is the IPv4 of the upstream interface (the C version takes
/// the first IPv4 of the FCC interface, else the first non-loopback IPv4,
/// and refuses to send when it cannot find one). `signal_port` is the
/// local signalling port P+1; the unicast burst is expected on P.
/// The FCI carries 8 reserved zero bytes, the local IP, the signal port,
/// flag 0x8000 and the redirect-support flag 0x20000000. Note there is no
/// multicast port in the Huawei request (telecom sends it at offset 18);
/// the group is identified only by the SSRC field.
pub fn build_request(local_ip: Ipv4Addr, signal_port: u16, mcast_ip: Ipv4Addr) -> [u8; REQUEST_LEN] {
    let mut pk = [0u8; REQUEST_LEN];
    rtcp_header(&mut pk, FMT_REQUEST, mcast_ip);
    // pk[12..20] reserved = 0
    pk[20..24].copy_from_slice(&local_ip.octets());
    pk[24..26].copy_from_slice(&signal_port.to_be_bytes());
    pk[26..28].copy_from_slice(&0x8000u16.to_be_bytes());
    pk[28..32].copy_from_slice(&0x2000_0000u32.to_be_bytes());
    pk
}

/// 8-byte NAT traversal punch. Not an RTCP packet: byte 1 is 0x03 and the
/// session id from the FMT 6 response sits at offset 4. Sent (three
/// times) from the *media* socket to the server's media port so a NAT /
/// firewall pinhole opens for the unicast burst.
pub fn build_nat_packet(session_id: u32) -> [u8; NAT_PACKET_LEN] {
    let mut pk = [0u8; NAT_PACKET_LEN];
    pk[1] = 0x03;
    pk[4..8].copy_from_slice(&session_id.to_be_bytes());
    pk
}

/// 16-byte FMT 9 termination. `seqn` is the first multicast sequence the
/// client has joined (the shared state machine actually sends
/// `first_mcast_seq + 2` in the normal flow); the status byte is 1 when
/// `seqn != 0` ("joined multicast") and 2 when `seqn == 0` ("cannot
/// join", used for fallback/abort). This is the opposite polarity of the
/// telecom stop bit.
pub fn build_termination(seqn: u16, mcast_ip: Ipv4Addr) -> [u8; TERMINATION_LEN] {
    let mut pk = [0u8; TERMINATION_LEN];
    rtcp_header(&mut pk, FMT_TERMINATION, mcast_ip);
    pk[12] = if seqn > 0 { 1 } else { 2 };
    // pk[13] reserved = 0
    pk[14..16].copy_from_slice(&seqn.to_be_bytes());
    pk
}

/// FMT of an RTCP packet (low 5 bits of byte 0). Caller checks length.
pub fn rtcp_fmt(buf: &[u8]) -> u8 {
    buf[0] & 0x1f
}

/// NAT-traversal fields of a type-2 response (present when the packet is
/// at least 36 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatInfo {
    /// Raw flag byte at offset 24.
    pub nat_flag: u8,
    /// Bit 5 of `nat_flag`: server asks for a NAT punch.
    pub need_nat_traversal: bool,
    /// Server media port (offset 26); 0 = not announced. Only honoured
    /// by the C version when a NAT punch is actually sent.
    pub server_port: u16,
    /// Session id for the punch packet (offset 28).
    pub session_id: u32,
    /// Server IPv4 (offset 32); 0.0.0.0 = not announced.
    pub server_ip: Ipv4Addr,
}

/// Parsed FMT 6 response. Optional fields follow the C version's length
/// gates: result/type need 16 bytes, first_seq/bitrate need 24, the
/// server endpoint block needs 36.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HuaweiResponse {
    /// Offset 12. 1 = success (telecom uses 0 = success).
    pub result_code: u8,
    /// Offset 14 (u16 BE): 1 = no unicast, 2 = unicast, 3 = redirect.
    pub response_type: u16,
    /// Offset 16: first unicast RTP sequence (type 2, len >= 24).
    pub first_seq: Option<u16>,
    /// Offset 18: uninterpreted by the C version.
    pub reserved_18: Option<u16>,
    /// Offset 20: stream bitrate in kbit/s (type 2, len >= 24).
    pub bitrate_kbps: Option<u16>,
    /// Offsets 24..36 when len >= 36 (any type; for type 3 only
    /// `server_ip`/`server_port` are meaningful).
    pub nat: Option<NatInfo>,
    /// Total packet length as received.
    pub packet_len: usize,
}

/// Parse a FMT 6 response. Returns `None` when the packet is not a
/// Huawei response or is shorter than the 16 bytes the C version needs
/// for result/type (the C version then just keeps waiting; the 80 ms
/// signalling timeout eventually falls back to multicast).
pub fn parse_response(buf: &[u8]) -> Option<HuaweiResponse> {
    if buf.len() < 16 || buf[1] != 205 || rtcp_fmt(buf) != FMT_RESPONSE {
        return None;
    }
    let u16_at = |o: usize| u16::from_be_bytes([buf[o], buf[o + 1]]);
    let (first_seq, reserved_18, bitrate_kbps) = if buf.len() >= 24 {
        (Some(u16_at(16)), Some(u16_at(18)), Some(u16_at(20)))
    } else {
        (None, None, None)
    };
    let nat = if buf.len() >= 36 {
        let nat_flag = buf[24];
        Some(NatInfo {
            nat_flag,
            // C: (nat_flag << 2) >> 7, i.e. bit 5.
            need_nat_traversal: nat_flag & 0x20 != 0,
            server_port: u16_at(26),
            session_id: u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]),
            server_ip: Ipv4Addr::from([buf[32], buf[33], buf[34], buf[35]]),
        })
    } else {
        None
    };
    Some(HuaweiResponse {
        result_code: buf[12],
        response_type: u16_at(14),
        first_seq,
        reserved_18,
        bitrate_kbps,
        nat,
        packet_len: buf.len(),
    })
}

/// A control packet received on the signalling socket, classified the
/// way `fcc_huawei_handle_server_response` dispatches it. The caller is
/// expected to have run the shared RTCP-vs-RTP test first
/// (`crate::fcc::is_rtcp`); media packets never reach this function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuaweiMessage {
    /// FMT 6. Only acted on in the REQUESTED state (caller's check).
    Response(HuaweiResponse),
    /// FMT 8: join the multicast group now and start the handover.
    /// The C version does not check PT or length beyond the RTCP test.
    SyncNotification,
    /// Any other FMT: ignore and keep waiting.
    Unknown { fmt: u8 },
}

/// Classify a control packet. `None` = too short / malformed FMT 6,
/// which the C version ignores (keep waiting for the timeout).
pub fn parse_message(buf: &[u8]) -> Option<HuaweiMessage> {
    if buf.len() < 2 {
        return None;
    }
    match rtcp_fmt(buf) {
        FMT_RESPONSE => parse_response(buf).map(HuaweiMessage::Response),
        FMT_SYNC => Some(HuaweiMessage::SyncNotification),
        fmt => Some(HuaweiMessage::Unknown { fmt }),
    }
}

/// Why the session abandons FCC and joins multicast directly. Every
/// fallback also sends one FMT 9 termination with seqn 0 (if not already
/// sent) so the server stops any burst it may have started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackReason {
    /// result_code != 1.
    ServerError { result_code: u8 },
    /// type 1: server says unicast is unnecessary (already at an I-frame).
    NoUnicastNeeded,
    /// type 2 shorter than 24 bytes, or type 3 shorter than 36 bytes.
    ShortResponse,
    /// More than [`MAX_REDIRECTS`] redirects.
    TooManyRedirects,
    /// response_type other than 1/2/3.
    UnsupportedType { response_type: u16 },
}

/// NAT punch the caller must perform before/at unicast start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatTraversal {
    pub session_id: u32,
    /// New server IPv4 to adopt (and verify future packets against);
    /// `None` keeps the current server IP.
    pub server_ip: Option<Ipv4Addr>,
    /// Server media port to punch (and expect the burst from);
    /// `None` keeps the current control port as the punch target.
    pub media_port: Option<u16>,
}

/// Decision for one FMT 6 response, mirroring
/// `fcc_huawei_handle_server_response`. Only valid in REQUESTED state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuaweiAction {
    /// Join multicast now (send FMT 9 seqn 0 first, once).
    Fallback(FallbackReason),
    /// Server will burst unicast to the media port. Record the start
    /// time (15 s sync-wait budget) and move to UNICAST_PENDING.
    /// `nat` is `Some` only when the server requested a punch and gave
    /// a non-zero session id; only then does the C version adopt the
    /// announced server IP / media port.
    Unicast {
        first_seq: u16,
        bitrate_kbps: u16,
        nat: Option<NatTraversal>,
    },
    /// Re-send the FMT 5 request to this endpoint (state back to INIT,
    /// then REQUESTED). Zero fields in the packet have already been
    /// replaced with the current endpoint.
    Redirect { server_ip: Ipv4Addr, server_port: u16 },
    /// Redirect to the endpoint we already retried: a duplicate of the
    /// previous response, ignore it.
    IgnoreDuplicateRedirect,
}

/// Apply the C version's decision table to a parsed response.
///
/// `redirect_count` is the number of redirects already followed;
/// `current_server` is the endpoint the request was sent to.
pub fn decide(
    resp: &HuaweiResponse,
    redirect_count: u32,
    current_server: (Ipv4Addr, u16),
) -> HuaweiAction {
    if resp.result_code != 1 {
        return HuaweiAction::Fallback(FallbackReason::ServerError {
            result_code: resp.result_code,
        });
    }
    match resp.response_type {
        TYPE_NO_UNICAST => HuaweiAction::Fallback(FallbackReason::NoUnicastNeeded),
        TYPE_UNICAST => {
            let (Some(first_seq), Some(bitrate_kbps)) = (resp.first_seq, resp.bitrate_kbps)
            else {
                return HuaweiAction::Fallback(FallbackReason::ShortResponse);
            };
            let nat = resp.nat.and_then(|n| {
                if n.need_nat_traversal && n.session_id != 0 {
                    Some(NatTraversal {
                        session_id: n.session_id,
                        server_ip: (n.server_ip != Ipv4Addr::UNSPECIFIED).then_some(n.server_ip),
                        media_port: (n.server_port != 0).then_some(n.server_port),
                    })
                } else {
                    None
                }
            });
            HuaweiAction::Unicast {
                first_seq,
                bitrate_kbps,
                nat,
            }
        }
        TYPE_REDIRECT => {
            let Some(n) = resp.nat else {
                return HuaweiAction::Fallback(FallbackReason::ShortResponse);
            };
            let server_ip = if n.server_ip != Ipv4Addr::UNSPECIFIED {
                n.server_ip
            } else {
                current_server.0
            };
            let server_port = if n.server_port != 0 {
                n.server_port
            } else {
                current_server.1
            };
            if redirect_count > 0 && (server_ip, server_port) == current_server {
                return HuaweiAction::IgnoreDuplicateRedirect;
            }
            if redirect_count + 1 > MAX_REDIRECTS {
                return HuaweiAction::Fallback(FallbackReason::TooManyRedirects);
            }
            HuaweiAction::Redirect {
                server_ip,
                server_port,
            }
        }
        other => HuaweiAction::Fallback(FallbackReason::UnsupportedType {
            response_type: other,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MCAST: Ipv4Addr = Ipv4Addr::new(239, 253, 64, 120);

    #[test]
    fn request_layout() {
        let pk = build_request(Ipv4Addr::new(192, 168, 1, 10), 40001, MCAST);
        assert_eq!(pk.len(), 32);
        assert_eq!(pk[0], 0x85);
        assert_eq!(pk[1], 205);
        assert_eq!(u16::from_be_bytes([pk[2], pk[3]]), 7);
        assert_eq!(&pk[4..8], &[0, 0, 0, 0]);
        assert_eq!(&pk[8..12], &MCAST.octets());
        assert!(pk[12..20].iter().all(|&b| b == 0));
        assert_eq!(&pk[20..24], &[192, 168, 1, 10]);
        assert_eq!(u16::from_be_bytes([pk[24], pk[25]]), 40001);
        assert_eq!(u16::from_be_bytes([pk[26], pk[27]]), 0x8000);
        assert_eq!(
            u32::from_be_bytes([pk[28], pk[29], pk[30], pk[31]]),
            0x2000_0000
        );
    }

    #[test]
    fn nat_packet_layout() {
        let pk = build_nat_packet(0x1122_3344);
        assert_eq!(pk, [0, 0x03, 0, 0, 0x11, 0x22, 0x33, 0x44]);
    }

    #[test]
    fn termination_layout() {
        let pk = build_termination(1002, MCAST);
        assert_eq!(pk[0], 0x89);
        assert_eq!(pk[1], 205);
        assert_eq!(u16::from_be_bytes([pk[2], pk[3]]), 3);
        assert_eq!(pk[12], 1); // joined multicast
        assert_eq!(pk[13], 0);
        assert_eq!(u16::from_be_bytes([pk[14], pk[15]]), 1002);

        let abort = build_termination(0, MCAST);
        assert_eq!(abort[12], 2); // cannot join
        assert_eq!(u16::from_be_bytes([abort[14], abort[15]]), 0);
    }

    fn response_packet(len: usize, result: u8, ty: u16) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        buf[0] = 0x86;
        buf[1] = 205;
        buf[2..4].copy_from_slice(&((len / 4 - 1) as u16).to_be_bytes());
        buf[8..12].copy_from_slice(&MCAST.octets());
        buf[12] = result;
        buf[14..16].copy_from_slice(&ty.to_be_bytes());
        buf
    }

    #[test]
    fn unicast_response_with_nat() {
        let mut buf = response_packet(36, 1, TYPE_UNICAST);
        buf[16..18].copy_from_slice(&5000u16.to_be_bytes()); // first_seq
        buf[20..22].copy_from_slice(&8192u16.to_be_bytes()); // kbit/s
        buf[24] = 0x20; // need NAT traversal
        buf[26..28].copy_from_slice(&8029u16.to_be_bytes());
        buf[28..32].copy_from_slice(&0xdead_beefu32.to_be_bytes());
        buf[32..36].copy_from_slice(&[10, 255, 14, 152]);

        let resp = parse_response(&buf).unwrap();
        assert_eq!(resp.result_code, 1);
        assert_eq!(resp.first_seq, Some(5000));
        assert_eq!(resp.bitrate_kbps, Some(8192));
        let nat = resp.nat.unwrap();
        assert!(nat.need_nat_traversal);
        assert_eq!(nat.server_port, 8029);
        assert_eq!(nat.session_id, 0xdead_beef);
        assert_eq!(nat.server_ip, Ipv4Addr::new(10, 255, 14, 152));

        let action = decide(&resp, 0, (Ipv4Addr::new(10, 0, 0, 1), 8027));
        assert_eq!(
            action,
            HuaweiAction::Unicast {
                first_seq: 5000,
                bitrate_kbps: 8192,
                nat: Some(NatTraversal {
                    session_id: 0xdead_beef,
                    server_ip: Some(Ipv4Addr::new(10, 255, 14, 152)),
                    media_port: Some(8029),
                }),
            }
        );
    }

    #[test]
    fn unicast_without_nat_flag_ignores_endpoint() {
        // 36-byte type 2 but bit 5 clear: C version does not adopt the
        // announced server IP/port and sends no punch.
        let mut buf = response_packet(36, 1, TYPE_UNICAST);
        buf[16..18].copy_from_slice(&7u16.to_be_bytes());
        buf[20..22].copy_from_slice(&4000u16.to_be_bytes());
        buf[24] = 0xdf; // every bit except bit 5
        buf[26..28].copy_from_slice(&8029u16.to_be_bytes());
        buf[28..32].copy_from_slice(&123u32.to_be_bytes());
        buf[32..36].copy_from_slice(&[10, 0, 0, 9]);
        let resp = parse_response(&buf).unwrap();
        assert!(!resp.nat.unwrap().need_nat_traversal);
        assert_eq!(
            decide(&resp, 0, (Ipv4Addr::new(10, 0, 0, 1), 8027)),
            HuaweiAction::Unicast {
                first_seq: 7,
                bitrate_kbps: 4000,
                nat: None,
            }
        );
    }

    #[test]
    fn short_unicast_response_falls_back() {
        let buf = response_packet(16, 1, TYPE_UNICAST);
        let resp = parse_response(&buf).unwrap();
        assert_eq!(resp.first_seq, None);
        assert_eq!(
            decide(&resp, 0, (Ipv4Addr::new(10, 0, 0, 1), 8027)),
            HuaweiAction::Fallback(FallbackReason::ShortResponse)
        );
    }

    #[test]
    fn error_and_no_unicast_and_unknown_type() {
        let cur = (Ipv4Addr::new(10, 0, 0, 1), 8027);
        let err = parse_response(&response_packet(16, 0, TYPE_UNICAST)).unwrap();
        assert_eq!(
            decide(&err, 0, cur),
            HuaweiAction::Fallback(FallbackReason::ServerError { result_code: 0 })
        );
        let none = parse_response(&response_packet(16, 1, TYPE_NO_UNICAST)).unwrap();
        assert_eq!(
            decide(&none, 0, cur),
            HuaweiAction::Fallback(FallbackReason::NoUnicastNeeded)
        );
        let unknown = parse_response(&response_packet(16, 1, 9)).unwrap();
        assert_eq!(
            decide(&unknown, 0, cur),
            HuaweiAction::Fallback(FallbackReason::UnsupportedType { response_type: 9 })
        );
    }

    #[test]
    fn redirect_decisions() {
        let cur = (Ipv4Addr::new(10, 0, 0, 1), 8027);
        let mut buf = response_packet(36, 1, TYPE_REDIRECT);
        buf[26..28].copy_from_slice(&8027u16.to_be_bytes());
        buf[32..36].copy_from_slice(&[10, 0, 0, 2]);
        let resp = parse_response(&buf).unwrap();
        assert_eq!(
            decide(&resp, 0, cur),
            HuaweiAction::Redirect {
                server_ip: Ipv4Addr::new(10, 0, 0, 2),
                server_port: 8027,
            }
        );
        // Same target again after we already followed one redirect.
        assert_eq!(
            decide(&resp, 1, (Ipv4Addr::new(10, 0, 0, 2), 8027)),
            HuaweiAction::IgnoreDuplicateRedirect
        );
        // Sixth redirect exceeds the limit.
        assert_eq!(
            decide(&resp, MAX_REDIRECTS, cur),
            HuaweiAction::Fallback(FallbackReason::TooManyRedirects)
        );
        // Short redirect packet.
        let short = parse_response(&response_packet(24, 1, TYPE_REDIRECT)).unwrap();
        assert_eq!(
            decide(&short, 0, cur),
            HuaweiAction::Fallback(FallbackReason::ShortResponse)
        );
        // Zero ip/port keep the current endpoint.
        let zero = parse_response(&response_packet(36, 1, TYPE_REDIRECT)).unwrap();
        assert_eq!(
            decide(&zero, 0, cur),
            HuaweiAction::Redirect {
                server_ip: cur.0,
                server_port: cur.1,
            }
        );
    }

    #[test]
    fn message_classification() {
        let mut sync = [0u8; 12];
        sync[0] = 0x88;
        sync[1] = 205;
        assert_eq!(parse_message(&sync), Some(HuaweiMessage::SyncNotification));

        let mut other = [0u8; 12];
        other[0] = 0x83; // telecom FMT 3: unknown here
        other[1] = 205;
        assert_eq!(
            parse_message(&other),
            Some(HuaweiMessage::Unknown { fmt: 3 })
        );

        assert_eq!(parse_message(&[]), None);
        assert_eq!(parse_message(&[0x86]), None);
        // FMT 6 but too short for result/type.
        assert_eq!(parse_message(&[0x86, 205, 0, 2]), None);
        // FMT 6 with wrong PT.
        let mut bad_pt = response_packet(16, 1, TYPE_UNICAST);
        bad_pt[1] = 200;
        assert_eq!(parse_message(&bad_pt), None);
    }
}
