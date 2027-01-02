//! RTSP client (unicast) mirroring the C version in `src/rtsp.c`.
//!
//! Implemented behaviour, traced to the C source:
//! - Handshake OPTIONS -> DESCRIBE -> SETUP -> PLAY, TEARDOWN on drop.
//!   `Session:` is echoed on every request once the server assigns one
//!   (some Huawei edges assign it as early as the OPTIONS reply).
//! - SETUP offers every transport alternative in the C order, TCP
//!   interleaved first: `MP2T/RTP/TCP, MP2T/TCP, RTP/AVP/TCP,
//!   MP2T/RTP/UDP, MP2T/UDP, RTP/AVP` (comma separated, no spaces).
//!   The server picks; UDP uses an even RTP port + RTCP on port+1 in
//!   10000..20000, TCP uses `$<chan><len:u16be>` interleaved frames.
//! - ZTE x-NAT (IPv4 control connection only): DESCRIBE and SETUP carry
//!   `x-NAT: <control-local-ip>:<control-local-port>`; the UDP
//!   alternatives carry `client_address=<ip>;client_port=<p>-<p+1>;mode=PLAY`
//!   and the media sockets are pinned to the control local address.
//!   Once the server confirms UDP, an 84-byte `ZXV10STB` punch datagram
//!   is sent 3x from the RTP socket to the server RTP port (plus a
//!   minimal RTCP RR from the RTCP socket), repeated on each keepalive.
//!   On IPv6 the punch is a 12-byte minimal RTP header instead and no
//!   x-NAT / client_address is sent.
//! - Auth: credentials from the URL userinfo; preemptive Basic, and on
//!   401 a Basic/Digest (RFC 2617, no qop, as in C) retry of the same
//!   request, at most 2 retries. Redirects (3xx + Location) are followed
//!   up to 5 times, restarting at OPTIONS, credentials carried over
//!   unless the new URL has its own.
//! - Keepalive every 30s once playing: GET_PARAMETER if the OPTIONS
//!   `Public:` header advertises it (or no Public header), falling back
//!   to OPTIONS if GET_PARAMETER gets a non-200. Server-initiated
//!   OPTIONS/SET_PARAMETER requests are answered 200; ANNOUNCE ends the
//!   stream (error), as in C.
//! - Catchup: [`build_rtsp_url`] merges the HTTP query into the RTSP URL
//!   (override semantics of `merge_query_strings`), strips `r2h-*`
//!   control parameters, and converts the seek value (`playseek`/`tvdr`
//!   or the `r2h-seek-name` parameter) to UTC when `r2h-seek-tz=UTC[+/-N]`
//!   and/or `r2h-seek-offset=<begin>[,<end>]` are present.
//!   `r2h-start=<npt>` is turned into `Range: npt=<npt>-` on PLAY.
//!
//! Not implemented (gaps vs C): STUN wiring (codec below is tested but
//! [`RtspConfig`] has no STUN server field to enable it), URL templates
//! (`{...}` placeholders pass through untouched), `r2h-seek-mode=range`
//! recent-clock `Range: clock=` optimisation, `r2h-duration` metadata
//! probe, first-media 3s timeout (the caller's read timeout governs),
//! and DNS resolution has no timeout (std resolver).
//!
//! `recv` returns one RTP packet including the RTP header. If the server
//! selected a direct-MP2T transport (`MP2T/TCP` or `MP2T/UDP`, no RTP
//! wrapping), the raw TS chunk is returned as-is; check
//! [`RtspStream::transport_is_direct_mp2t`]. Packets larger than the
//! caller's buffer are truncated (use >= 2048 bytes).

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

const DEFAULT_PORT: u16 = 554;
const MAX_REDIRECTS: usize = 5;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30); // C: RTSP_KEEPALIVE_INTERVAL_MS
const MAX_RESPONSE_BYTES: usize = 256 * 1024; // C caps at 4096; SDPs can be larger
const UDP_PORT_MIN: u16 = 10000; // even, C rtsp_setup_udp_sockets
const UDP_PAIR_COUNT: u16 = 5000;

#[derive(Debug, Clone)]
pub struct RtspConfig {
    /// Sent as `User-Agent:` on every request. Empty means the C-style
    /// default `rtp2httpd/<version>`.
    pub user_agent: String,
    /// Upstream interface name or IPv4 literal (resolved via
    /// `crate::config::resolve_interface_ipv4`); the control connection
    /// and media sockets are bound to that address. Unresolvable is an
    /// error, not silently ignored.
    pub interface: Option<String>,
    /// Per-step timeout: TCP connect and each handshake response wait.
    /// Zero means 3s (C RTSP_HANDSHAKE_TIMEOUT_SEC).
    pub connect_timeout: Duration,
}

impl RtspConfig {
    fn timeout(&self) -> Duration {
        if self.connect_timeout.is_zero() {
            Duration::from_secs(3)
        } else {
            self.connect_timeout
        }
    }
    fn user_agent(&self) -> &str {
        if self.user_agent.is_empty() {
            concat!("rtp2httpd/", env!("CARGO_PKG_VERSION"))
        } else {
            &self.user_agent
        }
    }
}

// ---------------------------------------------------------------------------
// URL parsing / catchup query handling
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    username: String,
    password: String,
    host: String, // bare, no IPv6 brackets
    port: u16,
    /// URL sent in RTSP requests: no credentials, default port omitted.
    server_url: String,
}

fn percent_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or("bad percent escape")?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| "bad percent escape")?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).map_err(|_| "credential is not UTF-8")?;
    if s.chars().any(|c| c.is_control()) {
        return Err("credential contains control characters".into());
    }
    Ok(s)
}

fn parse_rtsp_url(url: &str) -> Result<ParsedUrl, String> {
    let rest = url
        .strip_prefix("rtsp://")
        .ok_or_else(|| format!("invalid RTSP URL (must start with rtsp://): {url}"))?;
    // Authority ends at first '/' or '?' (rtsp://host:554?query has no path).
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    let path_query = if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}") // "" -> "/", "?q" -> "/?q" (C server_path)
    };

    let (mut username, mut password) = (String::new(), String::new());
    let hostport = match authority.rfind('@') {
        Some(at) => {
            let (userinfo, hp) = authority.split_at(at);
            let hp = &hp[1..];
            match userinfo.find(':') {
                Some(c) => {
                    username = percent_decode(&userinfo[..c])?;
                    password = percent_decode(&userinfo[c + 1..])?;
                }
                None => username = percent_decode(userinfo)?,
            }
            hp
        }
        None => authority,
    };

    let (host, port) = parse_host_port(hostport, DEFAULT_PORT)?;
    if host.is_empty() {
        return Err(format!("invalid RTSP URL (empty host): {url}"));
    }
    let authority_out = if host.contains(':') {
        // IPv6 literal: bracket it, omit default port (C format_host_port_for_url)
        if port == DEFAULT_PORT {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == DEFAULT_PORT {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedUrl {
        username,
        password,
        host,
        port,
        server_url: format!("rtsp://{authority_out}{path_query}"),
    })
}

/// `host[:port]`, `[ipv6][:port]`; port defaults when absent.
fn parse_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']').ok_or("unterminated IPv6 literal")?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse().map_err(|_| "invalid port")?
        } else {
            return Err("invalid authority".into());
        };
        return Ok((host.to_string(), port));
    }
    match s.rfind(':') {
        Some(c) if !s[..c].contains(':') => {
            let port: u16 = s[c + 1..].parse().map_err(|_| "invalid port")?;
            Ok((s[..c].to_string(), port))
        }
        _ => Ok((s.to_string(), default_port)),
    }
}

/// One `name[=value]` query part (raw, not decoded).
fn query_parts(query: &str) -> Vec<&str> {
    if query.is_empty() {
        Vec::new()
    } else {
        query.split('&').filter(|p| !p.is_empty()).collect()
    }
}

fn part_name(part: &str) -> &str {
    part.split('=').next().unwrap_or(part)
}

fn part_value(part: &str) -> Option<&str> {
    part.split_once('=').map(|(_, v)| v)
}

/// C `merge_query_strings`: override replaces all same-name base params at
/// the first base position; new override params append; duplicate
/// override params are all preserved.
fn merge_query(base_query: &str, override_query: &str) -> String {
    let base = query_parts(base_query);
    let over = query_parts(override_query);
    let mut out: Vec<&str> = Vec::new();
    for (i, p) in base.iter().enumerate() {
        let name = part_name(p);
        if !over.iter().any(|o| part_name(o) == name) {
            out.push(p);
        } else if !base[..i].iter().any(|b| part_name(b) == name) {
            out.extend(over.iter().filter(|o| part_name(o) == name));
        }
    }
    for p in &over {
        if !base.iter().any(|b| part_name(b) == part_name(p)) {
            out.push(p);
        }
    }
    out.join("&")
}

/// r2h-* parameters consumed by rtp2httpd itself; never sent upstream.
/// (`r2h-start` is kept here: `open` extracts it for the PLAY Range.)
const CONTROL_PARAMS: &[&str] = &[
    "r2h-seek-name",
    "r2h-seek-offset",
    "r2h-seek-mode",
    "r2h-seek-tz",
    "r2h-ifname",
    "r2h-ifname-fcc",
    "r2h-token",
    "r2h-filename",
    "r2h-duration",
];

fn find_param<'a>(parts: &[&'a str], name: &str) -> Option<&'a str> {
    parts
        .iter()
        .find(|p| part_name(p).eq_ignore_ascii_case(name))
        .and_then(|p| part_value(p))
}

/// Build the upstream RTSP URL from the configured base URL and the HTTP
/// request's raw query string (leading `?` optional).
///
/// Catchup behaviour (subset of C `service.c`): the query is merged over
/// the base URL's query with override semantics, so
/// `?playseek=20260101120000-20260101130000` replaces a configured
/// playseek or is appended (`?`/`&` chosen by whether the base already
/// has a query). `r2h-*` control parameters are stripped; when
/// `r2h-seek-tz=UTC[+/-N]` and/or `r2h-seek-offset` are present the seek
/// value (named by `r2h-seek-name`, else `playseek`, else `tvdr`) is
/// converted to UTC and moved to the end, spaces encoded as `%20`.
/// Without those, the seek value passes through verbatim. A `#fragment`
/// on the base is dropped.
pub fn build_rtsp_url(base: &str, query: &str) -> String {
    let base = base.split('#').next().unwrap_or(base);
    let query = query.strip_prefix('?').unwrap_or(query);
    let (base_head, base_query) = match base.find('?') {
        Some(i) => (&base[..i], &base[i + 1..]),
        None => (base, ""),
    };
    let merged = merge_query(base_query, query);
    let parts = query_parts(&merged);

    // Seek configuration (query wins over base via merge override above).
    let seek_name = find_param(&parts, "r2h-seek-name")
        .map(|s| s.to_string())
        .or_else(|| {
            ["playseek", "tvdr"]
                .into_iter()
                .find(|n| parts.iter().any(|p| part_name(p).eq_ignore_ascii_case(n)))
                .map(|s| s.to_string())
        });
    let tz_offset = find_param(&parts, "r2h-seek-tz").and_then(parse_utc_offset);
    let (begin_off, end_off) = find_param(&parts, "r2h-seek-offset")
        .and_then(parse_seek_offset)
        .unwrap_or((0, 0));

    // Collect seek values: first non-{placeholder} wins (C extract_seek_value).
    let mut seek_value: Option<String> = None;
    if let Some(name) = &seek_name {
        for p in parts.iter().filter(|p| part_name(p).eq_ignore_ascii_case(name)) {
            if let Some(v) = part_value(p) {
                let decoded = percent_decode(v).unwrap_or_else(|_| v.to_string());
                let better = match &seek_value {
                    None => true,
                    Some(cur) => {
                        (cur.contains('{') || cur.contains('}'))
                            && !decoded.contains('{')
                            && !decoded.contains('}')
                    }
                };
                if better {
                    seek_value = Some(decoded);
                }
            }
        }
    }

    let mut out: Vec<String> = parts
        .iter()
        .filter(|p| {
            let name = part_name(p);
            !CONTROL_PARAMS.iter().any(|c| name.eq_ignore_ascii_case(c))
                && seek_name
                    .as_deref()
                    .map_or(true, |n| !name.eq_ignore_ascii_case(n))
        })
        .map(|p| p.to_string())
        .collect();

    if let (Some(name), Some(value)) = (&seek_name, &seek_value) {
        let converted = convert_seek_value(value, tz_offset.unwrap_or(0), begin_off, end_off);
        out.push(format!("{name}={}", converted.replace(' ', "%20")));
    }

    if out.is_empty() {
        base_head.to_string()
    } else {
        format!("{base_head}?{}", out.join("&"))
    }
}

/// `UTC`, `UTC+8`, `UTC-5` -> offset seconds (C parse_exact_utc_offset).
fn parse_utc_offset(s: &str) -> Option<i64> {
    let rest = s.strip_prefix("UTC")?;
    if rest.is_empty() {
        return Some(0);
    }
    let hours: i64 = rest.parse().ok()?;
    if !(-14..=14).contains(&hours) {
        return None;
    }
    Some(hours * 3600)
}

/// `<begin>` or `<begin>,<end>` seconds (C parse_seek_offset_value).
fn parse_seek_offset(s: &str) -> Option<(i64, i64)> {
    match s.split_once(',') {
        None => {
            let v: i64 = s.parse().ok()?;
            Some((v, v))
        }
        Some((a, b)) => {
            if b.contains(',') {
                return None;
            }
            Some((a.parse().ok()?, b.parse().ok()?))
        }
    }
}

/// Convert a seek range value to UTC, mirroring C `format_seek_value`:
/// each side independently; unparseable sides pass through verbatim.
fn convert_seek_value(value: &str, tz_offset: i64, begin_off: i64, end_off: i64) -> String {
    // Find a '-' separator where both sides parse as times (the tail of a
    // single time with a -HHMM zone also parses as an epoch; C excludes
    // that case, and so do we).
    for (i, _) in value.match_indices('-') {
        if i == 0 {
            continue;
        }
        let (begin, end) = (&value[..i], &value[i + 1..]);
        if parse_seek_time(begin).is_some()
            && (end.is_empty() || parse_seek_time(end).is_some())
            && !(end.len() == 4 && parse_seek_time(value).is_some())
        {
            let b = convert_seek_time(begin, tz_offset, begin_off);
            let e = if end.is_empty() {
                String::new()
            } else {
                convert_seek_time(end, tz_offset, end_off)
            };
            return format!("{b}-{e}");
        }
    }
    convert_seek_time(value, tz_offset, begin_off)
}

#[derive(Clone, Copy, PartialEq)]
enum SeekFormat {
    Epoch,
    Compact,  // yyyyMMddHHmmss
    BasicIso, // yyyyMMddTHHmmss
}

/// Parse a seek time to (wall-clock epoch seconds, format, has own zone).
/// Formats match C `timezone.c` parse_time (ISO with dashes/colons is
/// not converted here and passes through).
fn parse_seek_time(s: &str) -> Option<(i64, SeekFormat, bool)> {
    if !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<i64>().ok().map(|v| (v, SeekFormat::Epoch, true));
    }
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let (body, fmt) = if s.len() >= 14 && digits(&s[..14]) {
        (&s[..14], SeekFormat::Compact)
    } else if s.len() >= 15 && digits(&s[..8]) && s.as_bytes()[8] == b'T' && digits(&s[9..15]) {
        (&s[..15], SeekFormat::BasicIso)
    } else {
        return None;
    };
    let suffix = &s[body.len()..];
    let has_zone = match suffix {
        "" => false,
        "Z" | "GMT" => true,
        _ => {
            // ±HHMM, optionally space separated (compact) 
            let t = suffix.strip_prefix(' ').unwrap_or(suffix);
            t.len() == 5
                && (t.starts_with('+') || t.starts_with('-'))
                && digits(&t[1..])
        }
    };
    if !suffix.is_empty() && !has_zone {
        return None;
    }
    let num = |a: usize, b: usize| body[a..b].parse::<i64>().ok();
    let (y, mo, d, h, mi, sec) = match fmt {
        SeekFormat::Compact => (num(0, 4)?, num(4, 6)?, num(6, 8)?, num(8, 10)?, num(10, 12)?, num(12, 14)?),
        _ => (num(0, 4)?, num(4, 6)?, num(6, 8)?, num(9, 11)?, num(11, 13)?, num(13, 15)?),
    };
    if !(1900..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || sec > 60
    {
        return None;
    }
    Some((civil_to_epoch(y, mo, d, h, mi, sec), fmt, has_zone))
}

fn convert_seek_time(s: &str, tz_offset: i64, offset: i64) -> String {
    let Some((wall, fmt, has_zone)) = parse_seek_time(s) else {
        return s.to_string();
    };
    // Own zone: reproduced in that zone (only the deliberate offset
    // applies); otherwise shift from the configured zone to UTC (C
    // timezone_convert_time_with_offset). The zone suffix is preserved.
    let ts = wall + offset - if has_zone { 0 } else { tz_offset };
    match fmt {
        SeekFormat::Epoch => ts.to_string(),
        SeekFormat::Compact | SeekFormat::BasicIso => {
            let suffix = &s[if fmt == SeekFormat::Compact { 14 } else { 15 }..];
            let (y, mo, d, h, mi, sec) = epoch_to_civil(ts);
            if fmt == SeekFormat::Compact {
                format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{sec:02}{suffix}")
            } else {
                format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{sec:02}{suffix}")
            }
        }
    }
}

/// Days-from-civil (Howard Hinnant's algorithm), proleptic Gregorian.
fn civil_to_epoch(y: i64, m: i64, d: i64, h: i64, mi: i64, s: i64) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + h * 3600 + mi * 60 + s
}

fn epoch_to_civil(ts: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if m <= 2 { y + 1 } else { y },
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
    )
}

/// Extract `r2h-start` from a merged URL (all copies stripped, first
/// value wins), returning (url, start). C rtsp_parse_server_url.
fn extract_r2h_start(url: &str) -> (String, Option<String>) {
    let Some(q) = url.find('?') else {
        return (url.to_string(), None);
    };
    let (head, query) = (&url[..q], &url[q + 1..]);
    let mut start = None;
    let kept: Vec<&str> = query_parts(query)
        .into_iter()
        .filter(|p| {
            if part_name(p).eq_ignore_ascii_case("r2h-start") {
                if start.is_none() {
                    start = part_value(p).and_then(|v| percent_decode(v).ok());
                }
                false
            } else {
                true
            }
        })
        .collect();
    let url = if kept.is_empty() {
        head.to_string()
    } else {
        format!("{head}?{}", kept.join("&"))
    };
    (url, start)
}

// ---------------------------------------------------------------------------
// Auth: Basic (base64) and Digest (MD5, RFC 2617 without qop, as in C)
// ---------------------------------------------------------------------------

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(4 * input.len().div_ceil(3));
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Minimal MD5 (RFC 1321); std has no hash suitable for Digest auth.
fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for block in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Auth {
    None, // preemptive Basic when credentials exist (C RTSP_AUTH_NONE)
    Basic,
    Digest { realm: String, nonce: String, opaque: String },
}

/// Parse a `WWW-Authenticate:` value (C rtsp_parse_www_authenticate).
fn parse_www_authenticate(value: &str) -> Result<Auth, String> {
    let quoted = |prefix: &str| -> String {
        let lower = value.to_ascii_lowercase();
        match lower.find(&prefix.to_ascii_lowercase()) {
            Some(i) => {
                let rest = &value[i + prefix.len()..];
                rest.split('"').next().unwrap_or("").to_string()
            }
            None => String::new(),
        }
    };
    if value.len() >= 5 && value[..5].eq_ignore_ascii_case("Basic") {
        Ok(Auth::Basic)
    } else if value.len() >= 6 && value[..6].eq_ignore_ascii_case("Digest") {
        Ok(Auth::Digest {
            realm: quoted("realm=\""),
            nonce: quoted("nonce=\""),
            opaque: quoted("opaque=\""),
        })
    } else {
        Err(format!("unsupported authentication type: {value}"))
    }
}

/// `Authorization:` header line (with CRLF), byte-identical to C
/// rtsp_prepare_request. Empty when no usable credentials (C requires
/// both username and password non-empty).
fn authorization_header(auth: &Auth, username: &str, password: &str, method: &str, uri: &str) -> String {
    if username.is_empty() || password.is_empty() {
        return String::new();
    }
    match auth {
        Auth::Digest { realm, nonce, opaque } if !nonce.is_empty() => {
            let ha1 = md5_hex(format!("{username}:{realm}:{password}").as_bytes());
            let ha2 = md5_hex(format!("{method}:{uri}").as_bytes());
            let response = md5_hex(format!("{ha1}:{nonce}:{ha2}").as_bytes());
            if opaque.is_empty() {
                format!(
                    "Authorization: Digest username=\"{username}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{response}\"\r\n"
                )
            } else {
                format!(
                    "Authorization: Digest username=\"{username}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{response}\", opaque=\"{opaque}\"\r\n"
                )
            }
        }
        _ => format!(
            "Authorization: Basic {}\r\n",
            base64_encode(format!("{username}:{password}").as_bytes())
        ),
    }
}

// ---------------------------------------------------------------------------
// Response / SDP / Transport parsing (pure)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Parse one RTSP response at the start of `buf`.
/// `Ok(None)` = need more bytes; `Ok(Some((resp, consumed)))` where
/// consumed includes the Content-Length body.
fn parse_response(buf: &[u8]) -> Result<Option<(Response, usize)>, String> {
    let Some(head_end) = find_subslice(buf, b"\r\n\r\n").map(|i| i + 4) else {
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err("RTSP response header too large".into());
        }
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| "RTSP response is not UTF-8")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut fields = status_line.split_whitespace();
    let version = fields.next().unwrap_or("");
    if !version.starts_with("RTSP/") {
        return Err(format!("invalid RTSP response: {status_line:?}"));
    }
    let status: u16 = fields
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|s| (100..=999).contains(s))
        .ok_or_else(|| format!("invalid RTSP status line: {status_line:?}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("invalid RTSP header line: {line:?}"));
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let content_length: usize = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if buf.len() < head_end + content_length {
        return Ok(None);
    }
    Ok(Some((
        Response {
            status,
            headers,
            body: buf[head_end..head_end + content_length].to_vec(),
        },
        head_end + content_length,
    )))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Resolve the SETUP URL from DESCRIBE: Content-Base (else request URL)
/// plus the first media-level `a=control:` (C rtsp_parse_describe_sdp).
/// `a=control:*` or no control attribute means the aggregate URL itself.
fn sdp_setup_url(server_url: &str, content_base: Option<&str>, sdp: &str) -> String {
    let base = content_base.unwrap_or(server_url);
    let search_from = sdp.find("\nm=").map(|i| i + 1).unwrap_or(0);
    let Some(rel) = sdp[search_from..].find("a=control:") else {
        return server_url.to_string();
    };
    let value = sdp[search_from + rel + "a=control:".len()..]
        .split(['\r', '\n'])
        .next()
        .unwrap_or("")
        .trim();
    if value.is_empty() || value == "*" {
        server_url.to_string()
    } else if value.starts_with("rtsp://") {
        value.to_string()
    } else {
        resolve_relative_url(base, value)
    }
}

/// C rtsp_resolve_relative_url: a base ending in '/' is used verbatim
/// (even after a query string); otherwise the last path segment is
/// replaced, ignoring any query string.
fn resolve_relative_url(base: &str, relative: &str) -> String {
    if base.ends_with('/') {
        return format!("{base}{relative}");
    }
    let path_start = base.find("://").map(|i| i + 3).unwrap_or(0);
    let mut prefix_len = base.find(['?', '#']).unwrap_or(base.len());
    let mut segment_start = prefix_len;
    while segment_start > path_start && base.as_bytes()[segment_start - 1] != b'/' {
        segment_start -= 1;
    }
    if segment_start > path_start {
        prefix_len = segment_start;
        format!("{}{relative}", &base[..prefix_len])
    } else {
        format!("{}/{relative}", &base[..prefix_len])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransportInfo {
    tcp: bool,
    direct_mp2t: bool,
    rtp_channel: u8,
    rtcp_channel: u8,
    server_rtp_port: Option<u16>,
    server_rtcp_port: Option<u16>,
    source: Option<String>,
}

/// Parse the SETUP response `Transport:` (C rtsp_parse_transport_header).
fn parse_transport(value: &str) -> TransportInfo {
    let lower = value.to_ascii_lowercase();
    let param = |name: &str| -> Option<&str> {
        let i = lower.find(name)?;
        let rest = &value[i + name.len()..];
        Some(rest.split(';').next().unwrap_or("").trim().trim_matches('"'))
    };
    let tcp = lower.contains("tcp") || lower.contains("interleaved=");
    let (mut rtp_channel, mut rtcp_channel) = (0u8, 1u8);
    if let Some(v) = param("interleaved=") {
        if let Some((a, b)) = v.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.trim().parse(), b.trim().parse()) {
                rtp_channel = a;
                rtcp_channel = b;
            }
        }
    }
    let (mut server_rtp_port, mut server_rtcp_port): (Option<u16>, Option<u16>) = (None, None);
    if let Some(v) = param("server_port=") {
        match v.split_once('-') {
            Some((a, b)) => {
                server_rtp_port = a.trim().parse().ok();
                server_rtcp_port = b.trim().parse().ok();
            }
            None => {
                server_rtp_port = v.parse().ok();
                server_rtcp_port = server_rtp_port.map(|p| p.wrapping_add(1));
            }
        }
    }
    TransportInfo {
        tcp,
        direct_mp2t: lower.contains("mp2t") && !lower.contains("mp2t/rtp"),
        rtp_channel,
        rtcp_channel,
        server_rtp_port,
        server_rtcp_port,
        source: param("source=").filter(|s| !s.is_empty()).map(|s| s.to_string()),
    }
}

// ---------------------------------------------------------------------------
// ZTE x-NAT / punch packet, STUN codec, interleaved framing (pure)
// ---------------------------------------------------------------------------

/// `x-NAT: <ip>:<port>\r\n` exactly as C rtsp_append_x_nat_header.
fn x_nat_header(ip: Ipv4Addr, control_port: u16) -> String {
    format!("x-NAT: {ip}:{control_port}\r\n")
}

/// SETUP `Transport:` header line, byte-identical to C
/// rtsp_build_setup_transport with both TCP and UDP offered.
/// `client_address`/`mode=PLAY` appear only in ZTE mode (IPv4).
fn build_setup_transport(zte_ip: Option<Ipv4Addr>, udp_ports: Option<(u16, u16)>) -> String {
    const TCP_PROFILES: [&str; 3] = ["MP2T/RTP/TCP", "MP2T/TCP", "RTP/AVP/TCP"];
    const UDP_PROFILES: [&str; 3] = ["MP2T/RTP/UDP", "MP2T/UDP", "RTP/AVP"];
    let mut out = String::from("Transport: ");
    let mut separator = "";
    for profile in TCP_PROFILES {
        out.push_str(&format!("{separator}{profile};unicast;interleaved=0-1"));
        separator = ",";
    }
    if let Some((rtp_port, rtcp_port)) = udp_ports {
        let (address, mode) = match zte_ip {
            Some(ip) => (format!("client_address={ip};"), ";mode=PLAY"),
            None => (String::new(), ""),
        };
        for profile in UDP_PROFILES {
            out.push_str(&format!(
                "{separator}{profile};unicast;{address}client_port={rtp_port}-{rtcp_port}{mode}"
            ));
            separator = ",";
        }
    }
    out.push_str("\r\n");
    out
}

/// 84-byte ZTE ZXV10STB punch datagram (C rtsp_send_udp_nat_probe):
/// `"ZXV10STB" | 0x7fffffff | client IPv4 | RTP port | control port | zeros`,
/// multi-byte fields big-endian.
fn zxv10_punch_packet(ip: Ipv4Addr, rtp_port: u16, control_port: u16) -> [u8; 84] {
    let mut pk = [0u8; 84];
    pk[..8].copy_from_slice(b"ZXV10STB");
    pk[8..12].copy_from_slice(&[0x7f, 0xff, 0xff, 0xff]);
    pk[12..16].copy_from_slice(&ip.octets());
    pk[16..18].copy_from_slice(&rtp_port.to_be_bytes());
    pk[18..20].copy_from_slice(&control_port.to_be_bytes());
    pk
}

/// 8-byte minimal RTCP Receiver Report sent from the RTCP socket.
fn rtcp_rr_packet() -> [u8; 8] {
    [0x80, 201, 0x00, 0x01, 0, 0, 0, 0]
}

/// STUN (RFC 5389) binding request, 20 bytes, no attributes (src/stun.c).
/// Codec only: not wired into the handshake because RtspConfig has no
/// STUN server field (C: `--rtsp-stun-server`).
#[allow(dead_code)]
fn stun_binding_request(transaction_id: [u8; 12]) -> [u8; 20] {
    let mut pk = [0u8; 20];
    pk[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    // length 0
    pk[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
    pk[8..20].copy_from_slice(&transaction_id);
    pk
}

#[allow(dead_code)]
fn stun_is_stun_packet(data: &[u8]) -> bool {
    data.len() >= 20 && data[0] & 0xc0 == 0 && data[4..8] == 0x2112A442u32.to_be_bytes()
}

/// Parse a STUN binding success response; returns the mapped IPv4
/// endpoint from XOR-MAPPED-ADDRESS (preferred) or MAPPED-ADDRESS.
#[allow(dead_code)]
fn stun_parse_response(data: &[u8]) -> Option<(Ipv4Addr, u16)> {
    if !stun_is_stun_packet(data) || u16::from_be_bytes([data[0], data[1]]) != 0x0101 {
        return None;
    }
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let end = (20 + msg_len).min(data.len());
    let mut mapped = None;
    let mut pos = 20;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let attr_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        let value = data.get(pos + 4..pos + 4 + attr_len)?;
        if attr_len >= 8 && value[1] == 0x01 {
            // family IPv4: [0]=0 [1]=family [2..4]=port [4..8]=address
            let mut port = u16::from_be_bytes([value[2], value[3]]);
            let mut ip = [value[4], value[5], value[6], value[7]];
            if attr_type == 0x0020 {
                port ^= 0x2112;
                for (i, b) in ip.iter_mut().enumerate() {
                    *b ^= [0x21, 0x12, 0xA4, 0x42][i];
                }
                return Some((Ipv4Addr::from(ip), port));
            }
            if attr_type == 0x0001 {
                mapped = Some((Ipv4Addr::from(ip), port));
            }
        }
        pos += 4 + attr_len.div_ceil(4) * 4;
    }
    mapped
}

#[derive(Debug, PartialEq, Eq)]
enum Interleaved {
    /// Buffer does not start with '$' (RTSP response/request instead).
    NotInterleaved,
    /// Starts with '$' but the frame is incomplete.
    NeedMore,
    /// Complete frame: channel, payload range, total consumed bytes.
    Frame { channel: u8, payload: std::ops::Range<usize>, consumed: usize },
}

fn parse_interleaved(buf: &[u8]) -> Interleaved {
    if buf.is_empty() {
        return Interleaved::NeedMore;
    }
    if buf[0] != b'$' {
        return Interleaved::NotInterleaved;
    }
    if buf.len() < 4 {
        return Interleaved::NeedMore;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return Interleaved::NeedMore;
    }
    Interleaved::Frame {
        channel: buf[1],
        payload: 4..4 + len,
        consumed: 4 + len,
    }
}

/// RTCP-looking packet on the RTP socket (rtcp-mux style): version 2,
/// PT 200-211, and the RTCP length field exactly covering the packet.
/// Stricter than C fcc is_rtcp so dynamic-PT RTP is not dropped.
fn is_rtcp_packet(buf: &[u8]) -> bool {
    buf.len() >= 8
        && buf[0] >> 6 == 2
        && (200..=211).contains(&buf[1])
        && (u16::from_be_bytes([buf[2], buf[3]]) as usize + 1) * 4 == buf.len()
}

// ---------------------------------------------------------------------------
// Control connection + handshake
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum FlowErr {
    Msg(String),
    /// 3xx redirect: new URL + credentials to carry over.
    Redirect(String, (String, String)),
}

impl From<String> for FlowErr {
    fn from(s: String) -> Self {
        FlowErr::Msg(s)
    }
}

struct Control {
    tcp: TcpStream,
    /// Unconsumed bytes from the control connection (interleaved frames
    /// and/or a partial RTSP message). `buf_pos` is a read cursor:
    /// consuming advances it instead of `drain(..n)`, whose memmove made
    /// deframing a 64KB read O(n^2) in the number of frames.
    buf: Vec<u8>,
    buf_pos: usize,
    scratch: Vec<u8>,
    /// Complete RTP packets already deframed from the control connection.
    pending: VecDeque<Vec<u8>>,
    cseq: u32,
    session_id: String,
    auth: Auth,
    username: String,
    password: String,
    user_agent: String,
    server_url: String,
    use_get_parameter: bool,
    rtp_channel: u8,
    closed: bool,
}

impl Control {
    /// Request bytes exactly as C rtsp_prepare_request: request line,
    /// CSeq, User-Agent, Session (if known), Authorization (if any),
    /// extra headers, blank line.
    fn build_request(&mut self, method: &str, url: &str, extra: &str) -> String {
        let session = if self.session_id.is_empty() {
            String::new()
        } else {
            format!("Session: {}\r\n", self.session_id)
        };
        let auth = authorization_header(&self.auth, &self.username, &self.password, method, url);
        let req = format!(
            "{method} {url} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: {}\r\n{session}{auth}{extra}\r\n",
            self.cseq, self.user_agent
        );
        self.cseq += 1;
        req
    }

    fn data(&self) -> &[u8] {
        &self.buf[self.buf_pos..]
    }

    fn advance(&mut self, n: usize) {
        self.buf_pos += n;
        if self.buf_pos == self.buf.len() {
            self.buf.clear();
            self.buf_pos = 0;
        }
    }

    fn compact(&mut self) {
        if self.buf_pos == self.buf.len() {
            self.buf.clear();
            self.buf_pos = 0;
        } else if self.buf_pos >= 65536 {
            self.buf.drain(..self.buf_pos);
            self.buf_pos = 0;
        }
    }

    fn send(&mut self, bytes: &str) -> Result<(), FlowErr> {
        self.tcp
            .write_all(bytes.as_bytes())
            .map_err(|e| FlowErr::Msg(format!("RTSP send failed: {e}")))
    }

    /// Read more control bytes into `buf` before `deadline`.
    fn fill(&mut self, deadline: Instant) -> Result<(), FlowErr> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("RTSP handshake timed out".to_string().into());
        }
        let _ = self.tcp.set_read_timeout(Some(remaining));
        self.compact();
        // Split borrow: read into scratch, then append.
        let mut scratch = std::mem::take(&mut self.scratch);
        let result = self.tcp.read(&mut scratch);
        match result {
            Ok(0) => {
                self.scratch = scratch;
                self.closed = true;
                Err("RTSP server closed the control connection".to_string().into())
            }
            Ok(n) => {
                self.buf.extend_from_slice(&scratch[..n]);
                self.scratch = scratch;
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                self.scratch = scratch;
                Err("RTSP handshake timed out".to_string().into())
            }
            Err(e) => {
                self.scratch = scratch;
                Err(format!("RTSP receive failed: {e}").into())
            }
        }
    }

    /// If `buf` starts with a server-initiated request, consume it and
    /// reply 200 (C rtsp_process_interleaved_buffer). Returns
    /// Ok(true) if consumed, Ok(false) if not / incomplete.
    fn consume_server_request(&mut self) -> Result<bool, FlowErr> {
        const METHODS: [&str; 3] = ["ANNOUNCE", "OPTIONS", "SET_PARAMETER"];
        let Some(method) = METHODS
            .iter()
            .find(|m| self.data().starts_with(m.as_bytes()))
        else {
            return Ok(false);
        };
        let Some(head_end) = find_subslice(self.data(), b"\r\n\r\n").map(|i| i + 4) else {
            return Ok(false); // incomplete; caller reads more
        };
        let head = String::from_utf8_lossy(&self.data()[..head_end]).into_owned();
        let mut cseq = "0".to_string();
        let mut content_length = 0usize;
        for line in head.split("\r\n") {
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("CSeq") {
                    cseq = value.trim().to_string();
                } else if name.trim().eq_ignore_ascii_case("Content-Length") {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
        }
        if self.data().len() < head_end + content_length {
            return Ok(false);
        }
        self.advance(head_end + content_length);
        let _ = self.send(&format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n"));
        if *method == "ANNOUNCE" {
            return Err("RTSP server sent ANNOUNCE (stream ending)".to_string().into());
        }
        Ok(true)
    }

    /// Wait for one RTSP response, queueing any interleaved RTP frames
    /// and answering server requests along the way.
    fn read_response(&mut self, deadline: Instant) -> Result<Response, FlowErr> {
        loop {
            match parse_interleaved(self.data()) {
                Interleaved::Frame { channel, payload, consumed } => {
                    if channel == self.rtp_channel {
                        self.pending.push_back(self.data()[payload].to_vec());
                    } // RTCP channel: ignored, as in C
                    self.advance(consumed);
                    continue;
                }
                Interleaved::NeedMore if self.data().first() == Some(&b'$') => {}
                _ => {
                    if self.consume_server_request()? {
                        continue;
                    }
                    match parse_response(self.data())? {
                        Some((resp, consumed)) => {
                            self.advance(consumed);
                            if let Some(session) = resp.header("Session") {
                                self.session_id =
                                    session.split(';').next().unwrap_or("").trim().to_string();
                            }
                            return Ok(resp);
                        }
                        None => {}
                    }
                }
            }
            self.fill(deadline)?;
        }
    }

    /// Send a request and wait for its response. Handles 401 auth retry
    /// (max 2, C auth_retry_count) and reports 3xx as a redirect. Any
    /// other status is returned for the caller to judge.
    fn request(&mut self, method: &str, url: &str, extra: &str, timeout: Duration) -> Result<Response, FlowErr> {
        let mut auth_retries = 0;
        loop {
            let req = self.build_request(method, url, extra);
            self.send(&req)?;
            let resp = self.read_response(Instant::now() + timeout)?;
            match resp.status {
                401 => {
                    if auth_retries >= 2 {
                        return Err(format!("RTSP authentication failed after {auth_retries} retries").into());
                    }
                    let challenge = resp
                        .header("WWW-Authenticate")
                        .ok_or_else(|| "RTSP 401 without WWW-Authenticate".to_string())?;
                    self.auth = parse_www_authenticate(challenge)?;
                    if self.username.is_empty() {
                        return Err("RTSP authentication required but no credentials in URL".to_string().into());
                    }
                    auth_retries += 1;
                }
                300..=399 => {
                    let location = resp
                        .header("Location")
                        .ok_or_else(|| format!("RTSP redirect {} without Location", resp.status))?
                        .to_string();
                    return Err(FlowErr::Redirect(
                        location,
                        (self.username.clone(), self.password.clone()),
                    ));
                }
                _ => return Ok(resp),
            }
        }
    }
}

fn expect_ok(resp: &Response, method: &str) -> Result<(), FlowErr> {
    if resp.status == 200 {
        Ok(())
    } else {
        Err(format!("RTSP {method} failed: server returned {}", resp.status).into())
    }
}

/// Bind an even RTP port + RTCP on port+1 in 10000..20000 (C range and
/// randomised start). None if no pair is free (caller offers TCP only).
fn bind_udp_pair(bind_ip: IpAddr) -> Option<(UdpSocket, UdpSocket, u16)> {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_millis() / 2) as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64) << 16;
    let start = (seed % UDP_PAIR_COUNT as u64) as u16;
    for attempt in 0..UDP_PAIR_COUNT {
        let rtp_port = UDP_PORT_MIN + ((start + attempt) % UDP_PAIR_COUNT) * 2;
        let Ok(rtp) = UdpSocket::bind(SocketAddr::new(bind_ip, rtp_port)) else {
            continue;
        };
        let Ok(rtcp) = UdpSocket::bind(SocketAddr::new(bind_ip, rtp_port + 1)) else {
            continue;
        };
        let _ = rtp.set_nonblocking(true);
        let _ = rtcp.set_nonblocking(true);
        return Some((rtp, rtcp, rtp_port));
    }
    None
}

fn connect_tcp(
    parsed: &ParsedUrl,
    interface_ip: Option<Ipv4Addr>,
    interface_name: Option<&str>,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {}:{}: {e}", parsed.host, parsed.port))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("cannot resolve {}:{}", parsed.host, parsed.port));
    }
    let mut last_err = String::new();
    for addr in addrs {
        let domain = if addr.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let socket = match socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP)) {
            Ok(s) => s,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        if let Some(name) = interface_name {
            // SO_BINDTODEVICE in addition to the source-IP bind:
            // policy routing alone can still pick another egress.
            crate::channel::bind_socket_to_device(&socket, name);
        }
        if let (Some(ip), true) = (interface_ip, addr.is_ipv4()) {
            if let Err(e) = socket.bind(&SocketAddr::from((ip, 0)).into()) {
                last_err = format!("cannot bind to interface address {ip}: {e}");
                continue;
            }
        }
        match socket.connect_timeout(&addr.into(), timeout) {
            Ok(()) => {
                let tcp: TcpStream = socket.into();
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Err(e) => last_err = format!("connect to {addr} failed: {e}"),
        }
    }
    Err(last_err)
}

// ---------------------------------------------------------------------------
// RtspStream
// ---------------------------------------------------------------------------

pub struct RtspStream {
    control: Control,
    /// (RTP, RTCP) sockets; None in TCP interleaved mode.
    udp: Option<(UdpSocket, UdpSocket)>,
    direct_mp2t: bool,
    /// ZTE endpoint advertised to the server (IPv4 only).
    zte: Option<(Ipv4Addr, u16)>, // (local ip, control port)
    local_rtp_port: u16,
    /// Where punch packets go: Transport source= or control peer,
    /// at the server RTP/RTCP ports.
    punch_dest: Option<(SocketAddr, Option<SocketAddr>)>,
    read_timeout: Option<Duration>,
    last_keepalive: Instant,
    awaiting_keepalive: bool,
    last_keepalive_was_get_parameter: bool,
    scratch: Vec<u8>,
}

impl RtspStream {
    /// Complete the handshake through PLAY. `url` is the configured RTSP
    /// URL, `query` the HTTP request's raw query (catchup parameters are
    /// merged by [`build_rtsp_url`]).
    pub fn open(url: &str, query: &str, cfg: &RtspConfig) -> Result<RtspStream, String> {
        let interface_ip = match &cfg.interface {
            Some(spec) => Some(
                crate::config::resolve_interface_ipv4(spec)
                    .ok_or_else(|| format!("cannot resolve upstream interface {spec:?}"))?,
            ),
            None => None,
        };
        let merged = build_rtsp_url(url, query);
        let (merged, r2h_start) = extract_r2h_start(&merged);
        let mut current = merged;
        let mut carry_creds: Option<(String, String)> = None;
        for _ in 0..=MAX_REDIRECTS {
            let attempt = handshake(
                &current,
                cfg,
                interface_ip,
                r2h_start.as_deref(),
                carry_creds.take(),
            );
            match attempt {
                Ok(stream) => return Ok(stream),
                Err(FlowErr::Redirect(location, creds)) => {
                    current = location;
                    carry_creds = Some(creds);
                }
                Err(FlowErr::Msg(e)) => return Err(e),
            }
        }
        Err(format!("RTSP: too many redirects (>{MAX_REDIRECTS})"))
    }

    /// True when the server selected direct MP2T (no RTP wrapping), so
    /// `recv` returns raw TS chunks instead of RTP packets.
    pub fn transport_is_direct_mp2t(&self) -> bool {
        self.direct_mp2t
    }

    pub fn set_read_timeout(&mut self, d: Option<Duration>) {
        self.read_timeout = d;
    }

    fn send_punch(&self) {
        let (Some((rtp_sock, rtcp_sock)), Some((rtp_dest, rtcp_dest))) = (&self.udp, &self.punch_dest)
        else {
            return;
        };
        // 3x, as in C: UDP gives no delivery guarantee.
        for _ in 0..3 {
            match self.zte {
                Some((ip, control_port)) => {
                    let _ = rtp_sock.send_to(&zxv10_punch_packet(ip, self.local_rtp_port, control_port), rtp_dest);
                }
                None => {
                    let mut pk = [0u8; 12];
                    pk[0] = 0x80;
                    let _ = rtp_sock.send_to(&pk, rtp_dest);
                }
            }
            if let Some(dest) = rtcp_dest {
                let _ = rtcp_sock.send_to(&rtcp_rr_packet(), dest);
            }
        }
    }

    fn maybe_keepalive(&mut self) -> io::Result<()> {
        if self.control.closed
            || self.control.session_id.is_empty()
            || self.awaiting_keepalive
            || self.last_keepalive.elapsed() < KEEPALIVE_INTERVAL
        {
            return Ok(());
        }
        let method = if self.control.use_get_parameter {
            "GET_PARAMETER"
        } else {
            "OPTIONS"
        };
        let url = self.control.server_url.clone();
        let req = self.control.build_request(method, &url, "");
        self.control
            .tcp
            .write_all(req.as_bytes())
            .map_err(|e| io::Error::new(e.kind(), format!("RTSP keepalive send failed: {e}")))?;
        self.awaiting_keepalive = true;
        self.last_keepalive_was_get_parameter = self.control.use_get_parameter;
        self.last_keepalive = Instant::now();
        if self.udp.is_some() {
            self.send_punch(); // maintain the NAT hole (C)
        }
        Ok(())
    }

    /// Process buffered control bytes: deframe interleaved RTP, answer
    /// server requests, consume keepalive responses.
    fn process_control_buffer(&mut self) -> io::Result<()> {
        self.process_control_buffer_into(None).map(|_| ())
    }

    /// Deframe buffered control bytes. With `sink`, RTP payloads are
    /// stripped and appended straight to it (batch path: no per-packet
    /// allocation or queue); without, packets queue in `pending`.
    /// Returns (packets, wire bytes) delivered to the sink.
    fn process_control_buffer_into(
        &mut self,
        mut sink: Option<&mut Vec<u8>>,
    ) -> io::Result<(u64, u64)> {
        let mut stats = (0u64, 0u64);
        loop {
            match parse_interleaved(self.control.data()) {
                Interleaved::Frame { channel, payload, consumed } => {
                    if channel == self.control.rtp_channel {
                        match sink.as_deref_mut() {
                            Some(out) => {
                                let packet = &self.control.data()[payload];
                                if let Some(ts) = strip_rtp_payload(packet) {
                                    out.extend_from_slice(ts);
                                    stats.0 += 1;
                                    stats.1 += packet.len() as u64;
                                }
                            }
                            None => {
                                let packet = self.control.data()[payload].to_vec();
                                self.control.pending.push_back(packet);
                            }
                        }
                    }
                    self.control.advance(consumed);
                }
                Interleaved::NeedMore => return Ok(stats),
                Interleaved::NotInterleaved => {
                    match self.control.consume_server_request() {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(FlowErr::Msg(e)) => {
                            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, e))
                        }
                        Err(FlowErr::Redirect(..)) => return Ok(stats),
                    }
                    match parse_response(self.control.data()) {
                        Ok(Some((resp, consumed))) => {
                            self.control.advance(consumed);
                            if let Some(session) = resp.header("Session") {
                                self.control.session_id =
                                    session.split(';').next().unwrap_or("").trim().to_string();
                            }
                            if resp.status == 401 {
                                if let Some(challenge) = resp.header("WWW-Authenticate") {
                                    if let Ok(auth) = parse_www_authenticate(challenge) {
                                        self.control.auth = auth;
                                    }
                                }
                            } else if resp.status != 200
                                && self.awaiting_keepalive
                                && self.last_keepalive_was_get_parameter
                            {
                                // GET_PARAMETER unsupported: OPTIONS from now on (C).
                                self.control.use_get_parameter = false;
                            }
                            self.awaiting_keepalive = false;
                        }
                        Ok(None) => {
                            // Incomplete message, or garbage: resync to the
                            // next '$' / "RTSP/" if one is already buffered.
                            let buf = self.control.data();
                            let starts_ok = buf.starts_with(b"RTSP/")
                                || ["ANNOUNCE", "OPTIONS", "SET_PARAMETER"]
                                    .iter()
                                    .any(|m| buf.starts_with(m.as_bytes()) || m.as_bytes().starts_with(buf));
                            if starts_ok && buf.len() <= MAX_RESPONSE_BYTES {
                                return Ok(stats);
                            }
                            let dollar = buf.iter().skip(1).position(|b| *b == b'$').map(|i| i + 1);
                            let rtsp = find_subslice(&buf[1.min(buf.len())..], b"RTSP/").map(|i| i + 1);
                            match [dollar, rtsp].into_iter().flatten().min() {
                                Some(skip) => {
                                    self.control.advance(skip);
                                }
                                None => {
                                    self.control.buf.clear();
                                    self.control.buf_pos = 0;
                                    return Ok(stats);
                                }
                            }
                        }
                        Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
                    }
                }
            }
        }
    }

    /// Receive one RTP packet (including header) into `buf`, returning
    /// its length. RTCP, keepalive responses and TCP interleaved framing
    /// are handled internally. Returns `WouldBlock` when the read
    /// timeout set by [`RtspStream::set_read_timeout`] expires.
    pub fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = self.read_timeout.map(|d| Instant::now() + d);
        loop {
            if let Some(packet) = self.control.pending.pop_front() {
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                return Ok(n);
            }
            if !self.control.data().is_empty() {
                self.process_control_buffer()?;
                if !self.control.pending.is_empty() {
                    continue;
                }
            }
            if self.control.closed && self.udp.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "RTSP server closed the control connection",
                ));
            }
            self.maybe_keepalive()?;

            // Poll wake-up: read deadline and/or next keepalive.
            let mut wake: Option<Duration> = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if !self.control.session_id.is_empty() && !self.awaiting_keepalive {
                let ka = KEEPALIVE_INTERVAL.saturating_sub(self.last_keepalive.elapsed());
                wake = Some(wake.map_or(ka, |w| w.min(ka)));
            }
            if let Some(d) = deadline {
                if Instant::now() >= d {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "RTSP read timed out"));
                }
            }

            let mut fds = vec![libc::pollfd {
                // -1: poll ignores it (dead control connection, UDP mode)
                fd: if self.control.closed { -1 } else { self.control.tcp.as_raw_fd() },
                events: libc::POLLIN,
                revents: 0,
            }];
            if let Some((rtp, rtcp)) = &self.udp {
                fds.push(libc::pollfd { fd: rtp.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                fds.push(libc::pollfd { fd: rtcp.as_raw_fd(), events: libc::POLLIN, revents: 0 });
            }
            let timeout_ms = wake.map(|w| w.as_millis().min(i32::MAX as u128) as i32).unwrap_or(-1);
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if rc == 0 {
                continue; // keepalive due or deadline; loop re-checks
            }

            // RTCP: drain and ignore.
            if fds.len() > 2 && fds[2].revents & libc::POLLIN != 0 {
                if let Some((_, rtcp)) = &self.udp {
                    let mut drain = [0u8; 2048];
                    while rtcp.recv(&mut drain).is_ok() {}
                }
            }
            // UDP RTP.
            if fds.len() > 1 && fds[1].revents & libc::POLLIN != 0 {
                if let Some((rtp, _)) = &self.udp {
                    match rtp.recv(&mut self.scratch) {
                        Ok(n) if n > 0 => {
                            if is_rtcp_packet(&self.scratch[..n]) {
                                continue;
                            }
                            let copied = n.min(buf.len());
                            buf[..copied].copy_from_slice(&self.scratch[..copied]);
                            return Ok(copied);
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            // Control connection: interleaved media / keepalive reply / EOF.
            if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let _ = self.control.tcp.set_read_timeout(Some(Duration::from_millis(100)));
                self.control.compact();
                let mut chunk = std::mem::take(&mut self.control.scratch);
                let read_result = self.control.tcp.read(&mut chunk);
                match read_result {
                    Ok(0) => {
                        self.control.scratch = chunk;
                        self.control.closed = true;
                        self.process_control_buffer()?;
                        if self.control.pending.is_empty() && self.udp.is_none() {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "RTSP server closed the control connection",
                            ));
                        }
                        // UDP mode: media may still flow; keep going until
                        // the caller's timeout (dead control fd is excluded
                        // from the poll set above).
                    }
                    Ok(n) => {
                        self.control.buf.extend_from_slice(&chunk[..n]);
                        self.control.scratch = chunk;
                        self.process_control_buffer()?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                        self.control.scratch = chunk;
                    }
                    Err(e) => {
                        self.control.scratch = chunk;
                        return Err(e);
                    }
                }
            }
        }
    }

    /// True when media arrives TCP-interleaved on the control
    /// connection (in-order by construction; no reorder needed).
    pub fn is_tcp_interleaved(&self) -> bool {
        self.udp.is_none()
    }

    /// Batch receive for TCP-interleaved streams: wait for the first
    /// packet (read timeout applies), then drain everything already
    /// available, appending stripped TS payloads directly to `out`.
    /// Returns (packets, wire bytes). One poll + large reads replace
    /// the per-packet poll/copy/queue path of `recv`.
    pub fn recv_batch(&mut self, out: &mut Vec<u8>) -> io::Result<(u64, u64)> {
        let deadline = self.read_timeout.map(|d| Instant::now() + d);
        let mut stats = (0u64, 0u64);
        // Anything already deframed/buffered first.
        while let Some(packet) = self.control.pending.pop_front() {
            if let Some(ts) = strip_rtp_payload(&packet) {
                out.extend_from_slice(ts);
                stats.0 += 1;
                stats.1 += packet.len() as u64;
            }
        }
        if !self.control.data().is_empty() {
            let s = self.process_control_buffer_into(Some(out))?;
            stats.0 += s.0;
            stats.1 += s.1;
        }
        loop {
            if self.control.closed {
                if stats.0 > 0 {
                    return Ok(stats);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "RTSP server closed the control connection",
                ));
            }
            self.maybe_keepalive()?;
            // Once we have data, only drain what is already readable.
            let wait = if stats.0 > 0 {
                Duration::ZERO
            } else {
                match deadline {
                    Some(d) => {
                        let left = d.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "RTSP read timed out",
                            ));
                        }
                        left
                    }
                    None => Duration::from_secs(3600),
                }
            };
            let mut pfd = libc::pollfd {
                fd: self.control.tcp.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe {
                libc::poll(&mut pfd, 1, wait.as_millis().min(i32::MAX as u128) as i32)
            };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if rc == 0 {
                if stats.0 > 0 {
                    return Ok(stats);
                }
                continue;
            }
            if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                continue;
            }
            let _ = self
                .control
                .tcp
                .set_read_timeout(Some(Duration::from_millis(100)));
            self.control.compact();
            let mut chunk = std::mem::take(&mut self.control.scratch);
            let read_result = self.control.tcp.read(&mut chunk);
            match read_result {
                Ok(0) => {
                    self.control.scratch = chunk;
                    self.control.closed = true;
                }
                Ok(n) => {
                    self.control.buf.extend_from_slice(&chunk[..n]);
                    self.control.scratch = chunk;
                    let s = self.process_control_buffer_into(Some(out))?;
                    stats.0 += s.0;
                    stats.1 += s.1;
                    // Keep draining while the socket stays readable,
                    // bounded so one fast stream cannot starve others.
                    if out.len() >= 256 * 1024 {
                        return Ok(stats);
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    self.control.scratch = chunk;
                    if stats.0 > 0 {
                        return Ok(stats);
                    }
                }
                Err(e) => {
                    self.control.scratch = chunk;
                    return Err(e);
                }
            }
        }
    }
}

/// Strip the RTP header (or pass direct-MP2T through), mirroring
/// channel::strip_media without the sequence number: TCP-interleaved
/// delivery is in-order, so no reorder bookkeeping is needed.
fn strip_rtp_payload(packet: &[u8]) -> Option<&[u8]> {
    if let Some(hdr) = crate::rtp::parse_rtp(packet) {
        let p = crate::rtp::payload(packet, &hdr);
        if !p.is_empty() {
            return Some(p);
        }
        return None;
    }
    if crate::rtp::looks_like_ts(packet) {
        return Some(packet);
    }
    None
}

impl Drop for RtspStream {
    fn drop(&mut self) {
        if self.control.closed {
            return;
        }
        // TEARDOWN, then briefly wait for the response/EOF (C waits with
        // a 3s timeout asynchronously; a blocking Drop caps it at 300ms
        // so it cannot stall the caller, and closing only after the
        // reply avoids RST-ing the server's response).
        let url = self.control.server_url.clone();
        let req = self.control.build_request("TEARDOWN", &url, "");
        let _ = self.control.tcp.set_write_timeout(Some(Duration::from_millis(500)));
        if self.control.tcp.write_all(req.as_bytes()).is_ok() {
            let deadline = Instant::now() + Duration::from_millis(300);
            let mut sink = [0u8; 4096];
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let _ = self.control.tcp.set_read_timeout(Some(remaining));
                match self.control.tcp.read(&mut sink) {
                    Ok(0) => break,
                    Ok(n) if find_subslice(&sink[..n], b"\r\n\r\n").is_some() => break,
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        }
        let _ = self.control.tcp.shutdown(std::net::Shutdown::Both);
    }
}

fn handshake(
    url: &str,
    cfg: &RtspConfig,
    interface_ip: Option<Ipv4Addr>,
    r2h_start: Option<&str>,
    carry_creds: Option<(String, String)>,
) -> Result<RtspStream, FlowErr> {
    let parsed = parse_rtsp_url(url)?;
    let (username, password) = if !parsed.username.is_empty() {
        (parsed.username.clone(), parsed.password.clone())
    } else {
        carry_creds.unwrap_or_default()
    };
    let timeout = cfg.timeout();
    let tcp = connect_tcp(&parsed, interface_ip, cfg.interface.as_deref(), timeout)?;
    let local = tcp.local_addr().map_err(|e| e.to_string())?;
    let peer = tcp.peer_addr().map_err(|e| e.to_string())?;
    // ZTE behaviours encode IPv4; IPv6 control connections skip them (C).
    let zte = match (local.ip(), peer.ip()) {
        (IpAddr::V4(ip), IpAddr::V4(_)) => Some((ip, local.port())),
        _ => None,
    };
    let mut control = Control {
        tcp,
        buf: Vec::new(),
        buf_pos: 0,
        scratch: vec![0u8; 65536],
        pending: VecDeque::new(),
        cseq: 1,
        session_id: String::new(),
        auth: Auth::None,
        username,
        password,
        user_agent: cfg.user_agent().to_string(),
        server_url: parsed.server_url.clone(),
        use_get_parameter: true,
        rtp_channel: 0,
        closed: false,
    };
    let server_url = parsed.server_url.clone();

    // DESCRIBE extra headers (Accept + x-NAT, in C order)
    let mut describe_extra = String::from("Accept: application/sdp\r\n");
    if let Some((ip, control_port)) = zte {
        describe_extra.push_str(&x_nat_header(ip, control_port));
    }
    // NOTE: OPTIONS+DESCRIBE pipelining was tried and reverted:
    // the ZTE edge answers OPTIONS but never the pipelined DESCRIBE,
    // so the handshake stalls until timeout. Sequential it is.
    let resp = control.request("OPTIONS", &server_url, "", timeout)?;
    expect_ok(&resp, "OPTIONS")?;
    control.use_get_parameter = match resp.header("Public") {
        Some(public) => public.to_ascii_uppercase().contains("GET_PARAMETER"),
        None => true, // try GET_PARAMETER, fall back on error (C)
    };
    let resp = control.request("DESCRIBE", &server_url, &describe_extra, timeout)?;
    expect_ok(&resp, "DESCRIBE")?;
    let sdp = String::from_utf8_lossy(&resp.body).into_owned();
    let setup_url = sdp_setup_url(&server_url, resp.header("Content-Base"), &sdp);

    // UDP pair, pinned to the control local address in ZTE mode (C).
    let bind_ip = match zte {
        Some((ip, _)) => IpAddr::V4(ip),
        None if peer.is_ipv4() => interface_ip.map(IpAddr::V4).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        None => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    let udp = bind_udp_pair(bind_ip);
    let local_rtp_port = udp.as_ref().map(|(_, _, p)| *p).unwrap_or(0);

    // SETUP (Transport + x-NAT, in C order)
    let mut extra = build_setup_transport(zte.map(|(ip, _)| ip), udp.as_ref().map(|(_, _, p)| (*p, *p + 1)));
    if let Some((ip, control_port)) = zte {
        extra.push_str(&x_nat_header(ip, control_port));
    }
    let resp = control.request("SETUP", &setup_url, &extra, timeout)?;
    expect_ok(&resp, "SETUP")?;
    let transport = resp
        .header("Transport")
        .map(parse_transport)
        .unwrap_or(TransportInfo {
            tcp: false,
            direct_mp2t: false,
            rtp_channel: 0,
            rtcp_channel: 1,
            server_rtp_port: None,
            server_rtcp_port: None,
            source: None,
        });
    control.rtp_channel = transport.rtp_channel;

    let (udp, punch_dest) = if transport.tcp {
        (None, None) // UDP sockets closed, as in C
    } else {
        let dest_ip = transport
            .source
            .as_deref()
            .and_then(|host| {
                (host, transport.server_rtp_port.unwrap_or(0))
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut it| it.find(|a| a.is_ipv4() == peer.is_ipv4()).or_else(|| it.next()))
                    .map(|a| a.ip())
            })
            .unwrap_or_else(|| peer.ip());
        let punch_dest = transport.server_rtp_port.map(|rtp_port| {
            (
                SocketAddr::new(dest_ip, rtp_port),
                transport.server_rtcp_port.map(|p| SocketAddr::new(dest_ip, p)),
            )
        });
        (udp.map(|(rtp, rtcp, _)| (rtp, rtcp)), punch_dest)
    };

    let mut stream = RtspStream {
        control,
        udp,
        direct_mp2t: transport.direct_mp2t,
        zte,
        local_rtp_port,
        punch_dest,
        read_timeout: None,
        last_keepalive: Instant::now(),
        awaiting_keepalive: false,
        last_keepalive_was_get_parameter: false,
        scratch: vec![0u8; 65536],
    };
    // Punch now that UDP is confirmed, before PLAY (C parse_transport).
    if stream.udp.is_some() {
        stream.send_punch();
    }

    // PLAY (Range: npt= from r2h-start)
    let extra = match r2h_start {
        Some(start) if !start.is_empty() => format!("Range: npt={start}-\r\n"),
        _ => String::new(),
    };
    let resp = stream.control.request("PLAY", &server_url, &extra, timeout)?;
    expect_ok(&resp, "PLAY")?;
    stream.last_keepalive = Instant::now();
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn url_parsing() {
        let u = parse_rtsp_url("rtsp://example.com/live?playseek=1").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 554);
        assert_eq!(u.server_url, "rtsp://example.com/live?playseek=1");

        let u = parse_rtsp_url("rtsp://user:p%40ss@10.0.0.1:8554/a/b").unwrap();
        assert_eq!(u.username, "user");
        assert_eq!(u.password, "p@ss");
        assert_eq!(u.server_url, "rtsp://10.0.0.1:8554/a/b");

        let u = parse_rtsp_url("rtsp://[2001:db8::1]/live").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.server_url, "rtsp://[2001:db8::1]/live");

        let u = parse_rtsp_url("rtsp://host:554?query=1").unwrap();
        assert_eq!(u.server_url, "rtsp://host/?query=1");

        assert!(parse_rtsp_url("http://host/live").is_err());
        assert!(parse_rtsp_url("rtsp:///live").is_err());
    }

    #[test]
    fn catchup_url_building() {
        // Append playseek: '?' when base has no query, '&' when it has.
        assert_eq!(
            build_rtsp_url("rtsp://h/live", "playseek=20260101120000-20260101130000"),
            "rtsp://h/live?playseek=20260101120000-20260101130000"
        );
        assert_eq!(
            build_rtsp_url("rtsp://h/live?token=abc", "?playseek=20260101120000-"),
            "rtsp://h/live?token=abc&playseek=20260101120000-"
        );
        // Override semantics: client playseek replaces configured one.
        assert_eq!(
            build_rtsp_url("rtsp://h/live?playseek=old&x=1", "playseek=new"),
            "rtsp://h/live?x=1&playseek=new"
        );
        // r2h-* control params stripped, other params merged.
        assert_eq!(
            build_rtsp_url("rtsp://h/live", "r2h-token=t&foo=bar&r2h-seek-mode=range"),
            "rtsp://h/live?foo=bar"
        );
        // r2h-start kept for open() to turn into Range: npt=.
        assert_eq!(
            build_rtsp_url("rtsp://h/live", "r2h-start=60"),
            "rtsp://h/live?r2h-start=60"
        );
        // Empty query: base unchanged.
        assert_eq!(build_rtsp_url("rtsp://h/live?x=1", ""), "rtsp://h/live?x=1");
    }

    #[test]
    fn catchup_seek_conversion() {
        // UTC+8 wall clock -> UTC.
        assert_eq!(
            build_rtsp_url(
                "rtsp://h/live",
                "playseek=20260101120000-20260101130000&r2h-seek-tz=UTC+8"
            ),
            "rtsp://h/live?playseek=20260101040000-20260101050000"
        );
        // Offset only (begin,end), tvdr name.
        assert_eq!(
            build_rtsp_url("rtsp://h/live", "tvdr=20260101120000-20260101130000&r2h-seek-offset=-60,60"),
            "rtsp://h/live?tvdr=20260101115900-20260101130100"
        );
        // Custom seek parameter name.
        assert_eq!(
            build_rtsp_url(
                "rtsp://h/live",
                "begin=20260101120000&r2h-seek-name=begin&r2h-seek-tz=UTC-5"
            ),
            "rtsp://h/live?begin=20260101170000"
        );
        // Own zone suffix preserved, space encoded (C behaviour).
        assert_eq!(
            build_rtsp_url("rtsp://h/live", "playseek=20260101120000%20+0800&r2h-seek-tz=UTC+8"),
            "rtsp://h/live?playseek=20260101120000%20+0800"
        );
        // Unfilled template placeholder passes through untouched.
        assert_eq!(
            build_rtsp_url("rtsp://h/live?playseek={utc:YmdHMS}-{utcend:YmdHMS}", ""),
            "rtsp://h/live?playseek={utc:YmdHMS}-{utcend:YmdHMS}"
        );
        // Epoch + offset.
        assert_eq!(convert_seek_value("1700000000-1700003600", 0, 10, -10), "1700000010-1700003590");
        // Civil conversion round trip across a leap day.
        let ts = civil_to_epoch(2024, 2, 29, 23, 59, 58);
        assert_eq!(epoch_to_civil(ts + 2), (2024, 3, 1, 0, 0, 0));
    }

    #[test]
    fn r2h_start_extraction() {
        let (url, start) = extract_r2h_start("rtsp://h/live?x=1&r2h-start=90&r2h-start=5");
        assert_eq!(url, "rtsp://h/live?x=1");
        assert_eq!(start.as_deref(), Some("90"));
        let (url, start) = extract_r2h_start("rtsp://h/live");
        assert_eq!(url, "rtsp://h/live");
        assert_eq!(start, None);
    }

    #[test]
    fn sdp_control_resolution() {
        let sdp = "v=0\r\na=control:*\r\nm=video 0 RTP/AVP 33\r\na=control:track1\r\n";
        assert_eq!(
            sdp_setup_url("rtsp://h/live?playseek=1", Some("rtsp://h/live/"), sdp),
            "rtsp://h/live/track1"
        );
        // No Content-Base: replace last path segment, drop query.
        assert_eq!(
            sdp_setup_url("rtsp://h/a/live?playseek=1", None, sdp),
            "rtsp://h/a/track1"
        );
        // Absolute control URL.
        let sdp_abs = "m=video 0 RTP/AVP 33\r\na=control:rtsp://other/track9\r\n";
        assert_eq!(sdp_setup_url("rtsp://h/live", None, sdp_abs), "rtsp://other/track9");
        // Aggregate / missing control: aggregate URL.
        assert_eq!(sdp_setup_url("rtsp://h/live", None, "a=control:*\r\n"), "rtsp://h/live");
        assert_eq!(sdp_setup_url("rtsp://h/live", None, "v=0\r\n"), "rtsp://h/live");
    }

    #[test]
    fn response_parsing() {
        let raw = b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Length: 5\r\nSession: abc;timeout=60\r\n\r\nhelloREST";
        let (resp, consumed) = parse_response(raw).unwrap().unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("cseq"), Some("2"));
        assert_eq!(resp.body, b"hello");
        assert_eq!(&raw[consumed..], b"REST");
        // Incomplete body / header.
        assert!(parse_response(&raw[..raw.len() - 6]).unwrap().is_none());
        assert!(parse_response(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n").unwrap().is_none());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\n").is_err());
    }

    #[test]
    fn x_nat_and_transport_bytes() {
        // Byte-identical to C: "x-NAT: %s:%u\r\n"
        assert_eq!(x_nat_header(Ipv4Addr::new(10, 0, 0, 2), 54321), "x-NAT: 10.0.0.2:54321\r\n");
        assert_eq!(
            build_setup_transport(Some(Ipv4Addr::new(10, 0, 0, 2)), Some((10000, 10001))),
            "Transport: MP2T/RTP/TCP;unicast;interleaved=0-1,MP2T/TCP;unicast;interleaved=0-1,\
             RTP/AVP/TCP;unicast;interleaved=0-1,\
             MP2T/RTP/UDP;unicast;client_address=10.0.0.2;client_port=10000-10001;mode=PLAY,\
             MP2T/UDP;unicast;client_address=10.0.0.2;client_port=10000-10001;mode=PLAY,\
             RTP/AVP;unicast;client_address=10.0.0.2;client_port=10000-10001;mode=PLAY\r\n"
        );
        // IPv6 / non-ZTE: no client_address, no mode=PLAY.
        assert_eq!(
            build_setup_transport(None, Some((10000, 10001))),
            "Transport: MP2T/RTP/TCP;unicast;interleaved=0-1,MP2T/TCP;unicast;interleaved=0-1,\
             RTP/AVP/TCP;unicast;interleaved=0-1,\
             MP2T/RTP/UDP;unicast;client_port=10000-10001,\
             MP2T/UDP;unicast;client_port=10000-10001,\
             RTP/AVP;unicast;client_port=10000-10001\r\n"
        );
        // UDP bind failed: TCP only (C offer_tcp=1, offer_udp=0).
        assert_eq!(
            build_setup_transport(Some(Ipv4Addr::new(10, 0, 0, 2)), None),
            "Transport: MP2T/RTP/TCP;unicast;interleaved=0-1,MP2T/TCP;unicast;interleaved=0-1,\
             RTP/AVP/TCP;unicast;interleaved=0-1\r\n"
        );
    }

    #[test]
    fn zxv10_punch_bytes() {
        let pk = zxv10_punch_packet(Ipv4Addr::new(192, 168, 1, 5), 10000, 54321);
        assert_eq!(pk.len(), 84);
        assert_eq!(&pk[..8], b"ZXV10STB");
        assert_eq!(&pk[8..12], &[0x7f, 0xff, 0xff, 0xff]);
        assert_eq!(&pk[12..16], &[192, 168, 1, 5]);
        assert_eq!(&pk[16..18], &10000u16.to_be_bytes());
        assert_eq!(&pk[18..20], &54321u16.to_be_bytes());
        assert!(pk[20..].iter().all(|b| *b == 0));
        assert_eq!(rtcp_rr_packet(), [0x80, 201, 0, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn transport_response_parsing() {
        let t = parse_transport("MP2T/RTP/UDP;unicast;client_port=10000-10001;server_port=6970-6971;source=10.0.0.1");
        assert!(!t.tcp && !t.direct_mp2t);
        assert_eq!(t.server_rtp_port, Some(6970));
        assert_eq!(t.server_rtcp_port, Some(6971));
        assert_eq!(t.source.as_deref(), Some("10.0.0.1"));

        let t = parse_transport("RTP/AVP/TCP;unicast;interleaved=2-3");
        assert!(t.tcp && !t.direct_mp2t);
        assert_eq!((t.rtp_channel, t.rtcp_channel), (2, 3));

        let t = parse_transport("MP2T/UDP;unicast;server_port=6970");
        assert!(!t.tcp && t.direct_mp2t);
        assert_eq!(t.server_rtcp_port, Some(6971));
    }

    #[test]
    fn interleaved_deframing() {
        let mut buf = vec![b'$', 0, 0, 4, 0x80, 0x21, 0, 1, b'$', 1, 0, 2, 9, 9];
        match parse_interleaved(&buf) {
            Interleaved::Frame { channel, payload, consumed } => {
                assert_eq!(channel, 0);
                assert_eq!(&buf[payload], &[0x80, 0x21, 0, 1]);
                assert_eq!(consumed, 8);
                buf.drain(..consumed);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(parse_interleaved(&buf), Interleaved::Frame { channel: 1, .. }));
        assert_eq!(parse_interleaved(&[b'$', 0, 0]), Interleaved::NeedMore);
        assert_eq!(parse_interleaved(&[b'$', 0, 0, 9, 1]), Interleaved::NeedMore);
        assert_eq!(parse_interleaved(b"RTSP/1.0"), Interleaved::NotInterleaved);
    }

    #[test]
    fn auth_headers() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(
            authorization_header(&Auth::None, "user", "pass", "OPTIONS", "rtsp://h/live"),
            "Authorization: Basic dXNlcjpwYXNz\r\n"
        );
        // No password: C sends no Authorization at all.
        assert_eq!(authorization_header(&Auth::Basic, "user", "", "OPTIONS", "rtsp://h/live"), "");
        let auth = parse_www_authenticate(
            "Digest realm=\"testrealm@host.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"xyz\"",
        )
        .unwrap();
        assert_eq!(
            authorization_header(&auth, "Mufasa", "Circle Of Life", "DESCRIBE", "rtsp://example.com/movie"),
            "Authorization: Digest username=\"Mufasa\", realm=\"testrealm@host.com\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", uri=\"rtsp://example.com/movie\", \
             response=\"3cc8eb5517ee7b7a1bea259e29637e33\", opaque=\"xyz\"\r\n"
        );
        assert_eq!(parse_www_authenticate("Basic realm=\"x\"").unwrap(), Auth::Basic);
        assert!(parse_www_authenticate("Negotiate").is_err());
    }

    #[test]
    fn stun_codec() {
        let req = stun_binding_request([7u8; 12]);
        assert_eq!(&req[..8], &[0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42]);
        assert!(stun_is_stun_packet(&req));
        assert!(!stun_is_stun_packet(&[0x80, 0x21, 0, 0]));
        // XOR-MAPPED-ADDRESS for 1.2.3.4:12345.
        let mut resp = vec![0x01, 0x01, 0, 12, 0x21, 0x12, 0xA4, 0x42];
        resp.extend_from_slice(&[7u8; 12]);
        let xport = 12345u16 ^ 0x2112;
        let xip = [1 ^ 0x21, 2 ^ 0x12, 3 ^ 0xA4, 4 ^ 0x42];
        resp.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 1, (xport >> 8) as u8, xport as u8]);
        resp.extend_from_slice(&xip);
        assert_eq!(stun_parse_response(&resp), Some((Ipv4Addr::new(1, 2, 3, 4), 12345)));
    }

    // --- integration: local fake RTSP servers ---

    fn read_request(reader: &mut BufReader<TcpStream>) -> Option<String> {
        let mut req = String::new();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return None,
                Ok(_) => {
                    let done = line == "\r\n";
                    req.push_str(&line);
                    if done {
                        return Some(req);
                    }
                }
            }
        }
    }

    fn cseq_of(req: &str) -> &str {
        req.lines()
            .find_map(|l| l.strip_prefix("CSeq: "))
            .unwrap_or("0")
    }

    fn test_cfg() -> RtspConfig {
        RtspConfig {
            user_agent: "Lavf/60.16.100".to_string(),
            interface: None,
            connect_timeout: Duration::from_secs(3),
        }
    }

    #[test]
    fn integration_udp_zte_xnat_and_punch() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let media = UdpSocket::bind("127.0.0.1:0").unwrap();
        let media_port = media.local_addr().unwrap().port();
        let media_send = media.try_clone().unwrap();
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let req_log = requests.clone();

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut client_rtp_port = 0u16;
            while let Some(req) = read_request(&mut reader) {
                let method = req.split_whitespace().next().unwrap_or("").to_string();
                req_log.lock().unwrap().push(req.clone());
                let cseq = cseq_of(&req).to_string();
                match method.as_str() {
                    "OPTIONS" => write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, GET_PARAMETER\r\n\r\n").unwrap(),
                    "DESCRIBE" => {
                        let sdp = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=live\r\na=control:*\r\nm=video 0 RTP/AVP 33\r\na=rtpmap:33 MP2T/90000\r\na=control:track1\r\n";
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Base: rtsp://127.0.0.1:{port}/live/\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}", sdp.len()).unwrap();
                    }
                    "SETUP" => {
                        let cp = req.split("client_port=").nth(1).unwrap();
                        client_rtp_port = cp.split('-').next().unwrap().parse().unwrap();
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: sess42;timeout=60\r\nTransport: MP2T/RTP/UDP;unicast;client_port={client_rtp_port}-{};server_port={media_port}-{};source=127.0.0.1\r\n\r\n", client_rtp_port + 1, media_port + 1).unwrap();
                    }
                    "PLAY" => {
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: sess42\r\n\r\n").unwrap();
                        let mut rtp = vec![0x80, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                        rtp.extend_from_slice(&[0x47, 0x40, 0x00, 0x10]);
                        let _ = media_send.send_to(&rtp, ("127.0.0.1", client_rtp_port));
                    }
                    "TEARDOWN" => {
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n").unwrap();
                        break;
                    }
                    _ => write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n").unwrap(),
                }
            }
        });

        // Probe UDP availability against a throwaway sink, NOT the media
        // socket: a probe datagram queued there would be mistaken for the
        // punch packet below.
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sink_port = sink.local_addr().unwrap().port();
        let udp_blocked = UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.send_to(b"probe", ("127.0.0.1", sink_port)))
            .is_err();
        if udp_blocked {
            eprintln!("skipping UDP media/punch assertions: UDP sendto blocked in this environment");
        }

        let url = format!("rtsp://127.0.0.1:{port}/live");
        let mut stream = RtspStream::open(&url, "playseek=20260101120000-20260101130000", &test_cfg()).unwrap();
        assert!(!stream.transport_is_direct_mp2t());
        let mut punch = [0u8; 128];
        if !udp_blocked {
            stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 2048];
            let n = stream.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], &[0x80, 0x21, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x47, 0x40, 0, 0x10]);

            // The ZXV10STB punch must have arrived at the media port.
            media.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let pn = loop {
                let (pn, _) = media.recv_from(&mut punch).unwrap();
                if pn >= 8 && &punch[..8] == b"ZXV10STB" {
                    break pn;
                }
            };
            assert_eq!(pn, 84);
            assert_eq!(&punch[..8], b"ZXV10STB");
            assert_eq!(&punch[12..16], &[127, 0, 0, 1]);
        }

        drop(stream);
        server.join().unwrap();
        let reqs = requests.lock().unwrap();
        assert_eq!(reqs.len(), 5); // OPTIONS DESCRIBE SETUP PLAY TEARDOWN
        assert!(!reqs[0].contains("x-NAT"), "OPTIONS must not carry x-NAT: {}", reqs[0]);
        assert!(reqs[1].contains("Accept: application/sdp\r\nx-NAT: 127.0.0.1:"), "{}", reqs[1]);
        assert!(reqs[1].contains("playseek=20260101120000-20260101130000"), "{}", reqs[1]);
        assert!(reqs[2].starts_with(&format!("SETUP rtsp://127.0.0.1:{port}/live/track1 ")), "{}", reqs[2]);
        assert!(reqs[2].contains("client_address=127.0.0.1;client_port="), "{}", reqs[2]);
        assert!(reqs[2].contains(";mode=PLAY"), "{}", reqs[2]);
        assert!(reqs[2].contains("\r\nx-NAT: 127.0.0.1:"), "{}", reqs[2]);
        assert!(reqs[3].contains("Session: sess42\r\n"), "{}", reqs[3]);
        assert!(reqs.iter().all(|r| r.contains("User-Agent: Lavf/60.16.100\r\n")));
        if !udp_blocked {
            // Punch RTP port == advertised client_port; control port == x-NAT port.
            let client_port: u16 = reqs[2].split("client_port=").nth(1).unwrap().split('-').next().unwrap().parse().unwrap();
            assert_eq!(u16::from_be_bytes([punch[16], punch[17]]), client_port);
            let xnat_port: u16 = reqs[2].split("x-NAT: 127.0.0.1:").nth(1).unwrap().split("\r\n").next().unwrap().parse().unwrap();
            assert_eq!(u16::from_be_bytes([punch[18], punch[19]]), xnat_port);
        }
    }

    #[test]
    fn integration_tcp_interleaved_and_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            while let Some(req) = read_request(&mut reader) {
                let method = req.split_whitespace().next().unwrap_or("").to_string();
                let cseq = cseq_of(&req).to_string();
                match method.as_str() {
                    "DESCRIBE" => {
                        let sdp = "v=0\r\nm=video 0 RTP/AVP 33\r\na=control:track1\r\n";
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n\r\n{sdp}", sdp.len()).unwrap();
                    }
                    "SETUP" => write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: s1\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n").unwrap(),
                    "PLAY" => {
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: s1\r\n\r\n").unwrap();
                        // RTCP on ch1 (skipped), then two RTP packets on ch0.
                        let mut frames = vec![b'$', 1, 0, 8, 0x80, 201, 0, 1, 0, 0, 0, 0];
                        frames.extend_from_slice(&[b'$', 0, 0, 4, 0x80, 0x21, 0, 1]);
                        frames.extend_from_slice(&[b'$', 0, 0, 4, 0x80, 0x21, 0, 2]);
                        writer.write_all(&frames).unwrap();
                    }
                    "TEARDOWN" => break,
                    _ => write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n").unwrap(),
                }
            }
        });

        let url = format!("rtsp://127.0.0.1:{port}/live");
        let mut stream = RtspStream::open(&url, "", &test_cfg()).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = [0u8; 2048];
        let n = stream.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x80, 0x21, 0, 1]);
        let n = stream.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x80, 0x21, 0, 2]);
        stream.set_read_timeout(Some(Duration::from_millis(150)));
        let err = stream.recv(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(stream);
        server.join().unwrap();
    }

    #[test]
    fn integration_digest_auth_and_redirect() {
        // Second server: the redirect target, TCP interleaved, one packet.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let server2 = std::thread::spawn(move || {
            let (stream, _) = listener2.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            while let Some(req) = read_request(&mut reader) {
                let method = req.split_whitespace().next().unwrap_or("").to_string();
                let cseq = cseq_of(&req).to_string();
                match method.as_str() {
                    "DESCRIBE" => {
                        let sdp = "v=0\r\nm=video 0 RTP/AVP 33\r\na=control:t\r\n";
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n\r\n{sdp}", sdp.len()).unwrap();
                    }
                    "SETUP" => write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: s2\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n").unwrap(),
                    "PLAY" => {
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: s2\r\n\r\n").unwrap();
                        writer.write_all(&[b'$', 0, 0, 4, 0x80, 0x21, 0, 7]).unwrap();
                    }
                    "TEARDOWN" => break,
                    _ => write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n").unwrap(),
                }
            }
        });

        // First server: 401 Digest on OPTIONS, then 302 to server2.
        let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_log = seen.clone();
        let server1 = std::thread::spawn(move || {
            let (stream, _) = listener1.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut challenged = false;
            while let Some(req) = read_request(&mut reader) {
                seen_log.lock().unwrap().push(req.clone());
                let cseq = cseq_of(&req).to_string();
                if !challenged {
                    challenged = true;
                    write!(writer, "RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm=\"iptv\", nonce=\"abc123\"\r\n\r\n").unwrap();
                } else {
                    write!(writer, "RTSP/1.0 302 Moved\r\nCSeq: {cseq}\r\nLocation: rtsp://127.0.0.1:{port2}/live2\r\n\r\n").unwrap();
                    break;
                }
            }
        });

        let url = format!("rtsp://user:pass@127.0.0.1:{port1}/live");
        let mut stream = RtspStream::open(&url, "", &test_cfg()).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = [0u8; 2048];
        let n = stream.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x80, 0x21, 0, 7]);
        drop(stream);
        server1.join().unwrap();
        server2.join().unwrap();
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        // First attempt: preemptive Basic. Retry: Digest for OPTIONS + uri.
        assert!(reqs[0].contains("Authorization: Basic dXNlcjpwYXNz\r\n"), "{}", reqs[0]);
        assert!(reqs[1].contains("Authorization: Digest username=\"user\", realm=\"iptv\", nonce=\"abc123\""), "{}", reqs[1]);
    }
    #[test]
    fn integration_tcp_recv_batch_strips_and_coalesces() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            while let Some(req) = read_request(&mut reader) {
                let method = req.split_whitespace().next().unwrap_or("").to_string();
                let cseq = cseq_of(&req).to_string();
                match method.as_str() {
                    "DESCRIBE" => {
                        let sdp = "v=0\r\nm=video 0 RTP/AVP 33\r\na=control:t\r\n";
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n\r\n{sdp}", sdp.len()).unwrap();
                    }
                    "SETUP" => write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: s1\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n").unwrap(),
                    "PLAY" => {
                        write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: s1\r\n\r\n").unwrap();
                        // Two RTP packets with TS payload, one write;
                        // second frame split across writes.
                        let mut frames = vec![b'$', 0, 0, 16, 0x80, 0x21, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
                        frames.extend_from_slice(&[0x47, 0x40, 0x00, 0x10]);
                        frames.extend_from_slice(&[b'$', 0, 0, 16, 0x80, 0x21, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0x47]);
                        writer.write_all(&frames).unwrap();
                        writer.write_all(&[0x40, 0x00, 0x11]).unwrap();
                    }
                    "TEARDOWN" => break,
                    _ => write!(writer, "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n").unwrap(),
                }
            }
        });
        let url = format!("rtsp://127.0.0.1:{port}/live");
        let mut stream = RtspStream::open(&url, "", &test_cfg()).unwrap();
        assert!(stream.is_tcp_interleaved());
        stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut out = Vec::new();
        let mut packets = 0;
        while out.len() < 8 {
            let (p, _b) = stream.recv_batch(&mut out).unwrap();
            packets += p;
        }
        assert_eq!(packets, 2);
        assert_eq!(out, vec![0x47, 0x40, 0x00, 0x10, 0x47, 0x40, 0x00, 0x11]);
        stream.set_read_timeout(Some(Duration::from_millis(150)));
        let err = stream.recv_batch(&mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(stream);
        server.join().unwrap();
    }
}
