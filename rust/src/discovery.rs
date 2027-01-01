//! LAN discovery protocols: HDHomeRun emulation + SSDP/DLNA (DMS) basics.
//!
//! Pure functions only (std only, no sockets): the caller owns UDP/TCP I/O,
//! routing and authentication, and feeds these builders with the base URL
//! that is reachable from the LAN.
//!
//! Behaviour follows the C implementation where it exists:
//! - HDHomeRun HTTP API (`src/hdhomerun.c`): `discover.json`, `lineup.json`,
//!   `lineup_status.json`, `lineup.post`, `device.xml`, `auto/v<number>` at
//!   the root of the app path (or under `hdhomerun/<key>/` with a token).
//!   The C version has **no** UDP 65001 discovery; clients add the device
//!   manually. [`hdhomerun_discovery_reply`] implements the public
//!   libhdhomerun binary protocol so auto-discovery can be added.
//! - DLNA DMS (`src/dms.c`): description at `dlna/device.xml`, SCPDs at
//!   `dlna/ContentDirectory.xml` / `dlna/ConnectionManager.xml`, control at
//!   `dlna/control/<service>`, events at `dlna/event/<service>`, icon at
//!   `dlna/icon.png`. Browse groups channels by `group-title`
//!   (`;`-separated groups list a channel in each folder), ungrouped
//!   channels follow the folders at the root (`src/dms_catalog.c`).
//! - SSDP (`src/ssdp.c`): multicast 239.255.255.250:1900, `max-age=1800`,
//!   announcing `upnp:rootdevice`, `uuid:<uuid>` and the three device /
//!   service types in [`SSDP_DEVICE_TYPES`], LOCATION pointing at
//!   `dlna/device.xml`.
//!
//! Known simplifications versus C (the fixed API has no room for more):
//! - `TunerCount` is the C default `maxclients` (5), not the live setting.
//! - Guide numbers / channel numbers are the 1-based playlist position;
//!   C uses the playlist's own channel number and a stable channel id in
//!   the stream URL. Here the caller supplies the final stream URL.
//! - Browse has no paging (StartingIndex/RequestedCount), no Filter, no
//!   Search, no multi-source channel folders, and `UpdateID` is a hash of
//!   the channel list instead of an event counter. Unknown object ids get
//!   a SOAP fault 701 like C.
//! - The description omits `presentationURL` (no web player route is known
//!   here) and uses absolute service URLs where C uses app-prefix-relative
//!   ones. The caller must still serve the SCPD/control/event/icon URLs
//!   the description advertises (event subscription may 404/405; most
//!   players tolerate that, they just will not get change notifications).
//! - [`hdhomerun_discovery_reply`] cannot include BASE_URL/LINEUP_URL tags:
//!   the signature carries no LAN IP or base URL, and a fabricated host
//!   would be worse than omitting them (clients then fall back to
//!   `http://<reply source IP>`, i.e. port 80). Its device id is a fixed
//!   stable value ([`hdhomerun_device_id`]); use the same id in
//!   `discover.json`, and note two instances on one LAN would collide
//!   until the signature grows a seed/base-url parameter.

use std::time::{SystemTime, UNIX_EPOCH};

/// One channel as the discovery protocols present it. `url` is the final
/// stream URL handed to clients; `group_title` may hold several
/// `;`-separated groups (C behaviour) or be empty for ungrouped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    pub name: String,
    pub group_title: String,
    pub url: String,
    pub logo: Option<String>,
}

/// SSDP multicast group (C `SSDP_ADDRESS`).
pub const SSDP_MULTICAST_ADDR: &str = "239.255.255.250";
/// SSDP UDP port (C `SSDP_PORT`).
pub const SSDP_PORT: u16 = 1900;
/// SSDP announcement lifetime in seconds (C `MAX_AGE_SEC`).
pub const SSDP_MAX_AGE: u32 = 1800;
/// Root device target announced in addition to the uuid and the types.
pub const SSDP_ROOT_DEVICE: &str = "upnp:rootdevice";
/// DLNA device type (C `DEVICE_TYPE` in dms.c).
pub const DLNA_DEVICE_TYPE: &str = "urn:schemas-upnp-org:device:MediaServer:1";
/// ContentDirectory service type.
pub const CONTENT_DIRECTORY_TYPE: &str = "urn:schemas-upnp-org:service:ContentDirectory:1";
/// ConnectionManager service type.
pub const CONNECTION_MANAGER_TYPE: &str = "urn:schemas-upnp-org:service:ConnectionManager:1";
/// Types C announces for the DMS, besides `upnp:rootdevice` and
/// `uuid:<uuid>` (five NOTIFY / search-response messages in total).
pub const SSDP_DEVICE_TYPES: [&str; 3] =
    [DLNA_DEVICE_TYPE, CONTENT_DIRECTORY_TYPE, CONNECTION_MANAGER_TYPE];
/// Description path relative to the base URL (C `DESCRIPTION_PATH`);
/// SSDP LOCATION is `<base_url>/dlna/device.xml`.
pub const DLNA_DESCRIPTION_PATH: &str = "dlna/device.xml";
/// HDHomeRun discovery UDP port (libhdhomerun). Not implemented by C.
pub const HDHOMERUN_DISCOVER_UDP_PORT: u16 = 65001;

// C hdhomerun.c identity: a widely emulated model without the legacy
// control protocol.
const HDHR_MANUFACTURER: &str = "Silicondust";
const HDHR_MODEL: &str = "HDTC-2US";
const HDHR_FIRMWARE_NAME: &str = "hdhomeruntc_atsc";
const HDHR_FIRMWARE_VERSION: &str = "20150826";
/// C reports `config.maxclients` (default 5) as the tuner count.
const HDHR_TUNER_COUNT: u32 = 5;

// C upnp_didl.h: live MPEG-TS, no DLNA profile claimed.
const UPNP_LIVE_PROTOCOL_INFO: &str = "http-get:*:video/mpeg:DLNA.ORG_OP=00;DLNA.ORG_CI=0;\
DLNA.ORG_FLAGS=8D100000000000000000000000000000";
const DIDL_CLASS_CONTAINER: &str = "object.container.storageFolder";
const DIDL_CLASS_LIVE_ITEM: &str = "object.item.videoItem.videoBroadcast";

// ---------------------------------------------------------------------------
// Escaping
// ---------------------------------------------------------------------------

/// JSON string escaping, byte-for-byte the C `json_escape_string` rules:
/// `"` `\` and the short escapes, `<` `>` `&` as `\u00xx` (so the result is
/// safe to embed in HTML), other control characters as `\u00xx`.
fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// XML escaping like C `upnp_buf_append_xml`: the five entities, and
/// characters XML 1.0 forbids become U+FFFD.
fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

fn xml_element(name: &str, value: &str) -> String {
    format!("<{name}>{}</{name}>", xml_escape(value))
}

/// Base URL without trailing slash(es), so `format!("{base}/lineup.json")`
/// never doubles the slash. An empty base stays empty (root-relative URLs).
fn trim_base(base_url: &str) -> &str {
    base_url.trim_end_matches('/')
}

// ---------------------------------------------------------------------------
// HDHomeRun HTTP API
// ---------------------------------------------------------------------------

/// `discover.json` body. `base_url` is the device base clients should use
/// (C: `http://<host>[:port][/prefix]`, plus `/hdhomerun/<key>` when a
/// token is set); `device_id` is 8 hex digits, see [`hdhomerun_device_id`].
pub fn hdhomerun_discover_json(base_url: &str, friendly_name: &str, device_id: &str) -> String {
    let base = trim_base(base_url);
    let fields: [(&str, String); 9] = [
        ("FriendlyName", friendly_name.to_string()),
        ("Manufacturer", HDHR_MANUFACTURER.to_string()),
        ("ModelNumber", HDHR_MODEL.to_string()),
        ("FirmwareName", HDHR_FIRMWARE_NAME.to_string()),
        ("FirmwareVersion", HDHR_FIRMWARE_VERSION.to_string()),
        ("DeviceID", device_id.to_string()),
        ("DeviceAuth", String::new()),
        ("BaseURL", base.to_string()),
        ("LineupURL", format!("{base}/lineup.json")),
    ];
    let mut out = String::from("{");
    for (i, (name, value)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("\"{name}\":\"{}\"", json_escape(value)));
    }
    out.push_str(&format!(",\"TunerCount\":{HDHR_TUNER_COUNT}}}"));
    out
}

/// `lineup.json` body: GuideNumber is the 1-based position (C uses the
/// playlist channel number, which this API does not carry).
pub fn hdhomerun_lineup_json(channels: &[ChannelInfo]) -> String {
    let mut out = String::from("[");
    for (i, channel) in channels.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"GuideNumber\":\"{}\",\"GuideName\":\"{}\",\"URL\":\"{}\"}}",
            i + 1,
            json_escape(&channel.name),
            json_escape(&channel.url)
        ));
    }
    out.push(']');
    out
}

/// `lineup_status.json` body (extra beyond the agreed API; C reports
/// `ScanInProgress:1` only while the first external M3U load is pending,
/// which the caller can special-case if it tracks that state).
pub fn hdhomerun_lineup_status_json() -> String {
    "{\"ScanInProgress\":0,\"ScanPossible\":1,\"Source\":\"Cable\",\"SourceList\":[\"Cable\"]}"
        .to_string()
}

/// The device id [`hdhomerun_discovery_reply`] announces, as 8 uppercase
/// hex digits for `discover.json`. Derived like C `device_id()` (prefix
/// 0x105, checksum nibble libhdhomerun verifies) but from a fixed hash:
/// C mixes in the machine identity, which this API does not receive.
pub fn hdhomerun_device_id() -> String {
    format!("{:08X}", hdhr_device_id_value())
}

fn hdhr_device_id_value() -> u32 {
    // C: lan_device_hash("hdhomerun") = MD5("rtp2httpd-device\0" + role +
    // "\0" + machine seed). No seed is available here, so the seed is empty.
    let hash = md5(b"rtp2httpd-device\0hdhomerun\0");
    let lookup: [u32; 16] = [0xA, 0x5, 0xF, 0x6, 0x7, 0xC, 0x1, 0xB, 0x9, 0x2, 0x8, 0xD, 0x4, 0x3, 0xE, 0x0];
    let mut id: u32 = (0x105u32 << 20) | ((hash[0] as u32) << 12) | ((hash[1] as u32) << 4);
    let mut checksum: u32 = 0;
    let mut shift = 28;
    while shift > 0 {
        checksum ^= lookup[((id >> shift) & 0x0F) as usize];
        checksum ^= (id >> (shift - 4)) & 0x0F;
        shift -= 8;
    }
    id |= checksum;
    id
}

// ---------------------------------------------------------------------------
// DLNA DMS description + ContentDirectory Browse
// ---------------------------------------------------------------------------

/// DLNA device description (`dlna/device.xml`). `uuid` is the bare UUID
/// (a leading `uuid:` is tolerated and not doubled).
pub fn dlna_description_xml(base_url: &str, friendly_name: &str, uuid: &str) -> String {
    let base = trim_base(base_url);
    let uuid = uuid.strip_prefix("uuid:").unwrap_or(uuid);
    let mut out = String::new();
    out.push_str(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
         <root xmlns=\"urn:schemas-upnp-org:device-1-0\" \
         xmlns:dlna=\"urn:schemas-dlna-org:device-1-0\">\
         <specVersion><major>1</major><minor>0</minor></specVersion><device>",
    );
    out.push_str(&xml_element("deviceType", DLNA_DEVICE_TYPE));
    out.push_str(&xml_element("friendlyName", friendly_name));
    out.push_str(
        "<manufacturer>rtp2httpd</manufacturer>\
         <manufacturerURL>https://github.com/stackia/rtp2httpd</manufacturerURL>\
         <modelDescription>IPTV media server</modelDescription>\
         <modelName>rtp2httpd</modelName>",
    );
    out.push_str(&xml_element("modelNumber", env!("CARGO_PKG_VERSION")));
    out.push_str(&xml_element("UDN", &format!("uuid:{uuid}")));
    out.push_str("<dlna:X_DLNADOC>DMS-1.50</dlna:X_DLNADOC>");
    out.push_str(
        "<iconList><icon><mimetype>image/png</mimetype><width>192</width>\
         <height>192</height><depth>8</depth>",
    );
    out.push_str(&xml_element("url", &format!("{base}/dlna/icon.png")));
    out.push_str("</icon></iconList><serviceList>");
    for name in ["ContentDirectory", "ConnectionManager"] {
        out.push_str(&format!(
            "<service><serviceType>urn:schemas-upnp-org:service:{name}:1</serviceType>\
             <serviceId>urn:upnp-org:serviceId:{name}</serviceId>"
        ));
        out.push_str(&xml_element("SCPDURL", &format!("{base}/dlna/{name}.xml")));
        out.push_str(&xml_element(
            "controlURL",
            &format!("{base}/dlna/control/{name}"),
        ));
        out.push_str(&xml_element(
            "eventSubURL",
            &format!("{base}/dlna/event/{name}"),
        ));
        out.push_str("</service>");
    }
    out.push_str("</serviceList></device></root>\r\n");
    out
}

/// Groups of one channel: `group_title` split on `;`, trimmed, non-empty.
fn channel_groups(channel: &ChannelInfo) -> Vec<&str> {
    channel
        .group_title
        .split(';')
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .collect()
}

/// All group names in first-appearance order (C keeps playlist order).
fn group_names(channels: &[ChannelInfo]) -> Vec<&str> {
    let mut groups: Vec<&str> = Vec::new();
    for channel in channels {
        for group in channel_groups(channel) {
            if !groups.contains(&group) {
                groups.push(group);
            }
        }
    }
    groups
}

/// Container MIME type by URL extension, the C `channel_format` table.
/// `None` means "assume live MPEG-TS".
fn url_mime(url: &str) -> Option<&'static str> {
    const FORMATS: [(&str, &str); 16] = [
        (".m3u8", "application/vnd.apple.mpegurl"),
        (".m3u", "application/vnd.apple.mpegurl"),
        (".mpd", "application/dash+xml"),
        (".flv", "video/x-flv"),
        (".mp4", "video/mp4"),
        (".m4s", "video/iso.segment"),
        (".mkv", "video/x-matroska"),
        (".webm", "video/webm"),
        (".ism", "application/vnd.ms-sstr+xml"),
        (".mp3", "audio/mpeg"),
        (".aac", "audio/aac"),
        (".m4a", "audio/mp4"),
        (".mov", "video/quicktime"),
        (".avi", "video/x-msvideo"),
        (".ogg", "audio/ogg"),
        (".wav", "audio/wav"),
    ];
    // .flac is in the C table too; kept separate only to keep the array
    // literal tidy above.
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".flac") {
        return Some("audio/flac");
    }
    FORMATS
        .iter()
        .find(|(suffix, _)| lower.ends_with(suffix))
        .map(|(_, mime)| *mime)
}

fn didl_container(id: &str, parent_id: &str, title: &str, child_count: usize) -> String {
    format!(
        "<container id=\"{}\" parentID=\"{}\" restricted=\"1\" searchable=\"1\" \
         childCount=\"{child_count}\">{}{}</container>",
        xml_escape(id),
        xml_escape(parent_id),
        xml_element("dc:title", title),
        xml_element("upnp:class", DIDL_CLASS_CONTAINER),
    )
}

fn didl_item(
    index: usize,
    channel: &ChannelInfo,
    id: &str,
    parent_id: &str,
) -> String {
    let mime = url_mime(&channel.url);
    let class = match mime {
        Some(m) if m.starts_with("audio/") => "object.item.audioItem",
        _ => DIDL_CLASS_LIVE_ITEM,
    };
    let mut out = format!(
        "<item id=\"{}\" parentID=\"{}\" restricted=\"1\">",
        xml_escape(id),
        xml_escape(parent_id)
    );
    out.push_str(&xml_element("dc:title", &channel.name));
    out.push_str(&xml_element("upnp:class", class));
    out.push_str(&xml_element("upnp:channelName", &channel.name));
    out.push_str(&xml_element("upnp:channelNr", &(index + 1).to_string()));
    // C only forwards http(s) logos; anything else is playlist-local.
    if let Some(logo) = &channel.logo {
        let lower = logo.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            out.push_str(&xml_element("upnp:albumArtURI", logo));
        }
    }
    let protocol_info = match mime {
        Some(m) => format!("http-get:*:{m}:*"),
        None => UPNP_LIVE_PROTOCOL_INFO.to_string(),
    };
    out.push_str(&format!(
        "<res protocolInfo=\"{}\">{}</res></item>",
        xml_escape(&protocol_info),
        xml_escape(&channel.url)
    ));
    out
}

/// Item id for a channel listed under `group_index` (`None` = root).
/// A channel in several groups keeps `c<index>` in its first group and
/// gets a `-g<n>` suffix elsewhere, mirroring C's refID scheme so ids
/// stay unique across the tree.
fn item_id(index: usize, channel: &ChannelInfo, group_index: Option<usize>, groups: &[&str]) -> String {
    if let Some(gi) = group_index {
        let own = channel_groups(channel);
        if own.first() != Some(&groups[gi]) {
            return format!("c{index}-g{gi}");
        }
    }
    format!("c{index}")
}

/// ContentDirectory Browse response (full SOAP envelope) for the direct
/// children of `object_id`: `"0"` is the root (group folders first, then
/// ungrouped channels), `"g<n>"` is the n-th group folder as listed at
/// the root. Anything else returns a SOAP fault 701, like C.
pub fn dlna_browse_response(channels: &[ChannelInfo], object_id: &str) -> String {
    let groups = group_names(channels);
    let mut objects = String::new();
    let mut count = 0usize;

    if object_id == "0" {
        for (gi, group) in groups.iter().enumerate() {
            let child_count = channels
                .iter()
                .filter(|c| channel_groups(c).contains(group))
                .count();
            objects.push_str(&didl_container(&format!("g{gi}"), "0", group, child_count));
            count += 1;
        }
        for (i, channel) in channels.iter().enumerate() {
            if channel_groups(channel).is_empty() {
                let id = item_id(i, channel, None, &groups);
                objects.push_str(&didl_item(i, channel, &id, "0"));
                count += 1;
            }
        }
    } else if let Some(gi) = object_id
        .strip_prefix('g')
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|gi| *gi < groups.len() && object_id == format!("g{gi}"))
    {
        let parent = format!("g{gi}");
        for (i, channel) in channels.iter().enumerate() {
            if channel_groups(channel).contains(&groups[gi]) {
                let id = item_id(i, channel, Some(gi), &groups);
                objects.push_str(&didl_item(i, channel, &id, &parent));
                count += 1;
            }
        }
    } else {
        return soap_fault(701, "No such object");
    }

    let didl = format!(
        "<DIDL-Lite xmlns=\"urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/\" \
         xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
         xmlns:upnp=\"urn:schemas-upnp-org:metadata-1-0/upnp/\">{objects}</DIDL-Lite>"
    );
    // The DIDL document travels as escaped text inside <Result>, so its
    // own entities end up double-escaped; that is what UPnP expects.
    soap_envelope(&format!(
        "<u:BrowseResponse xmlns:u=\"{CONTENT_DIRECTORY_TYPE}\">{}{}{}{}</u:BrowseResponse>",
        xml_element("Result", &didl),
        xml_element("NumberReturned", &count.to_string()),
        xml_element("TotalMatches", &count.to_string()),
        xml_element("UpdateID", &browse_update_id(channels).to_string()),
    ))
}

/// Changes whenever the presented list changes, so players that poll
/// Browse (instead of subscribing to events) notice a new lineup.
fn browse_update_id(channels: &[ChannelInfo]) -> u32 {
    // FNV-1a over the fields Browse exposes.
    let mut hash: u32 = 0x811C_9DC5;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= b as u32;
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash ^= 0xFF;
        hash = hash.wrapping_mul(0x0100_0193);
    };
    for channel in channels {
        mix(channel.name.as_bytes());
        mix(channel.group_title.as_bytes());
        mix(channel.url.as_bytes());
        mix(channel.logo.as_deref().unwrap_or("").as_bytes());
    }
    hash
}

fn soap_envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>{body}</s:Body></s:Envelope>\r\n"
    )
}

fn soap_fault(code: u32, description: &str) -> String {
    soap_envelope(&format!(
        "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>\
         <detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">\
         <errorCode>{code}</errorCode>{}</UPnPError></detail></s:Fault>",
        xml_element("errorDescription", description)
    ))
}

// ---------------------------------------------------------------------------
// SSDP
// ---------------------------------------------------------------------------

/// SERVER header value, C `ssdp_server_name` shape:
/// `<sysname>/1.0 UPnP/1.0 rtp2httpd/<version>`.
fn ssdp_server_name() -> String {
    let sysname = match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "Darwin",
        "freebsd" => "FreeBSD",
        other => other,
    };
    format!("{sysname}/1.0 UPnP/1.0 rtp2httpd/{}", env!("CARGO_PKG_VERSION"))
}

/// Strip CR/LF so a caller-supplied value cannot inject extra headers.
fn header_value(value: &str) -> String {
    value.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

/// USN for one announced target, C `format_usn`: the bare uuid target
/// keeps `uuid:<uuid>`, every other target appends `::<target>`.
pub fn ssdp_usn(uuid: &str, target: &str) -> String {
    let uuid = uuid.strip_prefix("uuid:").unwrap_or(uuid);
    if target == format!("uuid:{uuid}") {
        format!("uuid:{uuid}")
    } else {
        format!("uuid:{uuid}::{target}")
    }
}

/// M-SEARCH response datagram for one target (send one per matching
/// target; `ssdp:all` matches rootdevice, the uuid and every type).
/// Header order and set follow C `send_response`.
pub fn ssdp_search_response(location: &str, st: &str, usn: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\n\
         CACHE-CONTROL: max-age={SSDP_MAX_AGE}\r\n\
         DATE: {}\r\n\
         EXT:\r\n\
         LOCATION: {}\r\n\
         SERVER: {}\r\n\
         ST: {}\r\n\
         USN: {}\r\n\
         CONTENT-LENGTH: 0\r\n\r\n",
        http_date_now(),
        header_value(location),
        ssdp_server_name(),
        header_value(st),
        header_value(usn),
    )
}

/// NOTIFY datagram for one target. `alive=false` is ssdp:byebye, which
/// per C (and the spec) carries no LOCATION/CACHE-CONTROL/SERVER.
pub fn ssdp_notify(location: &str, nt: &str, usn: &str, alive: bool) -> String {
    let mut out = format!(
        "NOTIFY * HTTP/1.1\r\nHOST: {SSDP_MULTICAST_ADDR}:{SSDP_PORT}\r\n"
    );
    if alive {
        out.push_str(&format!(
            "CACHE-CONTROL: max-age={SSDP_MAX_AGE}\r\nLOCATION: {}\r\nSERVER: {}\r\n",
            header_value(location),
            ssdp_server_name()
        ));
    }
    out.push_str(&format!(
        "NT: {}\r\nNTS: {}\r\nUSN: {}\r\n\r\n",
        header_value(nt),
        if alive { "ssdp:alive" } else { "ssdp:byebye" },
        header_value(usn),
    ));
    out
}

/// Parse an M-SEARCH datagram, returning its ST header. Like C
/// `handle_search`, a MAN header containing `ssdp:discover` is required.
/// Header names are case-insensitive; a quoted ST value is unquoted
/// (some control points send `ST: "ssdp:all"`; C would not match those).
pub fn parse_msearch(buf: &[u8]) -> Option<String> {
    if buf.len() > 64 * 1024 {
        return None;
    }
    let text = String::from_utf8_lossy(buf);
    let mut lines = text.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    if parts.next()? != "M-SEARCH" {
        return None;
    }
    let mut man_ok = false;
    let mut st: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.trim().eq_ignore_ascii_case("MAN") {
            man_ok = value.contains("ssdp:discover");
        } else if name.trim().eq_ignore_ascii_case("ST") && st.is_none() {
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value);
            if !value.is_empty() {
                st = Some(value.to_string());
            }
        }
    }
    if man_ok {
        st
    } else {
        None
    }
}

/// RFC 7231 IMF-fixdate for now, std only.
fn http_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    http_date(secs)
}

fn http_date(secs: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm), epoch 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[days.rem_euclid(7) as usize],
        day,
        MONTHS[(month - 1) as usize],
        year,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60,
    )
}

// ---------------------------------------------------------------------------
// HDHomeRun UDP discovery (libhdhomerun binary protocol, not in C)
// ---------------------------------------------------------------------------

const HDHR_TYPE_DISCOVER_REQ: u16 = 0x0002;
const HDHR_TYPE_DISCOVER_RPY: u16 = 0x0003;
const HDHR_TAG_DEVICE_TYPE: u8 = 0x01;
const HDHR_TAG_DEVICE_ID: u8 = 0x02;
const HDHR_TAG_TUNER_COUNT: u8 = 0x10;
const HDHR_DEVICE_TYPE_TUNER: u32 = 0x0000_0001;
const HDHR_WILDCARD: u32 = 0xFFFF_FFFF;

/// Answer one HDHomeRun discovery request datagram (UDP 65001), or `None`
/// if it is not a valid request for this device (bad CRC, wrong type,
/// storage-only search, or a targeted search for another device id).
///
/// Packet: `u16be type | u16be payload len | TLV payload | u32le CRC32`
/// (Ethernet CRC over everything before it). TLV: `u8 tag | varlen |
/// value`, varlen 1 byte up to 127, else `(len & 0x7F) | 0x80, len >> 7`.
///
/// The reply carries device type (tuner), device id and tuner count.
/// `http_port` is currently unused: without the LAN IP there is no honest
/// BASE_URL/LINEUP_URL to advertise (see module docs).
pub fn hdhomerun_discovery_reply(request: &[u8], http_port: u16) -> Option<Vec<u8>> {
    let _ = http_port;
    if request.len() < 8 {
        return None;
    }
    let packet_type = u16::from_be_bytes([request[0], request[1]]);
    let payload_len = u16::from_be_bytes([request[2], request[3]]) as usize;
    let frame_len = 4 + payload_len + 4;
    if packet_type != HDHR_TYPE_DISCOVER_REQ || request.len() < frame_len {
        return None;
    }
    let stored_crc = u32::from_le_bytes([
        request[4 + payload_len],
        request[5 + payload_len],
        request[6 + payload_len],
        request[7 + payload_len],
    ]);
    if crc32(&request[..4 + payload_len]) != stored_crc {
        return None;
    }

    // Walk TLVs; unknown tags are skipped, as libhdhomerun requires.
    let payload = &request[4..4 + payload_len];
    let mut pos = 0usize;
    let mut device_type: Option<u32> = None;
    let mut device_id: Option<u32> = None;
    while pos < payload.len() {
        let tag = payload[pos];
        pos += 1;
        let first = *payload.get(pos)?;
        pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let second = *payload.get(pos)? as usize;
            pos += 1;
            ((first & 0x7F) as usize) | (second << 7)
        };
        let value = payload.get(pos..pos + len)?;
        pos += len;
        match tag {
            HDHR_TAG_DEVICE_TYPE | HDHR_TAG_DEVICE_ID => {
                if len != 4 {
                    return None;
                }
                let v = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                if tag == HDHR_TAG_DEVICE_TYPE {
                    device_type = Some(v);
                } else {
                    device_id = Some(v);
                }
            }
            _ => {}
        }
    }
    if let Some(t) = device_type {
        if t != HDHR_DEVICE_TYPE_TUNER && t != HDHR_WILDCARD {
            return None;
        }
    }
    if let Some(id) = device_id {
        if id != HDHR_WILDCARD && id != hdhr_device_id_value() {
            return None;
        }
    }

    let mut reply_payload = Vec::new();
    push_tlv_u32(&mut reply_payload, HDHR_TAG_DEVICE_TYPE, HDHR_DEVICE_TYPE_TUNER);
    push_tlv_u32(&mut reply_payload, HDHR_TAG_DEVICE_ID, hdhr_device_id_value());
    reply_payload.push(HDHR_TAG_TUNER_COUNT);
    reply_payload.push(1);
    reply_payload.push(HDHR_TUNER_COUNT as u8);

    let mut packet = Vec::with_capacity(4 + reply_payload.len() + 4);
    packet.extend_from_slice(&HDHR_TYPE_DISCOVER_RPY.to_be_bytes());
    packet.extend_from_slice(&(reply_payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(&reply_payload);
    let crc = crc32(&packet);
    packet.extend_from_slice(&crc.to_le_bytes());
    Some(packet)
}

fn push_tlv_u32(out: &mut Vec<u8>, tag: u8, value: u32) {
    out.push(tag);
    out.push(4);
    out.extend_from_slice(&value.to_be_bytes());
}

/// Ethernet CRC-32 (IEEE 802.3, reflected, init/xorout 0xFFFFFFFF).
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF
}

// ---------------------------------------------------------------------------
// Stable UUID (MD5 name-based, version 3, like C lan_device_uuid)
// ---------------------------------------------------------------------------

/// Stable UUID for a seed: MD5(seed) formatted as a version-3 UUID
/// (lowercase, hyphenated, no `uuid:` prefix), matching the shape of C
/// `lan_device_uuid`. C hashes `"rtp2httpd-device\0<role>\0<seed>"` where
/// the seed is `id:<lan-device-id>` or `machine:<machine-id>:<port>`;
/// pass that whole string as `seed` to reproduce a C identity exactly.
pub fn device_uuid(seed: &str) -> String {
    let mut hash = md5(seed.as_bytes());
    hash[6] = (hash[6] & 0x0F) | 0x30; // version 3
    hash[8] = (hash[8] & 0x3F) | 0x80; // RFC 4122 variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7], hash[8],
        hash[9], hash[10], hash[11], hash[12], hash[13], hash[14], hash[15]
    )
}

/// MD5 (RFC 1321), std only. Used for name-based UUIDs / device ids,
/// never for security.
fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f
                .wrapping_add(a)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(name: &str, group: &str, url: &str, logo: Option<&str>) -> ChannelInfo {
        ChannelInfo {
            name: name.to_string(),
            group_title: group.to_string(),
            url: url.to_string(),
            logo: logo.map(str::to_string),
        }
    }

    fn sample_channels() -> Vec<ChannelInfo> {
        vec![
            channel(
                "CCTV-1",
                "央视;高清",
                "http://192.168.1.1:5141/rtp/239.0.0.1:1234",
                Some("http://example.com/cctv1.png"),
            ),
            channel("CCTV-2", "央视", "http://192.168.1.1:5141/live/2.m3u8", None),
            channel("湖南卫视", "卫视", "http://192.168.1.1:5141/live/3.mp4", Some("logo.png")),
            channel("无分组台", "", "http://192.168.1.1:5141/live/4", None),
        ]
    }

    #[test]
    fn discover_json_fields_and_trailing_slash() {
        let json = hdhomerun_discover_json(
            "http://192.168.1.1:5141/",
            "rtp2httpd",
            &hdhomerun_device_id(),
        );
        assert!(json.starts_with("{\"FriendlyName\":\"rtp2httpd\""), "{json}");
        assert!(json.contains("\"Manufacturer\":\"Silicondust\""));
        assert!(json.contains("\"ModelNumber\":\"HDTC-2US\""));
        assert!(json.contains("\"FirmwareName\":\"hdhomeruntc_atsc\""));
        assert!(json.contains("\"FirmwareVersion\":\"20150826\""));
        assert!(json.contains(&format!("\"DeviceID\":\"{}\"", hdhomerun_device_id())));
        assert!(json.contains("\"DeviceAuth\":\"\""));
        assert!(json.contains("\"BaseURL\":\"http://192.168.1.1:5141\""));
        assert!(json.contains("\"LineupURL\":\"http://192.168.1.1:5141/lineup.json\""));
        assert!(json.ends_with(",\"TunerCount\":5}"), "{json}");
    }

    #[test]
    fn discover_json_escapes_like_c() {
        let json = hdhomerun_discover_json("http://h", "a\"b\\c<d>&e\nf", "10500000");
        assert!(json.contains(r#""FriendlyName":"a\"b\\c\u003cd\u003e\u0026e\nf""#), "{json}");
    }

    #[test]
    fn lineup_json_guide_numbers_and_escaping() {
        let channels = vec![
            channel("CCTV-1 \"综合\"", "央视", "http://h/live/1?x=1&y=2", None),
            channel("CCTV-2", "央视", "http://h/live/2", None),
        ];
        let json = hdhomerun_lineup_json(&channels);
        assert_eq!(
            json,
            r#"[{"GuideNumber":"1","GuideName":"CCTV-1 \"综合\"","URL":"http://h/live/1?x=1\u0026y=2"},{"GuideNumber":"2","GuideName":"CCTV-2","URL":"http://h/live/2"}]"#
        );
        assert_eq!(hdhomerun_lineup_json(&[]), "[]");
    }

    #[test]
    fn lineup_status_json_exact() {
        assert_eq!(
            hdhomerun_lineup_status_json(),
            "{\"ScanInProgress\":0,\"ScanPossible\":1,\"Source\":\"Cable\",\"SourceList\":[\"Cable\"]}"
        );
    }

    #[test]
    fn device_id_shape_and_checksum() {
        let id = hdhomerun_device_id();
        assert_eq!(id.len(), 8);
        assert!(id.starts_with("105"), "{id}");
        // libhdhomerun checksum: xor of lookup[hi nibble] and lo nibble of
        // each byte above the last must equal the last nibble.
        // Mask the checksum nibble: C computes it while it is still 0.
        let value = u32::from_str_radix(&id, 16).unwrap() & !0xF;
        let lookup = [0xA, 0x5, 0xF, 0x6, 0x7, 0xC, 0x1, 0xB, 0x9, 0x2, 0x8, 0xD, 0x4, 0x3, 0xE, 0x0];
        let mut checksum = 0u32;
        let mut shift = 28;
        while shift > 0 {
            checksum ^= lookup[((value >> shift) & 0xF) as usize];
            checksum ^= (value >> (shift - 4)) & 0xF;
            shift -= 8;
        }
        assert_eq!(checksum, u32::from_str_radix(&id, 16).unwrap() & 0xF);
    }

    #[test]
    fn description_xml_c_shape() {
        let uuid = device_uuid("dms-seed");
        let xml = dlna_description_xml("http://192.168.1.1:5141/", "客厅 <IPTV>", &uuid);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<root "));
        assert!(xml.contains("xmlns:dlna=\"urn:schemas-dlna-org:device-1-0\""));
        assert!(xml.contains(&format!(
            "<deviceType>{DLNA_DEVICE_TYPE}</deviceType>"
        )));
        assert!(xml.contains("<friendlyName>客厅 &lt;IPTV&gt;</friendlyName>"));
        assert!(xml.contains("<manufacturer>rtp2httpd</manufacturer>"));
        assert!(xml.contains(&format!("<UDN>uuid:{uuid}</UDN>")));
        assert!(xml.contains("<dlna:X_DLNADOC>DMS-1.50</dlna:X_DLNADOC>"));
        assert!(xml.contains("<url>http://192.168.1.1:5141/dlna/icon.png</url>"));
        for name in ["ContentDirectory", "ConnectionManager"] {
            assert!(xml.contains(&format!(
                "<serviceType>urn:schemas-upnp-org:service:{name}:1</serviceType>"
            )));
            assert!(xml.contains(&format!(
                "<SCPDURL>http://192.168.1.1:5141/dlna/{name}.xml</SCPDURL>"
            )));
            assert!(xml.contains(&format!(
                "<controlURL>http://192.168.1.1:5141/dlna/control/{name}</controlURL>"
            )));
            assert!(xml.contains(&format!(
                "<eventSubURL>http://192.168.1.1:5141/dlna/event/{name}</eventSubURL>"
            )));
        }
        assert!(xml.ends_with("</device></root>\r\n"));
        // A uuid: prefix passed in is not doubled.
        let xml2 = dlna_description_xml("http://h", "n", &format!("uuid:{uuid}"));
        assert!(xml2.contains(&format!("<UDN>uuid:{uuid}</UDN>")));
        assert!(!xml2.contains("uuid:uuid:"));
    }

    #[test]
    fn browse_root_lists_groups_then_ungrouped() {
        let xml = dlna_browse_response(&sample_channels(), "0");
        assert!(xml.contains("<u:BrowseResponse xmlns:u=\"urn:schemas-upnp-org:service:ContentDirectory:1\">"));
        // DIDL travels escaped inside <Result>.
        assert!(xml.contains("&lt;DIDL-Lite"), "{xml}");
        assert!(xml.contains("&lt;container id=&quot;g0&quot; parentID=&quot;0&quot;"));
        assert!(xml.contains("childCount=&quot;2&quot;")); // 央视: CCTV-1, CCTV-2
        assert!(xml.contains("&lt;dc:title&gt;央视&lt;/dc:title&gt;"));
        assert!(xml.contains("&lt;dc:title&gt;高清&lt;/dc:title&gt;"));
        assert!(xml.contains("&lt;dc:title&gt;卫视&lt;/dc:title&gt;"));
        // Ungrouped channel is an item at the root; grouped ones are not.
        assert!(xml.contains("&lt;item id=&quot;c3&quot; parentID=&quot;0&quot;"));
        assert!(!xml.contains("id=&quot;c0&quot;"));
        // 3 group folders + 1 ungrouped channel.
        assert!(xml.contains("<NumberReturned>4</NumberReturned>"));
        assert!(xml.contains("<TotalMatches>4</TotalMatches>"));
        assert!(xml.contains("<UpdateID>"));
    }

    #[test]
    fn browse_group_items_and_mime_and_logo_rules() {
        let channels = sample_channels();
        // g0 = 央视 (first group of CCTV-1: plain id), CCTV-2 is .m3u8.
        let xml = dlna_browse_response(&channels, "g0");
        assert!(xml.contains("&lt;item id=&quot;c0&quot; parentID=&quot;g0&quot;"));
        assert!(xml.contains("upnp:albumArtURI&gt;http://example.com/cctv1.png"));
        // No known extension -> live TS protocol info with DLNA features.
        assert!(xml.contains("video/mpeg:DLNA.ORG_OP=00"));
        assert!(xml.contains("application/vnd.apple.mpegurl"));
        assert!(xml.contains("&lt;upnp:channelNr&gt;1&lt;/upnp:channelNr&gt;"));
        assert!(xml.contains("<NumberReturned>2</NumberReturned>"));

        // g1 = 高清, CCTV-1's second group: suffixed id.
        let xml = dlna_browse_response(&channels, "g1");
        assert!(xml.contains("&lt;item id=&quot;c0-g1&quot; parentID=&quot;g1&quot;"));
        assert!(xml.contains("<NumberReturned>1</NumberReturned>"));

        // 卫视: .mp4 mime, non-http logo dropped.
        let xml = dlna_browse_response(&channels, "g2");
        assert!(xml.contains("http-get:*:video/mp4:*"));
        assert!(!xml.contains("albumArtURI"));
    }

    #[test]
    fn browse_double_escapes_and_audio_class() {
        let channels = vec![channel("A & B <台>", "g", "http://h/x.mp3?a=1&b=2", None)];
        let xml = dlna_browse_response(&channels, "g0");
        // Title & -> &amp; in DIDL -> &amp;amp; inside the SOAP Result.
        assert!(xml.contains("A &amp;amp; B &amp;lt;台&amp;gt;"), "{xml}");
        assert!(xml.contains("object.item.audioItem"));
        assert!(xml.contains("http-get:*:audio/mpeg:*"));
    }

    #[test]
    fn browse_unknown_object_is_fault_701() {
        for id in ["g99", "c0", "nope", "", "g01"] {
            let xml = dlna_browse_response(&sample_channels(), id);
            assert!(xml.contains("<s:Fault>"), "{id}: {xml}");
            assert!(xml.contains("<errorCode>701</errorCode>"), "{id}");
            assert!(xml.contains("<errorDescription>No such object</errorDescription>"));
        }
    }

    #[test]
    fn ssdp_search_response_format() {
        let msg = ssdp_search_response(
            "http://192.168.1.1:5141/dlna/device.xml",
            DLNA_DEVICE_TYPE,
            &ssdp_usn("abc-uuid", DLNA_DEVICE_TYPE),
        );
        assert!(msg.starts_with("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nDATE: "));
        assert!(msg.contains("\r\nEXT:\r\nLOCATION: http://192.168.1.1:5141/dlna/device.xml\r\n"));
        assert!(msg.contains(" UPnP/1.0 rtp2httpd/"));
        assert!(msg.contains(&format!("\r\nST: {DLNA_DEVICE_TYPE}\r\n")));
        assert!(msg.contains(&format!(
            "\r\nUSN: uuid:abc-uuid::{DLNA_DEVICE_TYPE}\r\nCONTENT-LENGTH: 0\r\n\r\n"
        )));
        // Bare uuid target keeps the plain USN (C format_usn).
        assert_eq!(ssdp_usn("abc-uuid", "uuid:abc-uuid"), "uuid:abc-uuid");
        assert_eq!(
            ssdp_usn("abc-uuid", SSDP_ROOT_DEVICE),
            "uuid:abc-uuid::upnp:rootdevice"
        );
    }

    #[test]
    fn ssdp_notify_alive_and_byebye() {
        let alive = ssdp_notify(
            "http://192.168.1.1:5141/dlna/device.xml",
            SSDP_ROOT_DEVICE,
            "uuid:abc-uuid::upnp:rootdevice",
            true,
        );
        assert!(alive.starts_with(
            "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\n"
        ));
        assert!(alive.contains("LOCATION: http://192.168.1.1:5141/dlna/device.xml\r\n"));
        assert!(alive.contains(
            "NT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nUSN: uuid:abc-uuid::upnp:rootdevice\r\n\r\n"
        ));

        let bye = ssdp_notify(
            "http://192.168.1.1:5141/dlna/device.xml",
            SSDP_ROOT_DEVICE,
            "uuid:abc-uuid::upnp:rootdevice",
            false,
        );
        assert!(bye.contains("NTS: ssdp:byebye\r\n"));
        assert!(!bye.contains("LOCATION"));
        assert!(!bye.contains("CACHE-CONTROL"));
        assert!(!bye.contains("SERVER"));
    }

    #[test]
    fn ssdp_header_injection_stripped() {
        let msg = ssdp_notify("http://h/x\r\nUSN: evil", "upnp:rootdevice", "uuid:u", true);
        assert!(!msg.contains("\r\nUSN: evil"));
        assert_eq!(msg.lines().filter(|l| l.starts_with("USN:")).count(), 1);
    }

    #[test]
    fn parse_msearch_valid_and_variants() {
        let req = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\
                    MAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
        assert_eq!(parse_msearch(req).as_deref(), Some("ssdp:all"));

        let req = b"M-SEARCH * HTTP/1.1\r\nhost: 239.255.255.250:1900\r\n\
                    man: \"ssdp:discover\"\r\nst: urn:schemas-upnp-org:device:MediaServer:1\r\n\r\n";
        assert_eq!(
            parse_msearch(req).as_deref(),
            Some("urn:schemas-upnp-org:device:MediaServer:1")
        );

        let req = b"M-SEARCH * HTTP/1.1\nMAN: \"ssdp:discover\"\nST: \"ssdp:all\"\n\n";
        assert_eq!(parse_msearch(req).as_deref(), Some("ssdp:all"));
    }

    #[test]
    fn parse_msearch_rejects_non_search() {
        // NOTIFY is not a search.
        let req = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\
                    NT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nUSN: uuid:x\r\n\r\n";
        assert_eq!(parse_msearch(req), None);
        // Missing MAN (C requires it).
        let req = b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n";
        assert_eq!(parse_msearch(req), None);
        // Missing ST.
        let req = b"M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\n\r\n";
        assert_eq!(parse_msearch(req), None);
        assert_eq!(parse_msearch(b""), None);
        assert_eq!(parse_msearch(b"\xff\xfe garbage"), None);
    }

    /// Build a discovery request the way libhdhomerun does.
    fn hdhr_request(device_type: u32, device_id: u32) -> Vec<u8> {
        let mut payload = Vec::new();
        push_tlv_u32(&mut payload, HDHR_TAG_DEVICE_TYPE, device_type);
        push_tlv_u32(&mut payload, HDHR_TAG_DEVICE_ID, device_id);
        let mut packet = Vec::new();
        packet.extend_from_slice(&HDHR_TYPE_DISCOVER_REQ.to_be_bytes());
        packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        packet.extend_from_slice(&payload);
        let crc = crc32(&packet);
        packet.extend_from_slice(&crc.to_le_bytes());
        packet
    }

    #[test]
    fn hdhr_reply_round_trip() {
        // Real wildcard request captured in the wild; CRC bytes are the
        // known-good tail, which pins our CRC variant and byte order.
        let request: [u8; 20] = [
            0x00, 0x02, 0x00, 0x0c, 0x01, 0x04, 0xff, 0xff, 0xff, 0xff, 0x02, 0x04, 0xff, 0xff,
            0xff, 0xff, 0x73, 0xcc, 0x7d, 0x8f,
        ];
        let reply = hdhomerun_discovery_reply(&request, 5141).expect("reply");
        assert_eq!(&reply[0..2], &[0x00, 0x03]); // DISCOVER_RPY
        let payload_len = u16::from_be_bytes([reply[2], reply[3]]) as usize;
        assert_eq!(reply.len(), 4 + payload_len + 4);
        let stored = u32::from_le_bytes([
            reply[4 + payload_len],
            reply[5 + payload_len],
            reply[6 + payload_len],
            reply[7 + payload_len],
        ]);
        assert_eq!(crc32(&reply[..4 + payload_len]), stored);
        // TLVs: device type tuner, our device id, tuner count.
        assert_eq!(&reply[4..10], &[0x01, 0x04, 0, 0, 0, 1]);
        assert_eq!(reply[10], 0x02);
        assert_eq!(reply[11], 0x04);
        let id = u32::from_be_bytes([reply[12], reply[13], reply[14], reply[15]]);
        assert_eq!(format!("{id:08X}"), hdhomerun_device_id());
        assert_eq!(&reply[16..19], &[0x10, 0x01, 5]);
    }

    #[test]
    fn hdhr_reply_targeting_and_rejection() {
        // Targeted at us / wildcard type: answered.
        assert!(hdhomerun_discovery_reply(
            &hdhr_request(HDHR_WILDCARD, hdhr_device_id_value()),
            5141
        )
        .is_some());
        // Targeted at another device: silence.
        assert!(hdhomerun_discovery_reply(&hdhr_request(1, 0x1050_1234), 5141).is_none());
        // Storage-only search: silence.
        assert!(hdhomerun_discovery_reply(&hdhr_request(5, HDHR_WILDCARD), 5141).is_none());
        // Bad CRC.
        let mut bad = hdhr_request(1, HDHR_WILDCARD);
        *bad.last_mut().unwrap() ^= 0xFF;
        assert!(hdhomerun_discovery_reply(&bad, 5141).is_none());
        // Truncated / empty / wrong type.
        assert!(hdhomerun_discovery_reply(&hdhr_request(1, HDHR_WILDCARD)[..10], 5141).is_none());
        assert!(hdhomerun_discovery_reply(&[], 5141).is_none());
        let mut wrong = hdhr_request(1, HDHR_WILDCARD);
        wrong[1] = 0x03;
        let crc = crc32(&wrong[..wrong.len() - 4]);
        let n = wrong.len();
        wrong[n - 4..].copy_from_slice(&crc.to_le_bytes());
        assert!(hdhomerun_discovery_reply(&wrong, 5141).is_none());
    }

    #[test]
    fn hdhr_reply_skips_unknown_tlv_with_varlen() {
        // Unknown tag 0x7F with a 200-byte value (two-byte varlen), then
        // the usual tags.
        let mut payload = vec![0x7F, (200u8 & 0x7F) | 0x80, 200 >> 7];
        payload.extend_from_slice(&[0u8; 200]);
        push_tlv_u32(&mut payload, HDHR_TAG_DEVICE_TYPE, 1);
        push_tlv_u32(&mut payload, HDHR_TAG_DEVICE_ID, HDHR_WILDCARD);
        let mut packet = Vec::new();
        packet.extend_from_slice(&HDHR_TYPE_DISCOVER_REQ.to_be_bytes());
        packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        packet.extend_from_slice(&payload);
        let crc = crc32(&packet);
        packet.extend_from_slice(&crc.to_le_bytes());
        assert!(hdhomerun_discovery_reply(&packet, 5141).is_some());
    }

    #[test]
    fn device_uuid_stable_v3_shape() {
        // MD5("") and MD5("abc") with version/variant bits forced.
        assert_eq!(device_uuid(""), "d41d8cd9-8f00-3204-a980-0998ecf8427e");
        assert_eq!(device_uuid("abc"), "90015098-3cd2-3fb0-9696-3f7d28e17f72");
        assert_eq!(device_uuid("seed"), device_uuid("seed"));
        assert_ne!(device_uuid("seed-a"), device_uuid("seed-b"));
        let uuid = device_uuid("whatever");
        assert_eq!(uuid.len(), 36);
        assert_eq!(&uuid[14..15], "3"); // version
        assert!(matches!(&uuid[19..20], "8" | "9" | "a" | "b")); // variant
    }

    #[test]
    fn md5_and_crc32_known_vectors() {
        assert_eq!(
            md5(b"abc"),
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn http_date_known_epochs() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(1_700_000_000), "Tue, 14 Nov 2023 22:13:20 GMT");
        // Leap day.
        assert_eq!(http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
    }

    #[test]
    fn xml_escape_replaces_invalid_chars() {
        assert_eq!(xml_escape("a\u{0001}b<c>&\"'"), "a\u{FFFD}b&lt;c&gt;&amp;&quot;&apos;");
    }
}

/// Minimal SCPD document for ContentDirectory / ConnectionManager.
pub fn dlna_scpd_xml(content_directory: bool) -> String {
    let actions = if content_directory {
        "<action><name>Browse</name><argumentList>         <argument><name>ObjectID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_ObjectID</relatedStateVariable></argument>         <argument><name>BrowseFlag</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_BrowseFlag</relatedStateVariable></argument>         <argument><name>Filter</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_Filter</relatedStateVariable></argument>         <argument><name>StartingIndex</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_Index</relatedStateVariable></argument>         <argument><name>RequestedCount</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_Count</relatedStateVariable></argument>         <argument><name>SortCriteria</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_SortCriteria</relatedStateVariable></argument>         <argument><name>Result</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_Result</relatedStateVariable></argument>         <argument><name>NumberReturned</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_Count</relatedStateVariable></argument>         <argument><name>TotalMatches</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_Count</relatedStateVariable></argument>         <argument><name>UpdateID</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_UpdateID</relatedStateVariable></argument>         </argumentList></action>         <action><name>GetSearchCapabilities</name><argumentList><argument><name>SearchCaps</name><direction>out</direction><relatedStateVariable>SearchCapabilities</relatedStateVariable></argument></argumentList></action>         <action><name>GetSortCapabilities</name><argumentList><argument><name>SortCaps</name><direction>out</direction><relatedStateVariable>SortCapabilities</relatedStateVariable></argument></argumentList></action>         <action><name>GetSystemUpdateID</name><argumentList><argument><name>Id</name><direction>out</direction><relatedStateVariable>SystemUpdateID</relatedStateVariable></argument></argumentList></action>"
    } else {
        "<action><name>GetProtocolInfo</name><argumentList>         <argument><name>Source</name><direction>out</direction><relatedStateVariable>SourceProtocolInfo</relatedStateVariable></argument>         <argument><name>Sink</name><direction>out</direction><relatedStateVariable>SinkProtocolInfo</relatedStateVariable></argument>         </argumentList></action>"
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n         <scpd xmlns=\"urn:schemas-upnp-org:service-1-0\"><specVersion><major>1</major><minor>0</minor></specVersion>         <actionList>{actions}</actionList>         <serviceStateTable>         <stateVariable sendEvents=\"no\"><name>A_ARG_TYPE_ObjectID</name><dataType>string</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>A_ARG_TYPE_BrowseFlag</name><dataType>string</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>A_ARG_TYPE_Filter</name><dataType>string</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>A_ARG_TYPE_Index</name><dataType>ui4</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>A_ARG_TYPE_Count</name><dataType>ui4</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>A_ARG_TYPE_SortCriteria</name><dataType>string</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>A_ARG_TYPE_Result</name><dataType>string</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>A_ARG_TYPE_UpdateID</name><dataType>ui4</dataType></stateVariable>         <stateVariable sendEvents=\"yes\"><name>SystemUpdateID</name><dataType>ui4</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>SearchCapabilities</name><dataType>string</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>SortCapabilities</name><dataType>string</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>SourceProtocolInfo</name><dataType>string</dataType></stateVariable>         <stateVariable sendEvents=\"no\"><name>SinkProtocolInfo</name><dataType>string</dataType></stateVariable>         </serviceStateTable></scpd>"
    )
}
