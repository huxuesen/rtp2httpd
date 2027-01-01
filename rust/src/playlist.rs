//! Playlist / named-service layer, mirroring the C version's m3u.c +
//! service.c behaviour:
//! - parse an M3U (inline [services] or external --external-m3u),
//! - each channel becomes a named service reachable at
//!   http://<host>/<group>/<channel> (URL-encoded, duplicates get /2, /3),
//! - /playlist.m3u serves the transformed playlist pointing at those
//!   named URLs, preserving EXTINF attributes and the EPG url-tvg header,
//! - upstream URLs may be rtp://, udp://, rtsp://, http(s):// or the
//!   wrapped http://host:port/{rtp,udp,rtsp,http}/... form.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::channel::log;
use crate::config::Config;
use crate::m3u;

#[derive(Debug, Clone, PartialEq)]
pub enum Upstream {
    /// rtp:// or udp:// multicast/unicast, query kept (fcc=... etc.)
    Rtp { addr: String, query: String },
    Rtsp { url: String },
    Http { url: String },
}

#[derive(Debug, Clone)]
pub struct Service {
    /// Unique service name, e.g. "央视频道/CCTV1" or "CCTV1/2".
    pub name: String,
    pub display_name: String,
    pub group: String,
    pub logo: Option<String>,
    pub tvg_id: Option<String>,
    pub tvg_name: Option<String>,
    /// Original #EXTINF line (without trailing newline).
    pub extinf: String,
    pub upstream: Upstream,
}

#[derive(Debug, Clone, Default)]
pub struct Playlist {
    pub services: Vec<Service>,
    pub epg_url: Option<String>,
    /// Non-channel header lines preserved verbatim (e.g. #EXTM3U ...).
    pub header: String,
}

fn attr(extinf: &str, name: &str) -> Option<String> {
    // name="value" or name=value
    let pat = format!("{name}=");
    let mut search = extinf;
    loop {
        let i = search.find(&pat)?;
        // attribute name must start at a word boundary
        if i == 0 || search.as_bytes()[i - 1] == b' ' {
            let rest = &search[i + pat.len()..];
            if let Some(rest) = rest.strip_prefix('"') {
                let end = rest.find('"')?;
                return Some(rest[..end].to_string());
            }
            let end = rest.find(|c: char| c == ' ' || c == ',').unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
        search = &search[i + pat.len()..];
    }
}

fn display_name(extinf: &str) -> String {
    // Name is after the last comma that is not inside quotes; simple
    // approach: last ',' in the line (C version does similar).
    match extinf.rfind(',') {
        Some(i) => extinf[i + 1..].trim().to_string(),
        None => String::new(),
    }
}

/// Normalize an upstream URL line into an Upstream, unwrapping
/// http://host:port/rtp/... style URLs like the C version.
pub fn normalize_upstream(url: &str) -> Option<Upstream> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    for scheme in ["rtp://", "udp://"] {
        if lower.starts_with(scheme) {
            let rest = &url[scheme.len()..];
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            let (addr, query) = match rest.split_once('?') {
                Some((a, q)) => (a.strip_suffix('/').unwrap_or(a).to_string(), q.to_string()),
                None => (rest.strip_suffix('/').unwrap_or(rest).to_string(), String::new()),
            };
            return Some(Upstream::Rtp { addr, query });
        }
    }
    if lower.starts_with("rtsp://") {
        return Some(Upstream::Rtsp { url: url.to_string() });
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        // Wrapped form?
        if let Some(extracted) = extract_wrapped(url) {
            return normalize_upstream(&extracted);
        }
        return Some(Upstream::Http { url: url.to_string() });
    }
    if let Some(rest) = url.strip_prefix("/rtp/").or_else(|| url.strip_prefix("/udp/")) {
        let (addr, query) = match rest.split_once('?') {
            Some((a, q)) => (a.to_string(), q.to_string()),
            None => (rest.to_string(), String::new()),
        };
        return Some(Upstream::Rtp { addr, query });
    }
    if let Some(rest) = url.strip_prefix("/rtsp/") {
        return Some(Upstream::Rtsp { url: format!("rtsp://{rest}") });
    }
    if let Some(rest) = url.strip_prefix("/http/") {
        return Some(Upstream::Http { url: format!("http://{rest}") });
    }
    None
}

fn extract_wrapped(url: &str) -> Option<String> {
    let scheme_end = url.find("://")?;
    let after_host = &url[scheme_end + 3..];
    let path_start = after_host.find('/')?;
    let path = &after_host[path_start + 1..];
    for proto in ["rtp", "udp", "rtsp", "http"] {
        if let Some(rest) = path.strip_prefix(&format!("{proto}/")) {
            return Some(format!("{proto}://{rest}"));
        }
    }
    None
}

pub fn parse_playlist(text: &str) -> Playlist {
    let mut pl = Playlist::default();
    let mut extinf: Option<String> = None;
    let mut group_fallback = String::new();
    let mut used_names: HashMap<String, u32> = HashMap::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXTM3U") {
            pl.header = line.to_string();
            if let Some(epg) = attr(rest, "url-tvg").or_else(|| attr(rest, "x-tvg-url")) {
                pl.epg_url = Some(epg);
            }
            continue;
        }
        if line.starts_with("#EXTINF") {
            extinf = Some(line.to_string());
            continue;
        }
        if let Some(g) = line.strip_prefix("#EXTGRP:") {
            group_fallback = g.trim().to_string();
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        // URL line
        let Some(upstream) = normalize_upstream(line) else {
            continue;
        };
        let ext = extinf.take().unwrap_or_else(|| "#EXTINF:-1,Channel".to_string());
        let display = {
            let d = display_name(&ext);
            if d.is_empty() {
                attr(&ext, "tvg-name").unwrap_or_else(|| "Channel".to_string())
            } else {
                d
            }
        };
        let group = attr(&ext, "group-title").unwrap_or_else(|| group_fallback.clone());
        let base_name = if group.is_empty() {
            display.clone()
        } else {
            format!("{group}/{display}")
        };
        let count = used_names.entry(base_name.clone()).or_insert(0);
        *count += 1;
        let name = if *count == 1 {
            base_name
        } else {
            format!("{base_name}/{}", *count)
        };
        pl.services.push(Service {
            name,
            display_name: display,
            group,
            logo: attr(&ext, "tvg-logo"),
            tvg_id: attr(&ext, "tvg-id"),
            tvg_name: attr(&ext, "tvg-name"),
            extinf: ext,
            upstream,
        });
    }
    if pl.header.is_empty() {
        pl.header = "#EXTM3U".to_string();
    }
    pl
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

impl Playlist {
    pub fn find(&self, name: &str) -> Option<&Service> {
        self.services.iter().find(|s| s.name == name)
    }

    /// Transformed playlist with named service URLs, like the C version.
    /// `base` is "http://host:port" or "" for relative URLs.
    pub fn render(&self, base: &str, token: Option<&str>) -> String {
        let mut out = String::new();
        out.push_str(&self.header);
        out.push('\n');
        for svc in &self.services {
            out.push_str(&svc.extinf);
            out.push('\n');
            out.push_str(base);
            out.push('/');
            out.push_str(&url_encode(&svc.name));
            if let Some(t) = token {
                out.push_str("?r2h-token=");
                out.push_str(&url_encode(t));
            }
            out.push('\n');
        }
        out
    }
}

/// Shared playlist state: inline services + external M3U with periodic
/// refresh (external-m3u-update-interval, default 7200s like C).
pub struct PlaylistStore {
    inner: RwLock<Playlist>,
    cfg: Arc<Config>,
    last_fetch: RwLock<Option<Instant>>,
    epg_cache: RwLock<Option<(Instant, Vec<u8>, String)>>,
}

impl PlaylistStore {
    pub fn new(cfg: Arc<Config>) -> Arc<Self> {
        let mut pl = Playlist::default();
        if let Some(inline) = &cfg.inline_m3u {
            pl = parse_playlist(inline);
            log(&format!("inline services: {} channels", pl.services.len()));
        }
        let store = Arc::new(PlaylistStore {
            inner: RwLock::new(pl),
            cfg,
            last_fetch: RwLock::new(None),
            epg_cache: RwLock::new(None),
        });
        if store.cfg.m3u_url.is_some() {
            let s = store.clone();
            std::thread::Builder::new()
                .name("m3u-refresh".to_string())
                .stack_size(1024 * 1024)
                .spawn(move || s.refresh_loop())
                .ok();
        }
        store
    }

    fn refresh_loop(&self) {
        loop {
            self.refresh_now();
            let interval = if self.cfg.external_m3u_update_interval == 0 {
                7200
            } else {
                self.cfg.external_m3u_update_interval
            };
            std::thread::sleep(Duration::from_secs(interval));
        }
    }

    pub fn refresh_now(&self) {
        let Some(url) = self.cfg.m3u_url.clone() else {
            return;
        };
        match m3u::fetch_text(&url) {
            Ok(text) => {
                let mut pl = parse_playlist(&text);
                // Inline services keep priority / are merged in front.
                if let Some(inline) = &self.cfg.inline_m3u {
                    let inline_pl = parse_playlist(inline);
                    if pl.epg_url.is_none() {
                        pl.epg_url = inline_pl.epg_url.clone();
                    }
                    let mut merged = inline_pl.services;
                    merged.extend(pl.services);
                    pl.services = merged;
                }
                log(&format!(
                    "external m3u loaded: {} channels from {url}",
                    pl.services.len()
                ));
                *self.inner.write().unwrap() = pl;
                *self.last_fetch.write().unwrap() = Some(Instant::now());
            }
            Err(e) => log(&format!("external m3u fetch failed ({url}): {e}")),
        }
    }

    pub fn snapshot(&self) -> Playlist {
        self.inner.read().unwrap().clone()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().unwrap().services.is_empty()
    }

    /// EPG bytes (xml or xml.gz as upstream provides), cached 1h.
    /// Returns (bytes, content_type).
    pub fn epg(&self, want_gz: bool) -> Result<(Vec<u8>, String), String> {
        if let Some((at, bytes, ct)) = &*self.epg_cache.read().unwrap() {
            if at.elapsed() < Duration::from_secs(3600) {
                return Ok((bytes.clone(), ct.clone()));
            }
        }
        let url = self
            .inner
            .read()
            .unwrap()
            .epg_url
            .clone()
            .ok_or("no EPG url-tvg in playlist")?;
        // Prefer the variant the client asked for when the upstream URL
        // names the other one.
        let fetch_url = if want_gz && url.ends_with(".xml") {
            format!("{url}.gz")
        } else if !want_gz && url.ends_with(".xml.gz") {
            url.trim_end_matches(".gz").to_string()
        } else {
            url.clone()
        };
        let (bytes, ct) = match m3u::fetch_bytes(&fetch_url) {
            Ok(b) => {
                let ct = if fetch_url.ends_with(".gz") {
                    "application/gzip"
                } else {
                    "application/xml; charset=utf-8"
                };
                (b, ct.to_string())
            }
            Err(e) => {
                // Fall back to the URL as written.
                if fetch_url != url {
                    let b = m3u::fetch_bytes(&url)?;
                    let ct = if url.ends_with(".gz") {
                        "application/gzip"
                    } else {
                        "application/xml; charset=utf-8"
                    };
                    (b, ct.to_string())
                } else {
                    return Err(e);
                }
            }
        };
        *self.epg_cache.write().unwrap() = Some((Instant::now(), bytes.clone(), ct.clone()));
        Ok((bytes, ct))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "#EXTM3U url-tvg=\"https://example.com/epg.xml.gz\"\n\
        #EXTINF:-1 tvg-id=\"cctv1\" tvg-name=\"CCTV1\" tvg-logo=\"http://x/1.png\" group-title=\"央视\",CCTV1\n\
        rtp://239.253.238.77:8000?fcc=124.132.240.66:15970\n\
        #EXTINF:-1 group-title=\"央视\",CCTV1\n\
        rtsp://10.0.0.1:554/live/cctv1\n\
        #EXTINF:-1,电影频道\n\
        http://192.168.0.1:5140/rtp/239.1.1.1:8000\n\
        #EXTINF:-1,回看\n\
        http://example.com/live.m3u8\n";

    #[test]
    fn parse_and_unique_names() {
        let pl = parse_playlist(SAMPLE);
        assert_eq!(pl.services.len(), 4);
        assert_eq!(pl.epg_url.as_deref(), Some("https://example.com/epg.xml.gz"));
        assert_eq!(pl.services[0].name, "央视/CCTV1");
        assert_eq!(pl.services[1].name, "央视/CCTV1/2");
        assert_eq!(pl.services[2].name, "电影频道");
        match &pl.services[0].upstream {
            Upstream::Rtp { addr, query } => {
                assert_eq!(addr, "239.253.238.77:8000");
                assert_eq!(query, "fcc=124.132.240.66:15970");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(pl.services[1].upstream, Upstream::Rtsp { .. }));
        // wrapped http://host/rtp/... unwraps to RTP
        assert!(matches!(pl.services[2].upstream, Upstream::Rtp { .. }));
        assert!(matches!(pl.services[3].upstream, Upstream::Http { .. }));
    }

    #[test]
    fn render_named_urls() {
        let pl = parse_playlist(SAMPLE);
        let out = pl.render("http://192.168.0.1:5141", None);
        assert!(out.contains("url-tvg=\"https://example.com/epg.xml.gz\""));
        assert!(out.contains("http://192.168.0.1:5141/%E5%A4%AE%E8%A7%86/CCTV1\n"));
        let found = pl.find("央视/CCTV1/2").unwrap();
        assert_eq!(found.display_name, "CCTV1");
    }

    #[test]
    fn encode_decode_roundtrip() {
        let s = "央视/CCTV 1+HD";
        assert_eq!(url_decode(&url_encode(s)), s);
    }
}
