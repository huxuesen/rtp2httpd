//! HTTP/1.1 server: /rtp/ /udp/ /rtsp/ /http/ streams, named services
//! from the playlist, /playlist.m3u, /epg.xml(.gz), player + status
//! pages, HDHomeRun and DLNA endpoints. Thread per client; bounded
//! queues so slow/thumbnail-probing clients never stall others.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use crate::channel::{log, ChannelKey, ChannelSource, FccKind, Manager, Subscription};
use crate::config::Config;
use crate::discovery::{self, ChannelInfo as DiscChannel};
use crate::playlist::{url_decode, PlaylistStore, Upstream};

pub struct Server {
    pub cfg: Arc<Config>,
    pub manager: Arc<Manager>,
    pub playlist: Arc<PlaylistStore>,
}

pub fn serve(cfg: Arc<Config>, manager: Arc<Manager>) -> Result<(), String> {
    let _ = server_start_ms();
    let playlist = PlaylistStore::new(cfg.clone());
    let server = Arc::new(Server {
        cfg: cfg.clone(),
        manager,
        playlist,
    });
    crate::discovery_service::start(server.clone());
    let mut handles = Vec::new();
    for addr in &cfg.listen {
        let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        log(&format!("listening on http://{addr}"));
        let server = server.clone();
        handles.push(std::thread::spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        let server = server.clone();
                        let _ = std::thread::Builder::new()
                            .stack_size(1024 * 1024)
                            .spawn(move || handle_client(s, server));
                    }
                    Err(e) => log(&format!("accept error: {e}")),
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    query: String,
    host: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 32768 {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut headers = Vec::new();
    let mut host = None;
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            if k.eq_ignore_ascii_case("host") {
                host = Some(v.clone());
            }
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length.min(1 << 20) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    Some(Request {
        method,
        path,
        query,
        host,
        headers,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == name {
            Some(v)
        } else {
            None
        }
    })
}

fn respond(
    stream: &mut TcpStream,
    cfg: &Config,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) {
    let cors = cfg
        .cors_allow_origin
        .as_deref()
        .unwrap_or("*");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nAccess-Control-Allow-Origin: {cors}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(body);
    }
}

fn respond_text(
    stream: &mut TcpStream,
    cfg: &Config,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
    head_only: bool,
) {
    respond(stream, cfg, status, reason, content_type, body.as_bytes(), head_only)
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn base_url(req: &Request, cfg: &Config) -> String {
    if cfg.use_relative_path_in_m3u {
        return String::new();
    }
    if let Some(h) = &cfg.hostname {
        return format!("http://{h}");
    }
    let host = req
        .host
        .clone()
        .unwrap_or_else(|| cfg.listen[0].to_string());
    format!("http://{host}")
}

fn disc_channels(server: &Server, req: &Request) -> Vec<DiscChannel> {
    let base = base_url(req, &server.cfg);
    server
        .playlist
        .snapshot()
        .services
        .iter()
        .map(|s| DiscChannel {
            name: s.display_name.clone(),
            group_title: s.group.clone(),
            url: format!("{base}/{}", crate::playlist::url_encode(&s.name)),
            logo: s.logo.clone(),
        })
        .collect()
}

fn handle_client(mut stream: TcpStream, server: Arc<Server>) {
    let cfg = &server.cfg;
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".to_string());
    let Some(req) = read_request(&mut stream) else {
        return;
    };
    let head_only = req.method == "HEAD";
    if req.method != "GET" && !head_only && req.method != "POST" && req.method != "PUT" && req.method != "SUBSCRIBE"
        && req.method != "UNSUBSCRIBE"
    {
        respond_text(&mut stream, cfg, 405, "Method Not Allowed", "text/plain", "GET only\n", false);
        return;
    }
    // r2h-token auth (query param or header), C version compatible.
    if let Some(token) = &cfg.r2h_token {
        let given = query_param(&req.query, "r2h-token")
            .map(|s| url_decode(s))
            .or_else(|| req.header("x-r2h-token").map(|s| s.to_string()));
        if given.as_deref() != Some(token.as_str()) {
            respond_text(&mut stream, cfg, 403, "Forbidden", "text/plain", "bad r2h-token\n", head_only);
            return;
        }
    }
    if cfg.xff {
        if let Some(xff) = req.header("x-forwarded-for") {
            log(&format!("request from {peer} xff={xff} {} {}", req.method, req.path));
        }
    }
    // app-path-prefix mount point
    let path = if !cfg.app_path_prefix.is_empty() {
        match req.path.strip_prefix(&cfg.app_path_prefix) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                if rest.is_empty() { "/".to_string() } else { rest.to_string() }
            }
            _ => req.path.clone(),
        }
    } else {
        req.path.clone()
    };
    let player_path = cfg
        .player_page_path
        .clone()
        .unwrap_or_else(|| "/player".to_string());

    // --- status page: original web-ui SPA + SSE + management API ---
    let status_base = cfg.status_page_path.trim_end_matches('/').to_string();
    if path == "/api/status"
        || (path == status_base || path == "/status")
            && (query_param(&req.query, "format") == Some("json")
                || req.header("accept").map(|a| a.contains("application/json")).unwrap_or(false))
    {
        let body = status_json(&server);
        respond_text(&mut stream, cfg, 200, "OK", "application/json", &body, head_only);
        return;
    }
    if path == status_base || path == "/status" {
        serve_embedded_html(&mut stream, cfg, STATUS_HTML, head_only);
        return;
    }
    if path == format!("{status_base}/sse") || path == "/status/sse" {
        serve_status_sse(&mut stream, &server);
        return;
    }
    if let Some(api) = path
        .strip_prefix(&format!("{status_base}/api/"))
        .or_else(|| path.strip_prefix("/status/api/"))
    {
        handle_status_api(&mut stream, &server, &req, api, head_only);
        return;
    }

    // --- player page: original web-ui SPA (MSE) ---
    if path == player_path || path == "/player" {
        serve_embedded_html(&mut stream, cfg, PLAYER_HTML, head_only);
        return;
    }
    if path == "/status.webmanifest" || path == "/player.webmanifest" {
        let player = path.starts_with("/player");
        let name = if player { "R2H \\u64ad\\u653e\\u5668" } else { "R2H \\u9762\\u677f" };
        let start = if player { &player_path } else { &status_base };
        let body = format!(
            "{{\"name\":\"{name}\",\"short_name\":\"{name}\",\"start_url\":\".{start}\",\"display\":\"standalone\",\"icons\":[{{\"src\":\"./assets/icon-192.png\",\"sizes\":\"192x192\",\"type\":\"image/png\"}},{{\"src\":\"./assets/icon-512.png\",\"sizes\":\"512x512\",\"type\":\"image/png\"}}]}}"
        );
        respond_text(&mut stream, cfg, 200, "OK", "application/manifest+json", &body, head_only);
        return;
    }
    if let Some(asset) = path.strip_prefix("/assets/") {
        if let Some((ct, gz, body)) = embedded_asset(asset) {
            respond_asset(&mut stream, cfg, ct, gz, body, head_only);
            return;
        }
    }

    // --- playlist ---
    if path == "/playlist.m3u" || path == "/playlist" {
        if server.playlist.is_empty() && cfg.m3u_url.is_none() && cfg.inline_m3u.is_none() {
            respond_text(
                &mut stream, cfg, 404, "Not Found", "text/plain",
                "no playlist configured (start with --external-m3u <url> or [services] in config)\n",
                head_only,
            );
            return;
        }
        // First request may race the background fetch; try once inline.
        if server.playlist.is_empty() {
            server.playlist.refresh_now();
        }
        let pl = server.playlist.snapshot();
        let base = base_url(&req, cfg);
        let body = pl.render(&base, cfg.r2h_token.as_deref());
        respond_text(
            &mut stream, cfg, 200, "OK", "audio/x-mpegurl; charset=utf-8", &body, head_only,
        );
        return;
    }

    // --- EPG ---
    if path == "/epg.xml" || path == "/epg.xml.gz" {
        match server.playlist.epg(path.ends_with(".gz")) {
            Ok((bytes, ct)) => respond(&mut stream, cfg, 200, "OK", &ct, &bytes, head_only),
            Err(e) => respond_text(
                &mut stream, cfg, 502, "Bad Gateway", "text/plain",
                &format!("EPG unavailable: {e}\n"), head_only,
            ),
        }
        return;
    }

    // --- HDHomeRun ---
    if cfg.hdhomerun {
        let base = base_url(&req, cfg);
        match path.as_str() {
            "/discover.json" => {
                let body = discovery::hdhomerun_discover_json(
                    &base,
                    &cfg.friendly_name(),
                    &discovery::hdhomerun_device_id(),
                );
                respond_text(&mut stream, cfg, 200, "OK", "application/json", &body, head_only);
                return;
            }
            "/lineup.json" => {
                let body = discovery::hdhomerun_lineup_json(&disc_channels(&server, &req));
                respond_text(&mut stream, cfg, 200, "OK", "application/json", &body, head_only);
                return;
            }
            "/lineup_status.json" => {
                respond_text(
                    &mut stream, cfg, 200, "OK", "application/json",
                    &discovery::hdhomerun_lineup_status_json(),
                    head_only,
                );
                return;
            }
            "/lineup.post" => {
                respond_text(&mut stream, cfg, 200, "OK", "text/plain", "", head_only);
                return;
            }
            _ => {}
        }
    }

    // --- DLNA DMS ---
    if cfg.dlna_dms {
        let base = base_url(&req, cfg);
        let uuid = discovery::device_uuid(
            cfg.lan_device_id.as_deref().unwrap_or("rtp2httpd-rs"),
        );
        if path == "/dlna/device.xml" || path == "/dlna/description.xml" || path == "/description.xml" {
            let body = discovery::dlna_description_xml(&base, &cfg.friendly_name(), &uuid);
            respond_text(&mut stream, cfg, 200, "OK", "text/xml; charset=utf-8", &body, head_only);
            return;
        }
        if path == "/dlna/ContentDirectory.xml" || path == "/dlna/ConnectionManager.xml" {
            let body = discovery::dlna_scpd_xml(path.contains("ContentDirectory"));
            respond_text(&mut stream, cfg, 200, "OK", "text/xml; charset=utf-8", &body, head_only);
            return;
        }
        if path.starts_with("/dlna/control/") {
            let object_id = extract_xml_tag(&req.body, "ObjectID")
                .unwrap_or_else(|| "0".to_string());
            let body = discovery::dlna_browse_response(&disc_channels(&server, &req), &object_id);
            respond_text(&mut stream, cfg, 200, "OK", "text/xml; charset=utf-8", &body, head_only);
            return;
        }
        if path.starts_with("/dlna/event/") {
            // Accept subscriptions, no events pushed (simplified DMS).
            let head = "HTTP/1.1 200 OK\r\nSID: uuid:rtp2httpd-rs\r\nTIMEOUT: Second-1800\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(head.as_bytes());
            return;
        }
    }

    if path == "/" {
        if !server.playlist.is_empty() || cfg.m3u_url.is_some() {
            serve_embedded_html(&mut stream, cfg, PLAYER_HTML, head_only);
        } else {
            respond_text(
                &mut stream, cfg, 200, "OK", "text/plain; charset=utf-8",
                &format!(
                    "{}\n\nEndpoints:\n  /rtp/<multicast-ip>:<port>[?fcc=<ip>:<port>]\n  /udp/<ip>:<port>\n  /rtsp/<host>:<port>/<path>\n  /http/<host>/<path>\n  {}\n  {}\n  /playlist.m3u\n  /epg.xml\n",
                    crate::config::VERSION, cfg.status_page_path, player_path
                ),
                head_only,
            );
        }
        return;
    }

    // --- direct stream URLs ---
    if cfg.udpxy {
        if let Some(rest) = path.strip_prefix("/rtp/").or_else(|| path.strip_prefix("/udp/")) {
            stream_rtp(&mut stream, &server, &req, rest, &peer, head_only);
            return;
        }
        if let Some(rest) = path.strip_prefix("/rtsp/") {
            let url = format!("rtsp://{rest}");
            stream_source(
                &mut stream, &server, &req,
                ChannelSource::Rtsp {
                    ifname: extract_ifname(&req.query, "r2h-ifname"),
                    url,
                    query: req.query.clone(),
                },
                &peer, head_only,
            );
            return;
        }
        if let Some(rest) = path.strip_prefix("/http/") {
            let url = format!("http://{rest}");
            proxy_http(&mut stream, &server, &req, &url, head_only);
            return;
        }
        if let Some(rest) = path.strip_prefix("/https/") {
            let url = format!("https://{rest}");
            proxy_http(&mut stream, &server, &req, &url, head_only);
            return;
        }
    }

    // --- HDHomeRun auto/v<guide number> ---
    if cfg.hdhomerun {
        if let Some(num) = path.strip_prefix("/auto/v") {
            if let Ok(n) = num.parse::<usize>() {
                let pl = server.playlist.snapshot();
                if n >= 1 && n <= pl.services.len() {
                    let svc = &pl.services[n - 1];
                    match &svc.upstream {
                        Upstream::Rtp { addr, query } => {
                            let merged = merge_query(query, &req.query);
                            let fake = Request {
                                method: req.method.clone(),
                                path: req.path.clone(),
                                query: merged,
                                host: req.host.clone(),
                                headers: req.headers.clone(),
                                body: Vec::new(),
                            };
                            stream_rtp(&mut stream, &server, &fake, addr, &peer, head_only);
                        }
                        Upstream::Rtsp { url } => {
                            stream_source(
                                &mut stream, &server, &req,
                                ChannelSource::Rtsp {
                                    ifname: extract_ifname(&req.query, "r2h-ifname")
                                        .or_else(|| {
                                            url.split_once('?').and_then(|(_, q)| {
                                                extract_ifname(q, "r2h-ifname")
                                            })
                                        }),
                                    url: url.clone(),
                                    query: req.query.clone(),
                                },
                                &peer, head_only,
                            );
                        }
                        Upstream::Http { url } => {
                            proxy_http(&mut stream, &server, &req, url, head_only);
                        }
                    }
                    return;
                }
            }
        }
        if path == "/device.xml" {
            let base = base_url(&req, cfg);
            let uuid = discovery::device_uuid(
                cfg.lan_device_id.as_deref().unwrap_or("rtp2httpd-rs"),
            );
            let body = discovery::dlna_description_xml(&base, &cfg.friendly_name(), &uuid);
            respond_text(&mut stream, cfg, 200, "OK", "text/xml; charset=utf-8", &body, head_only);
            return;
        }
    }

    // --- named service from playlist ---
    let name = url_decode(path.trim_start_matches('/'));
    let pl = server.playlist.snapshot();
    if let Some(svc) = pl.find(&name) {
        match &svc.upstream {
            Upstream::Rtp { addr, query } => {
                // Request query (catchup etc.) merges over configured.
                let merged = merge_query(query, &req.query);
                let fake = Request {
                    method: req.method.clone(),
                    path: req.path.clone(),
                    query: merged,
                    host: req.host.clone(),
                    headers: req.headers.clone(),
                    body: Vec::new(),
                };
                stream_rtp(&mut stream, &server, &fake, addr, &peer, head_only);
            }
            Upstream::Rtsp { url } => {
                stream_source(
                    &mut stream, &server, &req,
                    ChannelSource::Rtsp {
                        ifname: extract_ifname(&req.query, "r2h-ifname").or_else(|| {
                            url.split_once('?')
                                .and_then(|(_, q)| extract_ifname(q, "r2h-ifname"))
                        }),
                        url: url.clone(),
                        query: req.query.clone(),
                    },
                    &peer, head_only,
                );
            }
            Upstream::Http { url } => {
                let mut url = url.clone();
                if !req.query.is_empty() {
                    url.push(if url.contains('?') { '&' } else { '?' });
                    url.push_str(&req.query);
                }
                proxy_http(&mut stream, &server, &req, &url, head_only);
            }
        }
        return;
    }

    respond_text(&mut stream, cfg, 404, "Not Found", "text/plain", "not found\n", head_only);
}

/// r2h-ifname / r2h-ifname-fcc per-request interface override
/// (C extract_common_params). Validated like IFNAMSIZ.
pub fn extract_ifname(query: &str, name: &str) -> Option<String> {
    let v = query_param(query, name)?;
    let v = url_decode(v);
    if v.is_empty()
        || v.len() >= 16
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
    {
        return None;
    }
    Some(v)
}

fn merge_query(base: &str, extra: &str) -> String {
    // extra wins on duplicate keys
    let extra_keys: Vec<&str> = extra
        .split('&')
        .filter_map(|p| p.split_once('=').map(|(k, _)| k))
        .collect();
    let mut parts: Vec<String> = base
        .split('&')
        .filter(|p| !p.is_empty())
        .filter(|p| {
            let k = p.split_once('=').map(|(k, _)| k).unwrap_or(p);
            !extra_keys.contains(&k)
        })
        .map(|s| s.to_string())
        .collect();
    if !extra.is_empty() {
        parts.push(extra.to_string());
    }
    parts.join("&")
}

fn extract_xml_tag(body: &[u8], tag: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    Some(text[start..end].trim().to_string())
}

fn stream_rtp(
    stream: &mut TcpStream,
    server: &Server,
    req: &Request,
    rest: &str,
    peer: &str,
    head_only: bool,
) {
    let cfg = &server.cfg;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (ip_str, port_str) = match rest.rsplit_once(':') {
        Some((ip, port)) => (ip, port),
        None => (rest, "1234"),
    };
    let (Ok(group), Ok(port)) = (ip_str.parse::<Ipv4Addr>(), port_str.parse::<u16>()) else {
        respond_text(stream, cfg, 400, "Bad Request", "text/plain", "invalid ip or port\n", head_only);
        return;
    };
    let mut fcc: Option<(SocketAddrV4, FccKind)> = None;
    if let Some(fcc_param) = query_param(&req.query, "fcc") {
        let kind = match query_param(&req.query, "fcc-type") {
            Some("huawei") => FccKind::Huawei,
            _ => FccKind::Telecom,
        };
        match fcc_param.parse::<SocketAddr>() {
            Ok(SocketAddr::V4(v4)) => fcc = Some((v4, kind)),
            _ => {
                respond_text(
                    stream, cfg, 400, "Bad Request", "text/plain",
                    "invalid fcc parameter, expected fcc=<ipv4>:<port>\n", head_only,
                );
                return;
            }
        }
    }
    let fec_port = query_param(&req.query, "fec").and_then(|v| v.parse::<u16>().ok());
    let source = ChannelSource::Rtp {
        key: ChannelKey { group, port },
        fcc,
        fec_port,
        ifname: extract_ifname(&req.query, "r2h-ifname"),
        ifname_fcc: extract_ifname(&req.query, "r2h-ifname-fcc"),
    };
    stream_source(stream, server, req, source, peer, head_only);
}

fn stream_source(
    stream: &mut TcpStream,
    server: &Server,
    req: &Request,
    source: ChannelSource,
    peer: &str,
    head_only: bool,
) {
    let cfg = &server.cfg;
    if head_only {
        // Headers only, no client slot (C version too). Fast path for
        // player thumbnail/probe requests.
        let cors = cfg.cors_allow_origin.as_deref().unwrap_or("*");
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: video/mp2t\r\nAccess-Control-Allow-Origin: {cors}\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(headers.as_bytes());
        return;
    }
    let label = source.label();
    let snapshot = cfg.video_snapshot
        && (query_param(&req.query, "snapshot") == Some("1")
            || req.header("x-request-snapshot").is_some());
    // RTP streams go to an epoll worker (no per-client thread);
    // RTSP and snapshot keep the subscription path.
    if matches!(source, ChannelSource::Rtp { .. }) && !snapshot {
        log(&format!("client {peer} -> {label}"));
        let cloned = match stream.try_clone() {
            Ok(c) => c,
            Err(e) => {
                respond_text(stream, cfg, 503, "Service Unavailable", "text/plain", &format!("{e}\n"), false);
                return;
            }
        };
        if let Err(e) = server.manager.add_client(source, cloned, peer.to_string()) {
            respond_text(stream, cfg, 503, "Service Unavailable", "text/plain", &format!("{e}\n"), false);
        }
        return;
    }
    let sub = match server.manager.subscribe_source(source) {
        Ok(s) => s,
        Err(e) => {
            respond_text(stream, cfg, 503, "Service Unavailable", "text/plain", &format!("{e}\n"), false);
            return;
        }
    };
    log(&format!("client {peer} -> {label}"));
    if snapshot {
        serve_snapshot(stream, server, &sub);
        server.manager.unsubscribe(&sub);
        return;
    }
    serve_ts(stream, server, &sub, peer, &label);
    server.manager.unsubscribe(&sub);
}


/// writev() all batches, handling partial writes.
fn writev_all(
    stream: &TcpStream,
    batches: &[std::sync::Arc<Vec<u8>>],
) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let mut iovs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 16];
    for (i, b) in batches.iter().enumerate() {
        iovs[i].iov_base = b.as_ptr() as *mut libc::c_void;
        iovs[i].iov_len = b.len();
    }
    let iovs = &mut iovs[..batches.len()];
    let mut idx = 0usize;
    while idx < iovs.len() {
        let rc = unsafe {
            libc::writev(
                stream.as_raw_fd(),
                iovs[idx..].as_ptr(),
                (iovs.len() - idx) as i32,
            )
        };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if rc == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        let mut n = rc as usize;
        while n > 0 && idx < iovs.len() {
            if n >= iovs[idx].iov_len {
                n -= iovs[idx].iov_len;
                idx += 1;
            } else {
                iovs[idx].iov_base =
                    unsafe { (iovs[idx].iov_base as *mut u8).add(n) } as *mut libc::c_void;
                iovs[idx].iov_len -= n;
                n = 0;
            }
        }
    }
    Ok(())
}

fn serve_ts(stream: &mut TcpStream, server: &Server, sub: &Subscription, peer: &str, label: &str) {
    let cfg = &server.cfg;
    // Lazy headers: 200 only once first media arrives; 503 if the
    // channel is dead so players retry instead of hanging.
    let first = match sub.rx.recv_timeout(Duration::from_secs(5)) {
        Ok(p) => p,
        Err(_) => {
            respond_text(
                stream, cfg, 503, "Service Unavailable", "text/plain",
                "no stream data (channel unavailable or FCC/multicast not flowing)\n", false,
            );
            return;
        }
    };
    let cors = cfg.cors_allow_origin.as_deref().unwrap_or("*");
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: video/mp2t\r\nCache-Control: no-cache\r\nAccess-Control-Allow-Origin: {cors}\r\nConnection: close\r\n\r\n"
    );
    stream.set_nodelay(true).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
    if stream.write_all(headers.as_bytes()).is_err() || stream.write_all(&first).is_err() {
        return;
    }
    let mut sent: u64 = first.len() as u64;
    // The channel thread already coalesces ~3-6ms of TS per batch;
    // here we just drain whatever else is queued and writev it in
    // one syscall, no extra copying or timer wakeups.
    let mut batches: Vec<std::sync::Arc<Vec<u8>>> = Vec::with_capacity(16);
    loop {
        match sub.rx.recv_timeout(Duration::from_secs(1)) {
            Ok(payload) => {
                batches.clear();
                batches.push(payload);
                while batches.len() < 16 {
                    match sub.rx.try_recv() {
                        Ok(p) => batches.push(p),
                        Err(_) => break,
                    }
                }
                let n: u64 = batches.iter().map(|b| b.len() as u64).sum();
                if writev_all(stream, &batches).is_err() {
                    break;
                }
                sent += n;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !sub.channel.alive.load(Ordering::Relaxed) {
                    break;
                }
                if client_gone(stream) {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    log(&format!(
        "client {peer} disconnected from {label} after {sent} bytes (dropped_slow={})",
        sub.dropped.load(Ordering::Relaxed)
    ));
}

/// Non-destructive disconnect probe: MSG_PEEK with a 1-byte buffer on a
/// temporarily nonblocking socket. Ok(0) = peer closed.
fn client_gone(stream: &TcpStream) -> bool {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return false;
        }
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        let mut byte = [0u8; 1];
        let n = libc::recv(
            fd,
            byte.as_mut_ptr() as *mut libc::c_void,
            1,
            libc::MSG_PEEK,
        );
        let err = std::io::Error::last_os_error();
        libc::fcntl(fd, libc::F_SETFL, flags);
        if n == 0 {
            return true;
        }
        if n < 0
            && err.kind() != std::io::ErrorKind::WouldBlock
            && err.raw_os_error() != Some(libc::EAGAIN)
        {
            return true;
        }
        false
    }
}

fn serve_snapshot(stream: &mut TcpStream, server: &Server, sub: &Subscription) {
    let cfg = &server.cfg;
    let ffmpeg = cfg.ffmpeg_path.clone().unwrap_or_else(|| "ffmpeg".to_string());
    // Collect up to ~3s / 4MB of TS, then extract one frame.
    let mut ts: Vec<u8> = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while ts.len() < 4 * 1024 * 1024 && std::time::Instant::now() < deadline {
        match sub.rx.recv_timeout(Duration::from_millis(500)) {
            Ok(p) => ts.extend_from_slice(&p),
            Err(_) => {
                if !ts.is_empty() {
                    break;
                }
            }
        }
        if ts.len() > 512 * 1024 {
            break;
        }
    }
    if ts.is_empty() {
        respond_text(stream, cfg, 503, "Service Unavailable", "text/plain", "no stream data for snapshot\n", false);
        return;
    }
    let mut args: Vec<String> = cfg
        .ffmpeg_args
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    args.extend(
        ["-i", "pipe:0", "-frames:v", "1", "-f", "image2pipe", "-vcodec", "mjpeg", "pipe:1"]
            .iter()
            .map(|s| s.to_string()),
    );
    let child = std::process::Command::new(&ffmpeg)
        .args(&args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            respond_text(
                stream, cfg, 503, "Service Unavailable", "text/plain",
                &format!("ffmpeg unavailable ({ffmpeg}): {e}\n"), false,
            );
            return;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&ts);
    }
    match child.wait_with_output() {
        Ok(out) if out.status.success() && out.stdout.starts_with(&[0xFF, 0xD8]) => {
            respond(stream, cfg, 200, "OK", "image/jpeg", &out.stdout, false);
        }
        _ => respond_text(
            stream, cfg, 503, "Service Unavailable", "text/plain",
            "snapshot conversion failed\n", false,
        ),
    }
}

/// HTTP reverse proxy for /http/<host>/<path> and http(s) playlist
/// entries. Streams the body; rewrites HLS playlists so segment URLs
/// also go through this proxy (C version http_proxy_rewrite).
/// Connect to an HTTP upstream honoring r2h-ifname (query or
/// configured URL) over upstream_interface_http/general config:
/// bind the interface source IP and SO_BINDTODEVICE, mirroring C
/// upstream_connect_next + bind_to_upstream_interface.
fn connect_upstream(
    cfg: &Config,
    req: &Request,
    url: &str,
    authority: &str,
) -> std::io::Result<TcpStream> {
    let over = extract_ifname(&req.query, "r2h-ifname").or_else(|| {
        url.split_once('?')
            .and_then(|(_, q)| extract_ifname(q, "r2h-ifname"))
    });
    let iface = cfg.http_interface_for(over.as_deref());
    let Some(iface) = iface else {
        return TcpStream::connect(authority);
    };
    let addrs: Vec<std::net::SocketAddr> =
        std::net::ToSocketAddrs::to_socket_addrs(&authority)?.collect();
    let mut last_err = None;
    for addr in addrs {
        let domain = if addr.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let sock = match socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP)) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        crate::channel::bind_socket_to_device(&sock, &iface);
        if addr.is_ipv4() {
            if let Some(ip) = crate::config::resolve_interface_ipv4(&iface) {
                let _ = sock.bind(&std::net::SocketAddr::from((ip, 0)).into());
            }
        }
        match sock.connect_timeout(&addr.into(), Duration::from_secs(10)) {
            Ok(()) => return Ok(sock.into()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no upstream address")
    }))
}

fn proxy_http(stream: &mut TcpStream, server: &Server, req: &Request, url: &str, head_only: bool) {
    let cfg = &server.cfg;
    if url.starts_with("https://") {
        // No TLS stack in-binary; curl/wget fallback, buffered.
        match crate::m3u::fetch_bytes(url) {
            Ok(body) => {
                let ct = guess_content_type(url);
                let body = maybe_rewrite_hls(&body, url, req, cfg);
                respond(stream, cfg, 200, "OK", ct, &body, head_only);
            }
            Err(e) => respond_text(
                stream, cfg, 502, "Bad Gateway", "text/plain",
                &format!("https proxy failed: {e}\n"), head_only,
            ),
        }
        return;
    }
    let rest = url.strip_prefix("http://").unwrap_or(url);
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let mut upstream = match connect_upstream(cfg, req, url, authority) {
        Ok(s) => s,
        Err(e) => {
            respond_text(
                stream, cfg, 502, "Bad Gateway", "text/plain",
                &format!("connect {authority}: {e}\n"), head_only,
            );
            return;
        }
    };
    upstream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    let ua = cfg
        .http_proxy_user_agent
        .clone()
        .or_else(|| req.header("user-agent").map(|s| s.to_string()))
        .unwrap_or_else(|| "rtp2httpd-rs".to_string());
    let mut out_req = format!(
        "{} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nConnection: close\r\n",
        if head_only { "HEAD" } else { "GET" }
    );
    if let Some(range) = req.header("range") {
        out_req.push_str(&format!("Range: {range}\r\n"));
    }
    out_req.push_str("\r\n");
    if upstream.write_all(out_req.as_bytes()).is_err() {
        return;
    }
    // Read response head.
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        match upstream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return,
        }
        if buf.len() > 65536 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let is_hls = url.contains(".m3u8")
        || head.to_ascii_lowercase().contains("mpegurl");
    let cors = cfg.cors_allow_origin.as_deref().unwrap_or("*");
    if is_hls && !head_only {
        // Buffer + rewrite segment URLs.
        let mut body = buf[head_end..].to_vec();
        loop {
            match upstream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
            if body.len() > 8 * 1024 * 1024 {
                break;
            }
        }
        let body = decode_maybe_chunked(&head, &body);
        let body = maybe_rewrite_hls(&body, url, req, cfg);
        respond(stream, cfg, 200, "OK", "application/vnd.apple.mpegurl", &body, false);
        return;
    }
    // Stream through: forward head (strip hop-by-hop), then body.
    let mut out_head = String::new();
    for (i, line) in head.lines().enumerate() {
        if i == 0 {
            out_head.push_str(line);
            out_head.push_str("\r\n");
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("connection:")
            || lower.starts_with("transfer-encoding:")
            || lower.starts_with("keep-alive:")
        {
            continue;
        }
        out_head.push_str(line);
        out_head.push_str("\r\n");
    }
    out_head.push_str(&format!(
        "Access-Control-Allow-Origin: {cors}\r\nConnection: close\r\n\r\n"
    ));
    if stream.write_all(out_head.as_bytes()).is_err() || head_only {
        return;
    }
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    if chunked {
        // Dechunk on the fly with a simple state machine over reads.
        let mut pending = buf[head_end..].to_vec();
        loop {
            // Try to emit complete chunks from pending.
            loop {
                let Some(nl) = find_subslice(&pending, b"\r\n") else { break };
                let size = usize::from_str_radix(
                    String::from_utf8_lossy(&pending[..nl])
                        .trim()
                        .split(';')
                        .next()
                        .unwrap_or("0"),
                    16,
                )
                .unwrap_or(0);
                if size == 0 {
                    return;
                }
                if pending.len() < nl + 2 + size + 2 {
                    break;
                }
                if stream.write_all(&pending[nl + 2..nl + 2 + size]).is_err() {
                    return;
                }
                pending.drain(..nl + 2 + size + 2);
            }
            match upstream.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => pending.extend_from_slice(&chunk[..n]),
                Err(_) => return,
            }
        }
    } else {
        if stream.write_all(&buf[head_end..]).is_err() {
            return;
        }
        loop {
            match upstream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if stream.write_all(&chunk[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
}

fn decode_maybe_chunked(head: &str, body: &[u8]) -> Vec<u8> {
    if !head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        return body.to_vec();
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let Some(nl) = find_subslice(&body[pos..], b"\r\n") else { break };
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&body[pos..pos + nl])
                .trim()
                .split(';')
                .next()
                .unwrap_or("0"),
            16,
        )
        .unwrap_or(0);
        pos += nl + 2;
        if size == 0 {
            break;
        }
        let end = (pos + size).min(body.len());
        out.extend_from_slice(&body[pos..end]);
        pos = end + 2;
    }
    out
}

fn guess_content_type(url: &str) -> &'static str {
    if url.contains(".m3u8") {
        "application/vnd.apple.mpegurl"
    } else if url.contains(".ts") {
        "video/mp2t"
    } else if url.contains(".xml") {
        "application/xml; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

/// Rewrite HLS segment/playlist URLs to go through /http/ proxy.
fn maybe_rewrite_hls(body: &[u8], url: &str, req: &Request, cfg: &Config) -> Vec<u8> {
    let text = String::from_utf8_lossy(body);
    if !text.contains("#EXTM3U") {
        return body.to_vec();
    }
    let base = base_url(req, cfg);
    let dir = match url.rfind('/') {
        Some(i) => &url[..i + 1],
        None => url,
    };
    let mut out = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            // URI="..." attributes inside tags also need rewriting.
            out.push_str(&rewrite_uri_attr(line, dir, &base));
            out.push('\n');
            continue;
        }
        let abs = if t.starts_with("http://") || t.starts_with("https://") {
            t.to_string()
        } else if let Some(rest) = t.strip_prefix('/') {
            // scheme://authority + /path
            match url.find("://") {
                Some(i) => match url[i + 3..].find('/') {
                    Some(j) => format!("{}/{}", &url[..i + 3 + j], rest),
                    None => format!("{url}/{rest}"),
                },
                None => t.to_string(),
            }
        } else {
            format!("{dir}{t}")
        };
        out.push_str(&proxy_wrap(&abs, &base));
        out.push('\n');
    }
    out.into_bytes()
}

fn proxy_wrap(abs_url: &str, base: &str) -> String {
    if let Some(rest) = abs_url.strip_prefix("http://") {
        format!("{base}/http/{rest}")
    } else if let Some(rest) = abs_url.strip_prefix("https://") {
        format!("{base}/https/{rest}")
    } else {
        abs_url.to_string()
    }
}

fn rewrite_uri_attr(line: &str, dir: &str, base: &str) -> String {
    if let Some(i) = line.find("URI=\"") {
        let rest = &line[i + 5..];
        if let Some(end) = rest.find('"') {
            let uri = &rest[..end];
            let abs = if uri.starts_with("http") {
                uri.to_string()
            } else {
                format!("{dir}{uri}")
            };
            return format!("{}URI=\"{}\"{}", &line[..i], proxy_wrap(&abs, base), &rest[end + 1..]);
        }
    }
    line.to_string()
}

fn status_json(server: &Server) -> String {
    let channels = server.manager.status();
    let mut body = String::from("{\n  \"version\": \"");
    body.push_str(crate::config::VERSION);
    body.push_str("\",\n  \"clients\": ");
    body.push_str(
        &server
            .manager
            .total_clients
            .load(Ordering::Relaxed)
            .to_string(),
    );
    body.push_str(",\n  \"channels\": [");
    for (i, c) in channels.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&format!(
            "\n    {{\"label\": \"{}\", \"group\": \"{}\", \"port\": {}, \"clients\": {}, \"packets_in\": {}, \"bytes_in\": {}, \"bytes_out\": {}, \"dropped_slow\": {}, \"fcc_state\": \"{}\", \"uptime_secs\": {}}}",
            json_escape(&c.label),
            c.group,
            c.port,
            c.clients,
            c.packets_in,
            c.bytes_in,
            c.bytes_out,
            c.dropped_slow,
            json_escape(&c.fcc_state),
            c.uptime_secs
        ));
    }
    if !channels.is_empty() {
        body.push_str("\n  ");
    }
    body.push_str("]\n}\n");
    body
}

// ---------------------------------------------------------------------------
// Embedded original web-ui (status + player SPAs), extracted verbatim
// from src/embedded_web_data.h (same repo, GPL-2.0). JS/CSS/wasm are
// served gzip-encoded exactly as the C version does.
// ---------------------------------------------------------------------------

const STATUS_HTML: &[u8] = include_bytes!("../assets/status.html");
const PLAYER_HTML: &[u8] = include_bytes!("../assets/player.html");

fn embedded_asset(name: &str) -> Option<(&'static str, bool, &'static [u8])> {
    match name {
        "status-DlG2jS1e.js" => Some((
            "application/javascript; charset=utf-8",
            true,
            include_bytes!("../assets/status-DlG2jS1e.js.gz"),
        )),
        "player-DYBlQYPj.js" => Some((
            "application/javascript; charset=utf-8",
            true,
            include_bytes!("../assets/player-DYBlQYPj.js.gz"),
        )),
        "use-theme-BgpxPHbH.js" => Some((
            "application/javascript; charset=utf-8",
            true,
            include_bytes!("../assets/use-theme-BgpxPHbH.js.gz"),
        )),
        "use-theme-D8up5Duj.css" => Some((
            "text/css; charset=utf-8",
            true,
            include_bytes!("../assets/use-theme-D8up5Duj.css.gz"),
        )),
        "mp2_decoder-CMFklPnV.wasm" => Some((
            "application/wasm",
            true,
            include_bytes!("../assets/mp2_decoder-CMFklPnV.wasm.gz"),
        )),
        "icon-192.png" => Some(("image/png", false, include_bytes!("../assets/icon-192.png"))),
        "icon-512.png" => Some(("image/png", false, include_bytes!("../assets/icon-512.png"))),
        _ => None,
    }
}

fn respond_asset(
    stream: &mut TcpStream,
    cfg: &Config,
    content_type: &str,
    gz: bool,
    body: &[u8],
    head_only: bool,
) {
    let cors = cfg.cors_allow_origin.as_deref().unwrap_or("*");
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{}Content-Length: {}\r\nCache-Control: public, max-age=31536000, immutable\r\nAccess-Control-Allow-Origin: {cors}\r\nConnection: close\r\n\r\n",
        if gz { "Content-Encoding: gzip\r\n" } else { "" },
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(body);
    }
}

/// Inject runtime config after <head> like the C embedded handler.
fn serve_embedded_html(stream: &mut TcpStream, cfg: &Config, html: &[u8], head_only: bool) {
    let prefix = &cfg.app_path_prefix;
    let injection = format!(
        "<base href=\"{prefix}/\">\n<script>window.__RTP2HTTPD_CONFIG__={{\"appPathPrefix\":\"{}\",\"logLevel\":{},\"castEnabled\":{}}};</script>\n",
        json_escape(prefix),
        crate::channel::log_level(),
        if cfg.dlna_dmc { "true" } else { "false" }
    );
    let text = String::from_utf8_lossy(html);
    let body = match text.find("<head>") {
        Some(i) => format!("{}{}{}", &text[..i + 6], injection, &text[i + 6..]),
        None => format!("{injection}{text}"),
    };
    respond_text(stream, cfg, 200, "OK", "text/html; charset=utf-8", &body, head_only);
}

fn server_start_ms() -> u64 {
    static START: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *START.get_or_init(crate::channel::unix_ms)
}

/// C-version StatusPayload (web-ui/src/types.ts), real worker metrics.
fn status_payload_json(server: &Server, logs_mode: &str, logs: &[crate::channel::LogEntry]) -> String {
    let cfg = &server.cfg;
    let clients = crate::channel::clients_snapshot();
    let now_ms = crate::channel::unix_ms();
    let mut total_bytes: u64 = 0;
    let mut total_bw: u64 = 0;
    let mut clients_json = String::new();
    for (i, c) in clients.iter().enumerate() {
        if i > 0 {
            clients_json.push(',');
        }
        total_bytes += c.bytes_sent;
        total_bw += c.bandwidth;
        clients_json.push_str(&format!(
            "{{\"clientId\":\"{}\",\"workerPid\":{},\"durationMs\":{},\"clientAddr\":\"{}\",\"serviceUrl\":\"{}\",\"state\":{},\"bytesSent\":{},\"currentBandwidth\":{},\"queueBytes\":{},\"queueLimitBytes\":{},\"queueBytesHighwater\":{},\"droppedBytes\":{},\"slow\":{}}}",
            json_escape(&c.client_id),
            std::process::id(),
            c.started.elapsed().as_millis(),
            json_escape(&c.peer),
            json_escape(&c.service_url),
            c.state,
            c.bytes_sent,
            c.bandwidth,
            c.queue_bytes,
            c.queue_limit_bytes,
            c.queue_highwater,
            c.dropped_bytes,
            c.slow
        ));
    }
    let n_workers = server.manager.worker_count();
    let mut workers_json = String::new();
    for w in 0..n_workers {
        if w > 0 {
            workers_json.push(',');
        }
        let mine: Vec<_> = clients.iter().filter(|c| c.worker_idx == w).collect();
        let w_bytes: u64 = mine.iter().map(|c| c.bytes_sent).sum();
        let w_bw: u64 = mine.iter().map(|c| c.bandwidth).sum();
        workers_json.push_str(&format!(
            "{{\"id\":{w},\"pid\":{},\"activeClients\":{},\"totalBandwidth\":{w_bw},\"totalBytes\":{w_bytes},\"send\":{{\"total\":0,\"eagain\":0,\"enobufs\":0,\"batch\":0}},\"pool\":{{\"total\":0,\"free\":0,\"used\":0,\"max\":0,\"expansions\":0,\"exhaustions\":0,\"utilization\":0}},\"controlPool\":{{\"total\":0,\"free\":0,\"used\":0,\"max\":0,\"expansions\":0,\"exhaustions\":0,\"utilization\":0}}}}",
            std::process::id(),
            mine.len()
        ));
    }
    let mut logs_json = String::new();
    for (i, l) in logs.iter().enumerate() {
        if i > 0 {
            logs_json.push(',');
        }
        logs_json.push_str(&format!(
            "{{\"timestamp\":{},\"levelName\":\"{}\",\"message\":\"{}\"}}",
            l.timestamp_ms,
            json_escape(&l.level_name),
            json_escape(&l.message)
        ));
    }
    format!(
        "{{\"serverStartTime\":{},\"uptimeMs\":{},\"currentLogLevel\":{},\"version\":\"{}\",\"maxClients\":{},\"clients\":[{}],\"totalClients\":{},\"totalBytesSent\":{},\"totalBandwidth\":{},\"pool\":{{\"total\":0,\"free\":0,\"used\":0,\"max\":0,\"expansions\":0,\"exhaustions\":0,\"utilization\":0}},\"controlPool\":{{\"total\":0,\"free\":0,\"used\":0,\"max\":0,\"expansions\":0,\"exhaustions\":0,\"utilization\":0}},\"send\":{{\"total\":0,\"eagain\":0,\"enobufs\":0,\"batch\":0}},\"workers\":[{}],\"logsMode\":\"{logs_mode}\",\"logs\":[{}]}}",
        server_start_ms(),
        now_ms.saturating_sub(server_start_ms()),
        crate::channel::log_level(),
        crate::config::VERSION,
        cfg.maxclients,
        clients_json,
        clients.len(),
        total_bytes,
        total_bw,
        workers_json,
        logs_json
    )
}

fn serve_status_sse(stream: &mut TcpStream, server: &Server) {
    let cors = server.cfg.cors_allow_origin.as_deref().unwrap_or("*");
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nAccess-Control-Allow-Origin: {cors}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    stream.set_nodelay(true).ok();
    let mut sent_logs = 0usize;
    let mut first = true;
    loop {
        let all_logs = crate::channel::logs_snapshot();
        let (mode, logs): (&str, &[crate::channel::LogEntry]) = if first {
            sent_logs = all_logs.len();
            ("full", &all_logs[..])
        } else if all_logs.len() > sent_logs {
            let new = &all_logs[sent_logs..];
            sent_logs = all_logs.len();
            ("incremental", new)
        } else {
            if all_logs.len() < sent_logs {
                sent_logs = all_logs.len();
            }
            ("none", &[])
        };
        first = false;
        let payload = status_payload_json(server, mode, logs);
        if stream
            .write_all(format!("data: {payload}\n\n").as_bytes())
            .is_err()
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn form_param(body: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    text.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == name {
            Some(url_decode(&v.replace('+', " ")))
        } else {
            None
        }
    })
}

fn handle_status_api(
    stream: &mut TcpStream,
    server: &Server,
    req: &Request,
    api: &str,
    head_only: bool,
) {
    let cfg = &server.cfg;
    let ok = |stream: &mut TcpStream| {
        respond_text(stream, cfg, 200, "OK", "application/json", "{\"ok\":true}", head_only)
    };
    match api {
        "disconnect" => {
            let id = form_param(&req.body, "client_id").unwrap_or_default();
            if server.manager.disconnect_client(&id) {
                ok(stream);
            } else {
                respond_text(stream, cfg, 404, "Not Found", "application/json",
                    "{\"error\":\"client not found\"}", head_only);
            }
        }
        "log-level" => {
            let level = form_param(&req.body, "level")
                .and_then(|v| v.parse::<i32>().ok())
                .unwrap_or(1);
            crate::channel::set_log_level(level);
            ok(stream);
        }
        "clear-logs" => {
            crate::channel::clear_logs();
            ok(stream);
        }
        "reload-config" => {
            // Playlist/EPG refresh is the reloadable part in Rust版.
            server.playlist.refresh_now();
            ok(stream);
        }
        "restart-workers" => {
            respond_text(stream, cfg, 501, "Not Implemented", "application/json",
                "{\"error\":\"workers are threads in Rust version; restart the service\"}", head_only);
        }
        "cast" => {
            respond_text(stream, cfg, 200, "OK", "application/json",
                "{\"searching\":false,\"devices\":[]}", head_only);
        }
        _ if api.starts_with("cast/") => {
            respond_text(stream, cfg, 501, "Not Implemented", "application/json",
                "{\"error\":\"cast_not_enabled\"}", head_only);
        }
        _ => respond_text(stream, cfg, 404, "Not Found", "application/json",
            "{\"error\":\"unknown api\"}", head_only),
    }
}

#[cfg(test)]
mod tests {
    use super::extract_ifname;

    #[test]
    fn ifname_extraction() {
        assert_eq!(
            extract_ifname("fcc=1.2.3.4:15970&r2h-ifname=pppoe-wan", "r2h-ifname")
                .unwrap(),
            "pppoe-wan"
        );
        assert_eq!(
            extract_ifname("r2h-ifname-fcc=pon0.80", "r2h-ifname-fcc").unwrap(),
            "pon0.80"
        );
        assert!(extract_ifname("r2h-ifname=", "r2h-ifname").is_none());
        assert!(extract_ifname("r2h-ifname=way-too-long-interface-name", "r2h-ifname").is_none());
        assert!(extract_ifname("r2h-ifname=eth0;rm", "r2h-ifname").is_none());
        assert!(extract_ifname("other=1", "r2h-ifname").is_none());
    }
}
