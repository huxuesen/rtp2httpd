//! Minimal HTTP/1.1 server: /rtp/, /udp/, status page, /playlist.m3u.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use crate::channel::{log, ChannelKey, Manager};
use crate::config::Config;
use crate::m3u;

pub fn serve(cfg: Arc<Config>, manager: Arc<Manager>) -> Result<(), String> {
    let mut handles = Vec::new();
    for addr in &cfg.listen {
        let listener = TcpListener::bind(addr)
            .map_err(|e| format!("bind {addr}: {e}"))?;
        log(&format!("listening on http://{addr}"));
        let cfg = cfg.clone();
        let manager = manager.clone();
        handles.push(std::thread::spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        let cfg = cfg.clone();
                        let manager = manager.clone();
                        let _ = std::thread::Builder::new()
                            .stack_size(1024 * 1024)
                            .spawn(move || handle_client(s, cfg, manager));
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
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .ok();
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut host = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                host = Some(v.trim().to_string());
            }
        }
    }
    Some(Request {
        method,
        path,
        query,
        host,
    })
}

fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == name {
            Some(v)
        } else {
            None
        }
    })
}

fn respond_text(stream: &mut TcpStream, status: u16, reason: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn handle_client(mut stream: TcpStream, cfg: Arc<Config>, manager: Arc<Manager>) {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".to_string());
    let Some(req) = read_request(&mut stream) else {
        return;
    };
    if req.method != "GET" && req.method != "HEAD" {
        respond_text(&mut stream, 405, "Method Not Allowed", "text/plain", "GET only\n");
        return;
    }

    if req.path == cfg.status_page_path || req.path == "/status" {
        let channels = manager.status();
        let mut body = String::from("{\n  \"version\": \"");
        body.push_str(crate::config::VERSION);
        body.push_str("\",\n  \"clients\": ");
        body.push_str(&manager.total_clients.load(Ordering::Relaxed).to_string());
        body.push_str(",\n  \"channels\": [");
        for (i, c) in channels.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!(
                "\n    {{\"group\": \"{}\", \"port\": {}, \"clients\": {}, \"packets_in\": {}, \"bytes_in\": {}, \"bytes_out\": {}, \"dropped_slow\": {}, \"fcc_state\": \"{}\", \"uptime_secs\": {}}}",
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
        respond_text(&mut stream, 200, "OK", "application/json", &body);
        return;
    }

    if req.path == "/playlist.m3u" {
        match &cfg.m3u_url {
            None => respond_text(
                &mut stream,
                404,
                "Not Found",
                "text/plain",
                "no upstream playlist configured (start with --m3u-url <url>)\n",
            ),
            Some(url) => match m3u::fetch_http(url) {
                Ok(text) => {
                    let host = req
                        .host
                        .clone()
                        .unwrap_or_else(|| cfg.listen[0].to_string());
                    let rewritten = m3u::rewrite_m3u(&text, &format!("http://{host}"));
                    respond_text(
                        &mut stream,
                        200,
                        "OK",
                        "audio/x-mpegurl; charset=utf-8",
                        &rewritten,
                    );
                }
                Err(e) => {
                    log(&format!("playlist fetch failed: {e}"));
                    respond_text(
                        &mut stream,
                        502,
                        "Bad Gateway",
                        "text/plain",
                        &format!("failed to fetch upstream playlist: {e}\n"),
                    );
                }
            },
        }
        return;
    }

    if req.path == "/" {
        respond_text(
            &mut stream,
            200,
            "OK",
            "text/plain; charset=utf-8",
            &format!(
                "{}\n\nEndpoints:\n  /rtp/<multicast-ip>:<port>[?fcc=<ip>:<port>]\n  /udp/<ip>:<port>\n  {}\n  /playlist.m3u\n",
                crate::config::VERSION,
                cfg.status_page_path
            ),
        );
        return;
    }

    let rest = req
        .path
        .strip_prefix("/rtp/")
        .or_else(|| req.path.strip_prefix("/udp/"));
    let Some(rest) = rest else {
        respond_text(&mut stream, 404, "Not Found", "text/plain", "not found\n");
        return;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    // Port defaults to 1234 when omitted, same as the C version.
    let (ip_str, port_str) = match rest.rsplit_once(':') {
        Some((ip, port)) => (ip, port),
        None => (rest, "1234"),
    };
    let (Ok(group), Ok(port)) = (ip_str.parse::<Ipv4Addr>(), port_str.parse::<u16>()) else {
        respond_text(
            &mut stream,
            400,
            "Bad Request",
            "text/plain",
            "invalid ip or port\n",
        );
        return;
    };

    // FCC parameters.
    let mut fcc_server: Option<SocketAddrV4> = None;
    if let Some(fcc) = query_param(&req.query, "fcc") {
        match query_param(&req.query, "fcc-type") {
            Some("huawei") => {
                log("fcc-type=huawei is not implemented in the Rust MVP; falling back to pure multicast");
            }
            // Any non-huawei value (including typos) means telecom/ZTE,
            // same as the C version.
            Some(_) | None => match fcc.parse::<SocketAddr>() {
                Ok(SocketAddr::V4(v4)) => fcc_server = Some(v4),
                _ => {
                    respond_text(
                        &mut stream,
                        400,
                        "Bad Request",
                        "text/plain",
                        "invalid fcc parameter, expected fcc=<ipv4>:<port>\n",
                    );
                    return;
                }
            },
        }
    }

    // HEAD: headers only, does not occupy a client slot (C version too).
    if req.method == "HEAD" {
        let headers = "HTTP/1.1 200 OK\r\n\
                       Content-Type: video/mp2t\r\n\
                       Connection: close\r\n\r\n";
        let _ = stream.write_all(headers.as_bytes());
        return;
    }

    let key = ChannelKey { group, port };
    let sub = match manager.subscribe(key, fcc_server) {
        Ok(s) => s,
        Err(e) => {
            respond_text(
                &mut stream,
                503,
                "Service Unavailable",
                "text/plain",
                &format!("{e}\n"),
            );
            return;
        }
    };
    log(&format!(
        "client {peer} -> {}:{} (fcc: {})",
        group,
        port,
        fcc_server
            .map(|s| s.to_string())
            .unwrap_or_else(|| "none".to_string())
    ));

    // Lazy headers, like the C version: only send 200 once the first
    // media payload arrives; if nothing shows up, answer 503 so the
    // player can retry instead of hanging on a dead channel.
    let first = match sub.rx.recv_timeout(Duration::from_secs(5)) {
        Ok(p) => p,
        Err(_) => {
            respond_text(
                &mut stream,
                503,
                "Service Unavailable",
                "text/plain",
                "no stream data (channel unavailable or FCC/multicast not flowing)\n",
            );
            manager.unsubscribe(&sub);
            return;
        }
    };
    let headers = "HTTP/1.1 200 OK\r\n\
                   Content-Type: video/mp2t\r\n\
                   Cache-Control: no-cache\r\n\
                   Access-Control-Allow-Origin: *\r\n\
                   Connection: close\r\n\r\n";
    if stream.write_all(headers.as_bytes()).is_err()
        || stream.write_all(&first).is_err()
    {
        manager.unsubscribe(&sub);
        return;
    }
    stream.set_nodelay(true).ok();
    let mut sent: u64 = first.len() as u64;
    loop {
        match sub.rx.recv_timeout(Duration::from_secs(1)) {
            Ok(payload) => {
                if stream.write_all(&payload).is_err() {
                    break;
                }
                sent += payload.len() as u64;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !sub.channel.alive.load(Ordering::Relaxed) {
                    break;
                }
                // Probe for a disconnected client with a zero-length
                // write is unreliable; rely on write errors when data
                // flows and on the channel ending.
                continue;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    log(&format!(
        "client {peer} disconnected from {}:{} after {} bytes (dropped_slow={})",
        group,
        port,
        sent,
        sub.dropped.load(Ordering::Relaxed)
    ));
    manager.unsubscribe(&sub);
}
