//! M3U playlist rewriting: rtp:// and udp:// channel URLs become
//! http://<host>/rtp/<ip>:<port> URLs served by this daemon, keeping
//! query parameters (fcc=..., etc.) intact.

/// Rewrite one playlist. `base` is like "http://192.168.0.1:5141"
/// (no trailing slash).
pub fn rewrite_m3u(input: &str, base: &str) -> String {
    let mut out = String::with_capacity(input.len() + 1024);
    for line in input.lines() {
        let trimmed = line.trim();
        if let Some(rest) = strip_scheme(trimmed, "rtp://").or_else(|| strip_scheme(trimmed, "udp://")) {
            // rest: <ip>:<port>[/][?query]
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            // Drop a single trailing slash before the query, like the C
            // version's normalization (rtp://ip:port/?fcc= -> /rtp/ip:port?fcc=).
            let rest = match rest.split_once('?') {
                Some((addr, query)) => {
                    let addr = addr.strip_suffix('/').unwrap_or(addr);
                    format!("{addr}?{query}")
                }
                None => rest.strip_suffix('/').unwrap_or(rest).to_string(),
            };
            out.push_str(base);
            out.push_str("/rtp/");
            out.push_str(&rest);
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn strip_scheme<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    if s.len() >= scheme.len() && s[..scheme.len()].eq_ignore_ascii_case(scheme) {
        Some(&s[scheme.len()..])
    } else {
        None
    }
}

/// Fetch an http:// URL (no TLS in the MVP) and return the body as text.
/// Follows up to 3 redirects. Chunked transfer encoding is decoded.
pub fn fetch_http(url: &str) -> Result<String, String> {
    let mut current = url.to_string();
    for _ in 0..=3 {
        let (status, headers, body) = fetch_once(&current)?;
        if (300..400).contains(&status) {
            if let Some(loc) = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
            {
                current = resolve_redirect(&current, &loc);
                continue;
            }
        }
        if status != 200 {
            return Err(format!("upstream playlist HTTP {status}"));
        }
        return Ok(body);
    }
    Err("too many redirects fetching playlist".to_string())
}

fn resolve_redirect(base: &str, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        loc.to_string()
    } else if let Some(rest) = loc.strip_prefix("//") {
        format!("http://{rest}")
    } else if loc.starts_with('/') {
        match base.find("://") {
            Some(i) => match base[i + 3..].find('/') {
                Some(j) => format!("{}{}", &base[..i + 3 + j], loc),
                None => format!("{base}{loc}"),
            },
            None => loc.to_string(),
        }
    } else {
        loc.to_string()
    }
}

fn fetch_once(url: &str) -> Result<(u16, Vec<(String, String)>, String), String> {
    use std::io::{Read, Write};
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// playlist URLs are supported in the MVP (no TLS)".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let mut stream = std::net::TcpStream::connect(authority)
        .map_err(|e| format!("connect {authority}: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    let host = authority;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: rtp2httpd-rs\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let split = find_subslice(&raw, b"\r\n\r\n").ok_or("malformed HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("empty HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("malformed HTTP status line")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let body_bytes = &raw[split + 4..];
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        decode_chunked(body_bytes)
    } else {
        body_bytes.to_vec()
    };
    Ok((status, headers, String::from_utf8_lossy(&body).to_string()))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let Some(nl) = find_subslice(&data[pos..], b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&data[pos..pos + nl]);
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        pos += nl + 2;
        if size == 0 {
            break;
        }
        let end = (pos + size).min(data.len());
        out.extend_from_slice(&data[pos..end]);
        pos = end + 2; // trailing CRLF
    }
    out
}


/// Fetch a URL as text. http:// is native; https:// shells out to
/// curl/wget when available (no TLS stack in the binary itself).
pub fn fetch_text(url: &str) -> Result<String, String> {
    if url.starts_with("https://") {
        let bytes = fetch_https_external(url)?;
        return Ok(String::from_utf8_lossy(&bytes).to_string());
    }
    fetch_http(url)
}

pub fn fetch_bytes(url: &str) -> Result<Vec<u8>, String> {
    if url.starts_with("https://") {
        return fetch_https_external(url);
    }
    let (_status, _headers, body) = fetch_once_bytes(url)?;
    Ok(body)
}

fn fetch_https_external(url: &str) -> Result<Vec<u8>, String> {
    for (prog, args) in [
        ("curl", vec!["-fsSL", "--max-time", "30", url]),
        ("wget", vec!["-qO-", "-T", "30", url]),
    ] {
        match std::process::Command::new(prog).args(&args).output() {
            Ok(out) if out.status.success() && !out.stdout.is_empty() => {
                return Ok(out.stdout);
            }
            Ok(out) => {
                let _ = out;
                continue;
            }
            Err(_) => continue,
        }
    }
    Err(format!(
        "https fetch needs curl or wget on the system (none worked for {url})"
    ))
}

fn fetch_once_bytes(url: &str) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    use std::io::{Read, Write};
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// URLs are supported natively".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let mut stream = std::net::TcpStream::connect(authority)
        .map_err(|e| format!("connect {authority}: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(15)))
        .ok();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: rtp2httpd-rs\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let split = find_subslice(&raw, b"\r\n\r\n").ok_or("malformed HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("malformed HTTP status line")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let body_bytes = &raw[split + 4..];
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        decode_chunked(body_bytes)
    } else {
        body_bytes.to_vec()
    };
    if status != 200 {
        return Err(format!("upstream HTTP {status} for {url}"));
    }
    Ok((status, headers, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_rtp_and_udp() {
        let input = "#EXTM3U\n\
                     #EXTINF:-1 tvg-name=\"CCTV1\",CCTV1\n\
                     rtp://239.253.238.235:8000\n\
                     #EXTINF:-1,CCTV2\n\
                     udp://239.253.238.236:8000/?fcc=124.132.240.66:15970\n\
                     #EXTINF:-1,Other\n\
                     http://example.com/live.m3u8\n";
        let out = rewrite_m3u(input, "http://192.168.0.1:5141");
        assert!(out.contains("http://192.168.0.1:5141/rtp/239.253.238.235:8000\n"));
        assert!(out.contains(
            "http://192.168.0.1:5141/rtp/239.253.238.236:8000?fcc=124.132.240.66:15970\n"
        ));
        assert!(out.contains("http://example.com/live.m3u8"));
        assert!(out.contains("#EXTINF:-1 tvg-name=\"CCTV1\",CCTV1"));
    }

    #[test]
    fn chunked_decode() {
        assert_eq!(decode_chunked(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"), b"Wikipedia");
    }
}
