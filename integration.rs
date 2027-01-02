//! Integration test: feed fake RTP packets over local UDP and pull the
//! stripped TS payload back over HTTP via /udp/.

use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use rtp2httpd_rs::channel::Manager;
use rtp2httpd_rs::config::Config;
use rtp2httpd_rs::http;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn rtp_packet(seq: u16, fill: u8) -> Vec<u8> {
    let mut p = vec![0x80, 33];
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&0x01020304u32.to_be_bytes());
    let mut ts = vec![fill; 188];
    ts[0] = 0x47;
    p.extend_from_slice(&ts);
    p
}

#[test]
fn udp_rtp_to_http() {
    let http_port = free_port();
    let udp_port = free_port();
    let mut cfg = Config::default();
    cfg.listen = vec![format!("127.0.0.1:{http_port}").parse().unwrap()];
    let cfg = Arc::new(cfg);
    let manager = Arc::new(Manager::new(cfg.clone()));
    std::thread::spawn(move || {
        let _ = http::serve(cfg, manager);
    });
    std::thread::sleep(Duration::from_millis(200));

    // HTTP client subscribes first so the channel socket is bound.
    let mut client = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET /udp/127.0.0.1:{udp_port} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));

    // Send RTP packets (slightly out of order: 1, 3, 2, 4).
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(("127.0.0.1", udp_port)).unwrap();
    for (seq, fill) in [(1u16, 0x11u8), (3, 0x33), (2, 0x22), (4, 0x44)] {
        sender.send(&rtp_packet(seq, fill)).unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }

    // Read headers + 4*188 bytes of TS payload.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < 4 * 188 + 200 {
        match client.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            if buf.len() - split >= 4 * 188 {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("200 OK"), "headers: {}", &text[..text.len().min(300)]);
    assert!(text.contains("video/mp2t"));
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let body = &buf[split..];
    assert!(body.len() >= 4 * 188, "body too short: {}", body.len());
    // Payloads must arrive reordered: fills 0x11, 0x22, 0x33, 0x44.
    for (i, expect) in [0x11u8, 0x22, 0x33, 0x44].iter().enumerate() {
        let pkt = &body[i * 188..(i + 1) * 188];
        assert_eq!(pkt[0], 0x47, "TS sync byte packet {i}");
        assert_eq!(pkt[1], *expect, "packet {i} fill");
    }
}

#[test]
fn status_and_playlist_404() {
    let http_port = free_port();
    let mut cfg = Config::default();
    cfg.listen = vec![format!("127.0.0.1:{http_port}").parse().unwrap()];
    let cfg = Arc::new(cfg);
    let manager = Arc::new(Manager::new(cfg.clone()));
    std::thread::spawn(move || {
        let _ = http::serve(cfg, manager);
    });
    std::thread::sleep(Duration::from_millis(200));

    let get = |path: &str| -> String {
        let mut s = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };
    let status = get("/status?format=json");
    assert!(status.contains("200 OK"));
    assert!(status.contains("\"channels\""));
    let status_html = get("/status");
    assert!(status_html.contains("text/html"));
    let playlist = get("/playlist.m3u");
    assert!(playlist.contains("404"));
}

#[test]
fn playlist_named_service_player_discovery() {
    let http_port = free_port();
    let udp_port = free_port();
    let mut cfg = Config::default();
    cfg.listen = vec![format!("127.0.0.1:{http_port}").parse().unwrap()];
    cfg.hdhomerun = true;
    cfg.dlna_dms = true;
    cfg.inline_m3u = Some(format!(
        "#EXTM3U url-tvg=\"http://127.0.0.1:1/epg.xml\"\n#EXTINF:-1 group-title=\"Test\",Chan1\nudp://127.0.0.1:{udp_port}\n"
    ));
    let cfg = Arc::new(cfg);
    let manager = Arc::new(Manager::new(cfg.clone()));
    std::thread::spawn(move || {
        let _ = http::serve(cfg, manager);
    });
    std::thread::sleep(Duration::from_millis(300));
    let get = |path: &str| -> String {
        let mut s = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };
    let playlist = get("/playlist.m3u");
    assert!(playlist.contains("/Test/Chan1"), "{playlist}");
    assert!(playlist.contains("url-tvg"));
    let player = get("/player");
    assert!(player.contains("rtp2httpd Player"), "{player}");
    assert!(player.contains("__RTP2HTTPD_CONFIG__"));
    let status = get("/status");
    assert!(status.contains("rtp2httpd Status"), "{status}");
    let discover = get("/discover.json");
    assert!(discover.contains("HDHomeRun") || discover.contains("FriendlyName"), "{discover}");
    let lineup = get("/lineup.json");
    assert!(lineup.contains("Chan1"), "{lineup}");
    let desc = get("/dlna/device.xml");
    assert!(desc.contains("MediaServer"), "{desc}");
    // Named service streams like /udp/ does.
    let mut client = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(client, "GET /Test/Chan1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(("127.0.0.1", udp_port)).unwrap();
    for seq in 1..=4u16 {
        sender.send(&rtp_packet(seq, 0x55)).unwrap();
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < 4 * 188 + 200 {
        match client.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    assert!(buf.windows(1).any(|w| w == [0x47]), "no TS sync in named service stream");
    // HEAD probe is instant and does not occupy a slot.
    let mut s = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    write!(s, "HEAD /Test/Chan1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(out.contains("200 OK"), "{out}");
}

#[test]
fn http_proxy_and_hls_rewrite() {
    // Upstream HTTP server serving an HLS playlist + segment.
    let upstream_port = free_port();
    let listener = std::net::TcpListener::bind(("127.0.0.1", upstream_port)).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if let Ok(mut s) = stream {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (ct, body) = if req.contains("live.m3u8") {
                        ("application/vnd.apple.mpegurl",
                         "#EXTM3U\n#EXTINF:4,\nseg1.ts\n".to_string())
                    } else {
                        ("video/mp2t", "SEGMENTDATA".to_string())
                    };
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        }
    });
    let http_port = free_port();
    let mut cfg = Config::default();
    cfg.listen = vec![format!("127.0.0.1:{http_port}").parse().unwrap()];
    let cfg = Arc::new(cfg);
    let manager = Arc::new(Manager::new(cfg.clone()));
    std::thread::spawn(move || {
        let _ = http::serve(cfg, manager);
    });
    std::thread::sleep(Duration::from_millis(200));
    let get = |path: &str| -> String {
        let mut s = TcpStream::connect(("127.0.0.1", http_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };
    let pl = get(&format!("/http/127.0.0.1:{upstream_port}/live.m3u8"));
    assert!(pl.contains(&format!("/http/127.0.0.1:{upstream_port}/seg1.ts")), "{pl}");
    let seg = get(&format!("/http/127.0.0.1:{upstream_port}/seg1.ts"));
    assert!(seg.contains("SEGMENTDATA"), "{seg}");
}
