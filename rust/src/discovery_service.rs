//! Background discovery threads: SSDP (DLNA) responder/notifier and
//! HDHomeRun UDP discovery. Only started when enabled in config;
//! failures are logged, never fatal (ports may be taken by C version
//! running side by side).

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use crate::channel::log;
use crate::discovery;
use crate::http::Server;

pub fn start(server: Arc<Server>) {
    let cfg = &server.cfg;
    if cfg.dlna_dms {
        let s = server.clone();
        std::thread::Builder::new()
            .name("ssdp".to_string())
            .stack_size(512 * 1024)
            .spawn(move || ssdp_loop(s))
            .ok();
    }
    if cfg.hdhomerun {
        let s = server.clone();
        std::thread::Builder::new()
            .name("hdhomerun-discovery".to_string())
            .stack_size(512 * 1024)
            .spawn(move || hdhomerun_loop(s))
            .ok();
    }
}

fn http_port(server: &Server) -> u16 {
    server.cfg.listen.first().map(|a| a.port()).unwrap_or(5140)
}

fn location(server: &Server) -> String {
    // Best-effort LAN address: configured hostname, else first listen
    // IP if non-unspecified, else the LAN interface address.
    let cfg = &server.cfg;
    if let Some(h) = &cfg.hostname {
        return format!("http://{h}/dlna/device.xml");
    }
    if let Some(addr) = cfg.listen.first() {
        if !addr.ip().is_unspecified() {
            return format!("http://{addr}/dlna/device.xml");
        }
    }
    if let Some(iface) = cfg.lan_interface.as_deref().or(cfg.upstream_interface.as_deref()) {
        if let Some(ip) = crate::config::resolve_interface_ipv4(iface) {
            return format!("http://{}:{}/dlna/device.xml", ip, http_port(server));
        }
    }
    format!("http://127.0.0.1:{}/dlna/device.xml", http_port(server))
}

fn ssdp_loop(server: Arc<Server>) {
    let sock = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 1900)) {
        Ok(s) => s,
        Err(e) => {
            log(&format!("SSDP bind 1900 failed ({e}); DLNA discovery disabled"));
            return;
        }
    };
    let mcast = Ipv4Addr::new(239, 255, 255, 250);
    let iface_ip = server
        .cfg
        .lan_interface
        .as_deref()
        .and_then(crate::config::resolve_interface_ipv4)
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    if let Err(e) = sock.join_multicast_v4(&mcast, &iface_ip) {
        log(&format!("SSDP join multicast failed ({e}); continuing unicast-only"));
    }
    sock.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let uuid = discovery::device_uuid(
        server.cfg.lan_device_id.as_deref().unwrap_or("rtp2httpd-rs"),
    );
    let loc = location(&server);
    let targets: Vec<String> = vec![
        "upnp:rootdevice".to_string(),
        format!("uuid:{uuid}"),
        discovery::DLNA_DEVICE_TYPE.to_string(),
        discovery::CONTENT_DIRECTORY_TYPE.to_string(),
        discovery::CONNECTION_MANAGER_TYPE.to_string(),
    ];
    for nt in &targets {
        let usn = discovery::ssdp_usn(&uuid, nt);
        let msg = discovery::ssdp_notify(&loc, nt, &usn, true);
        let _ = sock.send_to(msg.as_bytes(), SocketAddr::from((mcast, 1900)));
    }
    log("SSDP responder started (DLNA DMS)");
    let mut buf = [0u8; 2048];
    let mut last_notify = std::time::Instant::now();
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some(st) = discovery::parse_msearch(&buf[..n]) {
                    for nt in &targets {
                        if st == "ssdp:all" || &st == nt {
                            let usn = discovery::ssdp_usn(&uuid, nt);
                            let resp = discovery::ssdp_search_response(&loc, nt, &usn);
                            let _ = sock.send_to(resp.as_bytes(), src);
                        }
                    }
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => {
                log(&format!("SSDP recv error: {e}"));
                std::thread::sleep(Duration::from_secs(5));
            }
        }
        if last_notify.elapsed() > Duration::from_secs(600) {
            last_notify = std::time::Instant::now();
            for nt in &targets {
                let usn = discovery::ssdp_usn(&uuid, nt);
                let msg = discovery::ssdp_notify(&loc, nt, &usn, true);
                let _ = sock.send_to(msg.as_bytes(), SocketAddr::from((mcast, 1900)));
            }
        }
    }
}

fn hdhomerun_loop(server: Arc<Server>) {
    let sock = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 65001)) {
        Ok(s) => s,
        Err(e) => {
            log(&format!(
                "HDHomeRun discovery bind 65001 failed ({e}); disabled"
            ));
            return;
        }
    };
    sock.set_broadcast(true).ok();
    log("HDHomeRun discovery responder started (UDP 65001)");
    let mut buf = [0u8; 2048];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some(reply) =
                    discovery::hdhomerun_discovery_reply(&buf[..n], http_port(&server))
                {
                    let _ = sock.send_to(&reply, src);
                }
            }
            Err(e) => {
                log(&format!("HDHomeRun discovery recv error: {e}"));
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}
