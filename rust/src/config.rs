//! CLI parsing: a compatible subset of the C version's options.
//! Unknown options are an error (the C version ignores some; we prefer to
//! fail loudly so a copied command line never silently loses a feature).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: Vec<SocketAddr>,
    pub upstream_interface: Option<String>,
    pub upstream_interface_multicast: Option<String>,
    pub upstream_interface_fcc: Option<String>,
    /// Parsed for CLI compatibility only; RTSP is not implemented yet.
    pub upstream_interface_rtsp: Option<String>,
    pub fcc_listen_port_range: Option<(u16, u16)>,
    /// Seconds; 0 disables periodic rejoin.
    pub mcast_rejoin_interval: u64,
    pub maxclients: usize,
    pub udp_rcvbuf_size: usize,
    pub status_page_path: String,
    /// Accepted for compatibility; the web player is not implemented.
    pub player_page_path: Option<String>,
    /// Accepted for compatibility; RTSP is not implemented yet.
    pub rtsp_user_agent: Option<String>,
    /// Upstream M3U playlist URL for /playlist.m3u (http only for now).
    pub m3u_url: Option<String>,
    /// FCC signaling timeout in milliseconds (C version uses 80ms).
    pub fcc_timeout_ms: u64,
    pub reorder_window: usize,
    pub reorder_timeout_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: vec![SocketAddr::from(([0, 0, 0, 0], 5140))],
            upstream_interface: None,
            upstream_interface_multicast: None,
            upstream_interface_fcc: None,
            upstream_interface_rtsp: None,
            fcc_listen_port_range: None,
            mcast_rejoin_interval: 0,
            maxclients: 32,
            udp_rcvbuf_size: 512 * 1024,
            status_page_path: "/status".to_string(),
            player_page_path: None,
            rtsp_user_agent: None,
            m3u_url: None,
            fcc_timeout_ms: 500,
            reorder_window: 64,
            reorder_timeout_ms: 200,
        }
    }
}

impl Config {
    pub fn multicast_interface(&self) -> Option<&str> {
        self.upstream_interface_multicast
            .as_deref()
            .or(self.upstream_interface.as_deref())
    }
    pub fn fcc_interface(&self) -> Option<&str> {
        self.upstream_interface_fcc
            .as_deref()
            .or(self.upstream_interface.as_deref())
    }
}

pub const VERSION: &str = concat!("rtp2httpd-rs ", env!("CARGO_PKG_VERSION"), " (rust-mvp)");

pub fn usage() -> &'static str {
    "rtp2httpd-rs - Multicast RTP/UDP to HTTP stream converter (Rust MVP)\n\
     \n\
     Usage: rtp2httpd-rs [options]\n\
     \n\
     Options (compatible subset of the C version):\n\
     \x20 -C, --noconfig                 Do not read a config file (only mode supported)\n\
     \x20     --listen <ip> <port>       Listen address; also accepts <ip>:<port> or <port>\n\
     \x20     --upstream-interface <if>  Default upstream interface name or IPv4 address\n\
     \x20     --upstream-interface-multicast <if>\n\
     \x20     --upstream-interface-fcc <if>\n\
     \x20     --upstream-interface-rtsp <if>   (parsed, RTSP not implemented yet)\n\
     \x20     --fcc-listen-port-range <start>[-<end>]\n\
     \x20     --mcast-rejoin-interval <seconds>\n\
     \x20     --maxclients <n>\n\
     \x20     --workers <n>              (accepted, ignored: thread-per-channel model)\n\
     \x20     --udp-rcvbuf-size <bytes>\n\
     \x20     --status-page-path <path>\n\
     \x20     --player-page-path <path>  (accepted, web player not implemented)\n\
     \x20     --rtsp-user-agent <ua>     (accepted, RTSP not implemented yet)\n\
     \x20     --m3u-url <url>            Upstream M3U playlist for /playlist.m3u (http only)\n\
     \x20     --external-m3u <url>       Alias of --m3u-url\n\
     \x20     --fcc-timeout-ms <ms>      FCC signaling timeout (default 500)\n\
     \x20     --reorder-window <packets> RTP reorder window (default 64)\n\
     \x20     --reorder-timeout-ms <ms>  RTP reorder gap timeout (default 200)\n\
     \x20 -h, --help                     Show this help\n\
     \x20     --version                  Show version\n"
}

fn parse_listen(args: &[String], i: &mut usize) -> Result<SocketAddr, String> {
    let first = args
        .get(*i + 1)
        .ok_or("--listen requires an argument")?
        .clone();
    // Form 1: --listen <ip> <port>  (what the C version's init script does NOT
    // use, but the user's command line does)
    if let Ok(ip) = first.parse::<IpAddr>() {
        if let Some(second) = args.get(*i + 2) {
            if let Ok(port) = second.parse::<u16>() {
                *i += 2;
                return Ok(SocketAddr::new(ip, port));
            }
        }
        return Err(format!("--listen {first}: expected a port after the IP"));
    }
    // Form 2: --listen <ip>:<port> or [ipv6]:<port>
    if let Ok(addr) = first.parse::<SocketAddr>() {
        *i += 1;
        return Ok(addr);
    }
    // Form 3: --listen <port>
    if let Ok(port) = first.parse::<u16>() {
        *i += 1;
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
    }
    Err(format!("invalid --listen value: {first}"))
}

fn parse_port_range(s: &str) -> Result<(u16, u16), String> {
    if let Some((a, b)) = s.split_once('-') {
        let start: u16 = a.parse().map_err(|_| format!("invalid port range: {s}"))?;
        let end: u16 = b.parse().map_err(|_| format!("invalid port range: {s}"))?;
        if start > end {
            return Err(format!("invalid port range (start > end): {s}"));
        }
        Ok((start, end))
    } else {
        let p: u16 = s.parse().map_err(|_| format!("invalid port range: {s}"))?;
        Ok((p, p))
    }
}

pub enum ParseResult {
    Run(Config),
    Exit(String),
}

pub fn parse_args(args: &[String]) -> ParseResult {
    let mut cfg = Config::default();
    let mut listen_given = false;
    let mut i = 0usize;
    macro_rules! value {
        ($name:expr) => {
            match args.get(i + 1) {
                Some(v) => {
                    i += 1;
                    v.clone()
                }
                None => return ParseResult::Exit(format!("{} requires a value", $name)),
            }
        };
    }
    while i < args.len() {
        let arg = &args[i];
        // Support --opt=value as well as --opt value.
        let (name, inline_val): (&str, Option<String>) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        macro_rules! opt_value {
            () => {
                match &inline_val {
                    Some(v) => v.clone(),
                    None => value!(name),
                }
            };
        }
        match name {
            "-C" | "--noconfig" => {}
            "-h" | "--help" => return ParseResult::Exit(usage().to_string()),
            "--version" => return ParseResult::Exit(VERSION.to_string()),
            "--listen" => {
                if inline_val.is_some() {
                    // --listen=ip:port
                    let v = inline_val.clone().unwrap();
                    let addr = if let Ok(a) = v.parse::<SocketAddr>() {
                        a
                    } else if let Ok(p) = v.parse::<u16>() {
                        SocketAddr::from(([0, 0, 0, 0], p))
                    } else {
                        return ParseResult::Exit(format!("invalid --listen value: {v}"));
                    };
                    if !listen_given {
                        cfg.listen.clear();
                        listen_given = true;
                    }
                    cfg.listen.push(addr);
                } else {
                    match parse_listen(args, &mut i) {
                        Ok(addr) => {
                            if !listen_given {
                                cfg.listen.clear();
                                listen_given = true;
                            }
                            cfg.listen.push(addr);
                        }
                        Err(e) => return ParseResult::Exit(e),
                    }
                }
            }
            "--upstream-interface" => cfg.upstream_interface = Some(opt_value!()),
            "--upstream-interface-multicast" => {
                cfg.upstream_interface_multicast = Some(opt_value!())
            }
            "--upstream-interface-fcc" => cfg.upstream_interface_fcc = Some(opt_value!()),
            "--upstream-interface-rtsp" => cfg.upstream_interface_rtsp = Some(opt_value!()),
            "--fcc-listen-port-range" => {
                let v = opt_value!();
                match parse_port_range(&v) {
                    Ok(r) => cfg.fcc_listen_port_range = Some(r),
                    Err(e) => return ParseResult::Exit(e),
                }
            }
            "--mcast-rejoin-interval" => {
                let v = opt_value!();
                match v.parse() {
                    Ok(n) => cfg.mcast_rejoin_interval = n,
                    Err(_) => return ParseResult::Exit(format!("invalid --mcast-rejoin-interval: {v}")),
                }
            }
            "--maxclients" => {
                let v = opt_value!();
                match v.parse() {
                    Ok(n) => cfg.maxclients = n,
                    Err(_) => return ParseResult::Exit(format!("invalid --maxclients: {v}")),
                }
            }
            "--workers" => {
                let _ = opt_value!(); // accepted, ignored
            }
            "--udp-rcvbuf-size" => {
                let v = opt_value!();
                match v.parse() {
                    Ok(n) => cfg.udp_rcvbuf_size = n,
                    Err(_) => return ParseResult::Exit(format!("invalid --udp-rcvbuf-size: {v}")),
                }
            }
            "--status-page-path" => cfg.status_page_path = opt_value!(),
            "--player-page-path" => cfg.player_page_path = Some(opt_value!()),
            "--rtsp-user-agent" => cfg.rtsp_user_agent = Some(opt_value!()),
            "--m3u-url" | "--external-m3u" => cfg.m3u_url = Some(opt_value!()),
            "--fcc-timeout-ms" => {
                let v = opt_value!();
                match v.parse() {
                    Ok(n) => cfg.fcc_timeout_ms = n,
                    Err(_) => return ParseResult::Exit(format!("invalid --fcc-timeout-ms: {v}")),
                }
            }
            "--reorder-window" => {
                let v = opt_value!();
                match v.parse() {
                    Ok(n) => cfg.reorder_window = n,
                    Err(_) => return ParseResult::Exit(format!("invalid --reorder-window: {v}")),
                }
            }
            "--reorder-timeout-ms" => {
                let v = opt_value!();
                match v.parse() {
                    Ok(n) => cfg.reorder_timeout_ms = n,
                    Err(_) => return ParseResult::Exit(format!("invalid --reorder-timeout-ms: {v}")),
                }
            }
            other => {
                return ParseResult::Exit(format!(
                    "unknown option: {other}\nRun with --help for the supported subset."
                ))
            }
        }
        i += 1;
    }
    ParseResult::Run(cfg)
}

/// Resolve an interface spec (name like "pon0.80" or an IPv4 literal) to an
/// IPv4 address. Returns None if it cannot be resolved.
pub fn resolve_interface_ipv4(spec: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = spec.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    // getifaddrs via libc.
    unsafe {
        let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifaddrs) != 0 {
            return None;
        }
        let mut cur = ifaddrs;
        let mut found = None;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family == libc::AF_INET as libc::sa_family_t {
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                if name == spec {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    found = Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                    break;
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifaddrs);
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(v: &[&str]) -> Config {
        let args: Vec<String> = v.iter().map(|s| s.to_string()).collect();
        match parse_args(&args) {
            ParseResult::Run(c) => c,
            ParseResult::Exit(e) => panic!("unexpected exit: {e}"),
        }
    }

    #[test]
    fn user_command_line() {
        // The exact command line the C version runs with on the user's ONU.
        let c = parse(&[
            "-C",
            "--listen", "192.168.0.1", "5141",
            "--upstream-interface", "pon0.2802",
            "--upstream-interface-fcc", "pon0.2802",
            "--upstream-interface-multicast", "pon0.80",
            "--upstream-interface-rtsp", "pon0.2802",
            "--fcc-listen-port-range", "40000-40100",
            "--mcast-rejoin-interval", "30",
            "--rtsp-user-agent", "Lavf/60.16.100",
            "--maxclients", "32",
            "--workers", "2",
            "--udp-rcvbuf-size", "1048576",
            "--player-page-path", "/player",
            "--status-page-path", "/status",
        ]);
        assert_eq!(c.listen, vec!["192.168.0.1:5141".parse::<SocketAddr>().unwrap()]);
        assert_eq!(c.multicast_interface(), Some("pon0.80"));
        assert_eq!(c.fcc_interface(), Some("pon0.2802"));
        assert_eq!(c.fcc_listen_port_range, Some((40000, 40100)));
        assert_eq!(c.mcast_rejoin_interval, 30);
        assert_eq!(c.maxclients, 32);
        assert_eq!(c.udp_rcvbuf_size, 1048576);
    }

    #[test]
    fn listen_forms() {
        assert_eq!(parse(&["--listen", "5141"]).listen[0].port(), 5141);
        assert_eq!(
            parse(&["--listen", "127.0.0.1:5141"]).listen[0],
            "127.0.0.1:5141".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse(&["--listen=127.0.0.1:5141"]).listen[0],
            "127.0.0.1:5141".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn unknown_option_errors() {
        let args = vec!["--dlna-dms".to_string()];
        match parse_args(&args) {
            ParseResult::Exit(e) => assert!(e.contains("unknown option")),
            ParseResult::Run(_) => panic!("should have errored"),
        }
    }
}
