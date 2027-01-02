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
    /// Epoll worker threads (C version: worker processes, default 1, max 32).
    pub workers: usize,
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
    /// FCC/multicast race: if multicast is already flowing and the FCC
    /// server has not answered within this many ms, fall back early
    /// (0 = wait the full fcc_timeout_ms; multicast is pre-joined and
    /// buffered either way).
    pub fcc_race_ms: u64,
    pub reorder_window: usize,
    pub reorder_timeout_ms: u64,
    // --- C-version parity options ---
    pub verbosity: i32,
    pub buffer_pool_max_size: usize,
    pub external_m3u_update_interval: u64,
    pub udpxy: bool,
    pub xff: bool,
    pub video_snapshot: bool,
    pub use_relative_path_in_m3u: bool,
    pub hostname: Option<String>,
    pub r2h_token: Option<String>,
    pub ffmpeg_path: Option<String>,
    pub ffmpeg_args: String,
    pub cors_allow_origin: Option<String>,
    pub rtsp_stun_server: Option<String>,
    pub http_proxy_user_agent: Option<String>,
    pub upstream_interface_http: Option<String>,
    pub hdhomerun: bool,
    pub dlna_dms: bool,
    pub dlna_dmc: bool,
    pub lan_interface: Option<String>,
    pub lan_device_name: Option<String>,
    pub lan_device_id: Option<String>,
    pub app_path_prefix: String,
    pub access_log: Option<String>,
    pub pid_file: Option<String>,
    /// Inline M3U text collected from [services] in the config file.
    pub inline_m3u: Option<String>,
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
            workers: 1,
            udp_rcvbuf_size: 512 * 1024,
            status_page_path: "/status".to_string(),
            player_page_path: None,
            rtsp_user_agent: None,
            m3u_url: None,
            fcc_timeout_ms: 80,
            fcc_race_ms: 50,
            reorder_window: 64,
            reorder_timeout_ms: 200,
            verbosity: 1,
            buffer_pool_max_size: 16384,
            external_m3u_update_interval: 7200,
            udpxy: true,
            xff: false,
            video_snapshot: false,
            use_relative_path_in_m3u: false,
            hostname: None,
            r2h_token: None,
            ffmpeg_path: None,
            ffmpeg_args: "-hwaccel none".to_string(),
            cors_allow_origin: None,
            rtsp_stun_server: None,
            http_proxy_user_agent: None,
            upstream_interface_http: None,
            hdhomerun: false,
            dlna_dms: false,
            dlna_dmc: false,
            lan_interface: None,
            lan_device_name: None,
            lan_device_id: None,
            app_path_prefix: String::new(),
            access_log: None,
            pid_file: None,
            inline_m3u: None,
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
    pub fn rtsp_interface(&self) -> Option<&str> {
        self.upstream_interface_rtsp
            .as_deref()
            .or(self.upstream_interface.as_deref())
    }
    pub fn http_interface(&self) -> Option<&str> {
        self.upstream_interface_http
            .as_deref()
            .or(self.upstream_interface.as_deref())
    }
    /// Per-request r2h-ifname override priority, mirroring C
    /// get_upstream_interface_for_*: override > specific config >
    /// general upstream_interface. FCC: r2h-ifname-fcc first.
    pub fn multicast_interface_for(&self, over: Option<&str>) -> Option<String> {
        over.map(|s| s.to_string())
            .or_else(|| self.multicast_interface().map(|s| s.to_string()))
    }
    pub fn fcc_interface_for(
        &self,
        over: Option<&str>,
        over_fcc: Option<&str>,
    ) -> Option<String> {
        over_fcc
            .map(|s| s.to_string())
            .or_else(|| over.map(|s| s.to_string()))
            .or_else(|| self.fcc_interface().map(|s| s.to_string()))
    }
    pub fn rtsp_interface_for(&self, over: Option<&str>) -> Option<String> {
        over.map(|s| s.to_string())
            .or_else(|| self.rtsp_interface().map(|s| s.to_string()))
    }
    pub fn http_interface_for(&self, over: Option<&str>) -> Option<String> {
        over.map(|s| s.to_string())
            .or_else(|| self.http_interface().map(|s| s.to_string()))
    }
    pub fn friendly_name(&self) -> String {
        self.lan_device_name
            .clone()
            .or_else(|| self.hostname.clone())
            .unwrap_or_else(|| "rtp2httpd-rs".to_string())
    }
}

pub fn parse_bool(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "on" | "true" | "yes" | "1"
    )
}

/// Apply one [global] key=value pair (C version option names).
/// Returns Err for unknown keys so typos are visible in logs.
pub fn apply_option(cfg: &mut Config, key: &str, value: &str) -> Result<(), String> {
    let v = value.trim();
    let int = |v: &str| v.parse::<i64>().map_err(|_| format!("invalid integer for {key}: {v}"));
    match key {
        "verbosity" | "verbose" => cfg.verbosity = int(v)? as i32,
        "maxclients" => cfg.maxclients = int(v)?.max(1) as usize,
        "workers" => cfg.workers = (int(v)?).clamp(1, 32) as usize,
        "buffer-pool-max-size" => cfg.buffer_pool_max_size = int(v)?.max(1) as usize,
        "udp-rcvbuf-size" => cfg.udp_rcvbuf_size = int(v)?.max(0) as usize,
        "mcast-rejoin-interval" => cfg.mcast_rejoin_interval = int(v)?.max(0) as u64,
        "external-m3u-update-interval" => {
            cfg.external_m3u_update_interval = int(v)?.max(0) as u64
        }
        "udpxy" => cfg.udpxy = parse_bool(v),
        "xff" => cfg.xff = parse_bool(v),
        "video-snapshot" => cfg.video_snapshot = parse_bool(v),
        "use-relative-path-in-m3u" => cfg.use_relative_path_in_m3u = parse_bool(v),
        "hostname" => cfg.hostname = Some(v.to_string()),
        "r2h-token" => cfg.r2h_token = if v.is_empty() { None } else { Some(v.to_string()) },
        "ffmpeg-path" => cfg.ffmpeg_path = Some(v.to_string()),
        "ffmpeg-args" => cfg.ffmpeg_args = v.to_string(),
        "external-m3u" | "m3u-url" => cfg.m3u_url = Some(v.to_string()),
        "cors-allow-origin" => cfg.cors_allow_origin = Some(v.to_string()),
        "rtsp-stun-server" => {
            cfg.rtsp_stun_server = if v.is_empty() { None } else { Some(v.to_string()) }
        }
        "http-proxy-user-agent" => cfg.http_proxy_user_agent = Some(v.to_string()),
        "rtsp-user-agent" => cfg.rtsp_user_agent = Some(v.to_string()),
        "access-log" => cfg.access_log = Some(v.to_string()),
        "log-format" => {}
        "pid-file" => cfg.pid_file = Some(v.to_string()),
        "hdhomerun" => cfg.hdhomerun = parse_bool(v),
        "dlna-dms" => cfg.dlna_dms = parse_bool(v),
        "dlna-dmc" => cfg.dlna_dmc = parse_bool(v),
        "lan-interface" => cfg.lan_interface = Some(v.to_string()),
        "lan-device-name" => cfg.lan_device_name = Some(v.to_string()),
        "lan-device-id" => cfg.lan_device_id = Some(v.to_string()),
        "upstream-interface" => cfg.upstream_interface = Some(v.to_string()),
        "upstream-interface-fcc" => cfg.upstream_interface_fcc = Some(v.to_string()),
        "upstream-interface-rtsp" => cfg.upstream_interface_rtsp = Some(v.to_string()),
        "upstream-interface-multicast" => {
            cfg.upstream_interface_multicast = Some(v.to_string())
        }
        "upstream-interface-http" => cfg.upstream_interface_http = Some(v.to_string()),
        "fcc-listen-port-range" => cfg.fcc_listen_port_range = Some(parse_port_range(v)?),
        "status-page-path" => cfg.status_page_path = normalize_path(v),
        "player-page-path" => cfg.player_page_path = Some(normalize_path(v)),
        "app-path-prefix" => {
            cfg.app_path_prefix = if v.is_empty() || v == "/" {
                String::new()
            } else {
                normalize_path(v)
            }
        }
        other => return Err(format!("unknown config option: {other}")),
    }
    Ok(())
}

pub fn normalize_path(v: &str) -> String {
    let t = v.trim().trim_matches('/');
    if t.is_empty() {
        "/".to_string()
    } else {
        format!("/{t}")
    }
}

/// Parse a C-version INI config file: [global] key=value, [bind] lines
/// (ip port / ip:port / port), [services] inline M3U.
pub fn parse_config_file(cfg: &mut Config, text: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    #[derive(PartialEq)]
    enum Sec {
        Global,
        Bind,
        Services,
    }
    let mut sec = Sec::Global;
    let mut inline = String::new();
    let mut bind_given = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            sec = match line[1..line.len() - 1].trim().to_ascii_lowercase().as_str() {
                "bind" => Sec::Bind,
                "services" => Sec::Services,
                _ => Sec::Global,
            };
            continue;
        }
        match sec {
            Sec::Services => {
                inline.push_str(raw);
                inline.push('\n');
            }
            Sec::Bind => {
                if line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                let addr = if parts.len() >= 2 {
                    format!("{}:{}", parts[0], parts[1]).parse::<SocketAddr>().ok()
                } else if let Ok(a) = line.parse::<SocketAddr>() {
                    Some(a)
                } else {
                    line.parse::<u16>()
                        .ok()
                        .map(|p| SocketAddr::from(([0, 0, 0, 0], p)))
                };
                match addr {
                    Some(a) => {
                        if !bind_given {
                            cfg.listen.clear();
                            bind_given = true;
                        }
                        cfg.listen.push(a);
                    }
                    None => warnings.push(format!("invalid [bind] line: {line}")),
                }
            }
            Sec::Global => {
                if line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    if let Err(e) = apply_option(cfg, k.trim(), v.trim()) {
                        warnings.push(e);
                    }
                } else {
                    warnings.push(format!("invalid config line: {line}"));
                }
            }
        }
    }
    if !inline.trim().is_empty() {
        cfg.inline_m3u = Some(inline);
    }
    warnings
}

pub const VERSION: &str = concat!("rtp2httpd-rs ", env!("CARGO_PKG_VERSION"), " (rust-mvp)");

pub fn usage() -> &'static str {
    "rtp2httpd-rs - Multicast RTP/UDP/RTSP to HTTP stream converter (full Rust)\n\
     \n\
     Usage: rtp2httpd-rs [options]\n\
     \n\
     Options (compatible subset of the C version):\n\
     \x20 -C, --noconfig                 Do not read a config file (only mode supported)\n\
     \x20     --listen <ip> <port>       Listen address; also accepts <ip>:<port> or <port>\n\
     \x20     --upstream-interface <if>  Default upstream interface name or IPv4 address\n\
     \x20     --upstream-interface-multicast <if>\n\
     \x20     --upstream-interface-fcc <if>\n\
     \x20     --upstream-interface-rtsp <if>   \n\
     \x20     --fcc-listen-port-range <start>[-<end>]\n\
     \x20     --mcast-rejoin-interval <seconds>\n\
     \x20     --maxclients <n>\n\
     \x20     --workers <n>              Epoll worker threads (default 1, max 32)\n\
     \x20     --udp-rcvbuf-size <bytes>\n\
     \x20     --status-page-path <path>\n\
     \x20     --player-page-path <path>  \n\
     \x20     --rtsp-user-agent <ua>     \n\
     \x20     --m3u-url <url>            Upstream M3U playlist for /playlist.m3u (http only)\n\
     \x20     --external-m3u <url>       Alias of --m3u-url\n\
     \x20     --fcc-timeout-ms <ms>      FCC signaling timeout (default 80, like C)\n\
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
    // Config file first (CLI overrides): -c/--config <path>, -C disables,
    // otherwise /etc/rtp2httpd.conf if present (C version behaviour).
    {
        let mut config_path: Option<String> = None;
        let mut noconfig = false;
        let mut j = 0;
        while j < args.len() {
            match args[j].as_str() {
                "-C" | "--noconfig" => noconfig = true,
                "-c" | "--config" => {
                    if let Some(v) = args.get(j + 1) {
                        config_path = Some(v.clone());
                    }
                }
                a if a.starts_with("--config=") => {
                    config_path = Some(a["--config=".len()..].to_string());
                }
                _ => {}
            }
            j += 1;
        }
        let path = if noconfig {
            None
        } else if config_path.is_some() {
            config_path
        } else if std::path::Path::new("/etc/rtp2httpd.conf").exists() {
            Some("/etc/rtp2httpd.conf".to_string())
        } else {
            None
        };
        if let Some(path) = path {
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    for w in parse_config_file(&mut cfg, &text) {
                        eprintln!("[rtp2httpd-rs] config {path}: {w}");
                    }
                }
                Err(e) => {
                    return ParseResult::Exit(format!("cannot read config file {path}: {e}"));
                }
            }
        }
    }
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
                let v = opt_value!();
                match v.parse::<usize>() {
                    Ok(n) => cfg.workers = n.clamp(1, 32),
                    Err(_) => return ParseResult::Exit(format!("invalid --workers: {v}")),
                }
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
            "--fcc-race-ms" => {
                let v = opt_value!();
                match v.parse() {
                    Ok(n) => cfg.fcc_race_ms = n,
                    Err(_) => return ParseResult::Exit(format!("invalid --fcc-race-ms: {v}")),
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
            "-c" | "--config" => {
                let _ = opt_value!(); // already loaded in pre-pass
            }
            "--quiet" | "-q" => cfg.verbosity = 0,
            "--noudpxy" => cfg.udpxy = false,
            "--xff" => cfg.xff = true,
            "--video-snapshot" => cfg.video_snapshot = true,
            "--use-relative-path-in-m3u" => cfg.use_relative_path_in_m3u = true,
            "--hdhomerun" => cfg.hdhomerun = true,
            "--dlna-dms" => cfg.dlna_dms = true,
            "--dlna-dmc" => cfg.dlna_dmc = true,
            "--verbose" | "--buffer-pool-max-size" | "--external-m3u-update-interval"
            | "--hostname" | "--r2h-token" | "--ffmpeg-path" | "--ffmpeg-args"
            | "--cors-allow-origin" | "--rtsp-stun-server" | "--http-proxy-user-agent"
            | "--upstream-interface-http" | "--app-path-prefix" | "--access-log"
            | "--log-format" | "--pid-file" | "--lan-interface" | "--lan-device-name"
            | "--lan-device-id" => {
                let v = opt_value!();
                let key = name.trim_start_matches('-');
                if let Err(e) = apply_option(&mut cfg, key, &v) {
                    return ParseResult::Exit(e);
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
    fn ini_config_file() {
        let mut cfg = Config::default();
        let text = "[global]\nmaxclients=16\nhdhomerun=yes\nexternal-m3u=http://x/list.m3u\nupstream-interface-multicast=pon0.80\n[bind]\n192.168.0.1 5141\n[services]\n#EXTM3U\n#EXTINF:-1,CCTV1\nrtp://239.1.1.1:8000\n";
        let warnings = parse_config_file(&mut cfg, text);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(cfg.maxclients, 16);
        assert!(cfg.hdhomerun);
        assert_eq!(cfg.listen[0].port(), 5141);
        assert!(cfg.inline_m3u.unwrap().contains("CCTV1"));
    }

    #[test]
    fn unknown_option_errors() {
        let args = vec!["--no-such-option".to_string()];
        match parse_args(&args) {
            ParseResult::Exit(e) => assert!(e.contains("unknown option")),
            ParseResult::Run(_) => panic!("should have errored"),
        }
    }
    #[test]
    fn ifname_override_priority() {
        // C get_upstream_interface_for_*: r2h-ifname beats the
        // specific config, which beats the general interface;
        // r2h-ifname-fcc beats r2h-ifname for FCC only.
        let mut cfg = Config::default();
        cfg.upstream_interface = Some("general0".into());
        cfg.upstream_interface_multicast = Some("pon0.80".into());
        cfg.upstream_interface_fcc = Some("pon0.2802".into());
        cfg.upstream_interface_rtsp = Some("pon0.2802".into());
        cfg.upstream_interface_http = Some("pon0.2802".into());
        assert_eq!(cfg.multicast_interface_for(None).unwrap(), "pon0.80");
        assert_eq!(
            cfg.multicast_interface_for(Some("pppoe-wan")).unwrap(),
            "pppoe-wan"
        );
        assert_eq!(
            cfg.rtsp_interface_for(Some("pppoe-wan")).unwrap(),
            "pppoe-wan"
        );
        assert_eq!(
            cfg.http_interface_for(Some("pppoe-wan")).unwrap(),
            "pppoe-wan"
        );
        assert_eq!(
            cfg.fcc_interface_for(Some("pppoe-wan"), None).unwrap(),
            "pppoe-wan"
        );
        assert_eq!(
            cfg.fcc_interface_for(Some("pppoe-wan"), Some("pon0.80"))
                .unwrap(),
            "pon0.80"
        );
        assert_eq!(cfg.fcc_interface_for(None, None).unwrap(), "pon0.2802");
    }
}
