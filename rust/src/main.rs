use std::sync::Arc;

use rtp2httpd_rs::channel::{log, Manager};
use rtp2httpd_rs::config::{parse_args, ParseResult};
use rtp2httpd_rs::http;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match parse_args(&args) {
        ParseResult::Run(c) => c,
        ParseResult::Exit(msg) => {
            // --help/--version go to stdout; errors contain "unknown"/"invalid".
            if msg.contains("unknown option")
                || msg.contains("invalid")
                || msg.contains("requires")
            {
                eprintln!("{msg}");
                std::process::exit(2);
            }
            println!("{msg}");
            return;
        }
    };
    log(&format!(
        "{} starting; multicast iface={:?} fcc iface={:?} maxclients={}",
        rtp2httpd_rs::config::VERSION,
        cfg.multicast_interface(),
        cfg.fcc_interface(),
        cfg.maxclients
    ));
    if cfg.upstream_interface_rtsp.is_some() || cfg.rtsp_user_agent.is_some() {
        log("note: RTSP options accepted but RTSP is not implemented in the MVP");
    }
    let cfg = Arc::new(cfg);
    let manager = Arc::new(Manager::new(cfg.clone()));
    if let Err(e) = http::serve(cfg, manager) {
        eprintln!("[rtp2httpd-rs] fatal: {e}");
        std::process::exit(1);
    }
}
