//! rtp2httpd-rs: full Rust reimplementation of rtp2httpd.
//! Multicast RTP/UDP + RTSP to HTTP, telecom/ZTE + Huawei FCC,
//! named playlist services, EPG, player/status pages, HTTP proxy,
//! HDHomeRun and DLNA discovery.

pub mod channel;
pub mod config;
pub mod discovery;
pub mod discovery_service;
pub mod fcc;
pub mod fcc_huawei;
pub mod fec;
pub mod http;
pub mod m3u;
pub mod playlist;
pub mod reorder;
pub mod rtp;
pub mod rtsp;
