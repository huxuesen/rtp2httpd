//! Channel management: one upstream (multicast group, optionally with an
//! FCC unicast warm-up) shared by many HTTP clients.
//!
//! Threading model: one thread per active channel owns the UDP sockets,
//! the reorder buffer and the FCC state machine; one thread per HTTP
//! client copies from a bounded queue to its TCP socket. No async
//! runtime — with maxclients in the dozens this is plenty and keeps the
//! binary small for router hardware.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

use crate::config::{resolve_interface_ipv4, Config};
use crate::fcc;
use crate::fcc_huawei;
use crate::fec;
use crate::reorder::ReorderBuffer;
use crate::rtp;

pub fn log(msg: &str) {
    eprintln!("[rtp2httpd-rs] {msg}");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelKey {
    pub group: Ipv4Addr,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FccKind {
    Telecom,
    Huawei,
}

/// What feeds a channel.
#[derive(Debug, Clone)]
pub enum ChannelSource {
    Rtp {
        key: ChannelKey,
        fcc: Option<(SocketAddrV4, FccKind)>,
        fec_port: Option<u16>,
    },
    Rtsp {
        url: String,
        /// Raw HTTP query (catchup/playseek params), part of identity.
        query: String,
    },
}

impl ChannelSource {
    pub fn id(&self) -> String {
        match self {
            ChannelSource::Rtp { key, .. } => format!("rtp:{}:{}", key.group, key.port),
            ChannelSource::Rtsp { url, query } => format!("rtsp:{url}?{query}"),
        }
    }
    pub fn label(&self) -> String {
        match self {
            ChannelSource::Rtp { key, .. } => format!("{}:{}", key.group, key.port),
            ChannelSource::Rtsp { url, .. } => url.clone(),
        }
    }
}

#[derive(Default)]
pub struct ChannelStats {
    pub packets_in: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub dropped_slow: AtomicU64,
    pub dropped_late: AtomicU64,
    pub fcc_state: Mutex<String>,
}

struct Subscriber {
    id: u64,
    /// One item per accumulated batch (not per RTP packet): the
    /// channel thread coalesces ~3ms of TS before broadcasting, so
    /// writer threads wake ~300x/s instead of ~1200x/s per channel.
    tx: SyncSender<Arc<Vec<u8>>>,
    dropped: Arc<AtomicU64>,
}

pub struct Channel {
    pub key: ChannelKey,
    pub label: String,
    subs: Mutex<Vec<Subscriber>>,
    subs_count: AtomicUsize,
    pub stats: ChannelStats,
    pub alive: AtomicBool,
    pub started: Instant,
}

impl Channel {
    fn client_count(&self) -> usize {
        self.subs_count.load(Ordering::Relaxed)
    }

    fn broadcast_batch(&self, batch: &Arc<Vec<u8>>) {
        let mut subs = self.subs.lock().unwrap();
        let mut sent = 0u64;
        let mut dead: Vec<u64> = Vec::new();
        for sub in subs.iter() {
            match sub.tx.try_send(batch.clone()) {
                Ok(()) => sent += 1,
                Err(TrySendError::Full(_)) => {
                    sub.dropped.fetch_add(1, Ordering::Relaxed);
                    self.stats.dropped_slow.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => dead.push(sub.id),
            }
        }
        if sent > 0 {
            self.stats
                .bytes_out
                .fetch_add(batch.len() as u64 * sent, Ordering::Relaxed);
        }
        if !dead.is_empty() {
            let before = subs.len();
            subs.retain(|s| !dead.contains(&s.id));
            self.subs_count
                .fetch_sub(before - subs.len(), Ordering::Relaxed);
        }
    }
}

pub struct Subscription {
    pub channel: Arc<Channel>,
    pub rx: Receiver<Arc<Vec<u8>>>,
    pub dropped: Arc<AtomicU64>,
    pub id: u64,
}

pub struct ChannelInfo {
    pub label: String,
    pub group: Ipv4Addr,
    pub port: u16,
    pub clients: usize,
    pub packets_in: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub dropped_slow: u64,
    pub fcc_state: String,
    pub uptime_secs: u64,
}

pub struct Manager {
    cfg: Arc<Config>,
    channels: Mutex<HashMap<String, Weak<Channel>>>,
    next_sub_id: AtomicU64,
    pub total_clients: AtomicUsize,
}

impl Manager {
    pub fn new(cfg: Arc<Config>) -> Self {
        Manager {
            cfg,
            channels: Mutex::new(HashMap::new()),
            next_sub_id: AtomicU64::new(1),
            total_clients: AtomicUsize::new(0),
        }
    }

    /// Subscribe to an RTP channel (compat wrapper).
    pub fn subscribe(
        &self,
        key: ChannelKey,
        fcc_server: Option<SocketAddrV4>,
    ) -> Result<Subscription, String> {
        self.subscribe_source(ChannelSource::Rtp {
            key,
            fcc: fcc_server.map(|s| (s, FccKind::Telecom)),
            fec_port: None,
        })
    }

    /// Subscribe to a channel source, creating (and starting) it if
    /// needed. Same-source reuse: later joiners share the upstream.
    pub fn subscribe_source(&self, source: ChannelSource) -> Result<Subscription, String> {
        if self.total_clients.load(Ordering::Relaxed) >= self.cfg.maxclients {
            return Err("too many clients".to_string());
        }
        let (tx, rx) = sync_channel::<Arc<Vec<u8>>>(64);
        let dropped = Arc::new(AtomicU64::new(0));
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let sub = Subscriber {
            id,
            tx,
            dropped: dropped.clone(),
        };
        let source_id = source.id();
        let mut map = self.channels.lock().unwrap();
        map.retain(|_, w| w.upgrade().map(|c| c.alive.load(Ordering::Relaxed)).unwrap_or(false));
        if let Some(channel) = map.get(&source_id).and_then(|w| w.upgrade()) {
            if channel.alive.load(Ordering::Relaxed) {
                channel.subs.lock().unwrap().push(sub);
                channel.subs_count.fetch_add(1, Ordering::Relaxed);
                self.total_clients.fetch_add(1, Ordering::Relaxed);
                return Ok(Subscription {
                    channel,
                    rx,
                    dropped,
                    id,
                });
            }
        }
        let key = match &source {
            ChannelSource::Rtp { key, .. } => *key,
            ChannelSource::Rtsp { .. } => ChannelKey {
                group: Ipv4Addr::UNSPECIFIED,
                port: 0,
            },
        };
        let has_fcc = matches!(&source, ChannelSource::Rtp { fcc: Some(_), .. });
        let channel = Arc::new(Channel {
            key,
            label: source.label(),
            subs: Mutex::new(vec![sub]),
            subs_count: AtomicUsize::new(1),
            stats: ChannelStats {
                fcc_state: Mutex::new(
                    if has_fcc { "init" } else { "none" }.to_string(),
                ),
                ..Default::default()
            },
            alive: AtomicBool::new(true),
            started: Instant::now(),
        });
        map.insert(source_id, Arc::downgrade(&channel));
        drop(map);
        self.total_clients.fetch_add(1, Ordering::Relaxed);

        let cfg = self.cfg.clone();
        let ch = channel.clone();
        let thread_name = format!("chan-{}", channel.label);
        std::thread::Builder::new()
            .name(thread_name)
            // musl's default thread stack (128 KiB) is too small for the
            // channel loop under burst load; it overflowed in the field.
            .stack_size(4 * 1024 * 1024)
            .spawn(move || run_channel(ch, cfg, source))
            .map_err(|e| format!("spawn channel thread: {e}"))?;

        Ok(Subscription {
            channel,
            rx,
            dropped,
            id,
        })
    }

    pub fn unsubscribe(&self, sub: &Subscription) {
        let mut subs = sub.channel.subs.lock().unwrap();
        let before = subs.len();
        subs.retain(|s| s.id != sub.id);
        if subs.len() < before {
            sub.channel
                .subs_count
                .fetch_sub(before - subs.len(), Ordering::Relaxed);
        }
        drop(subs);
        self.total_clients.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn status(&self) -> Vec<ChannelInfo> {
        let map = self.channels.lock().unwrap();
        let mut out = Vec::new();
        for weak in map.values() {
            if let Some(ch) = weak.upgrade() {
                if !ch.alive.load(Ordering::Relaxed) {
                    continue;
                }
                out.push(ChannelInfo {
                    label: ch.label.clone(),
                    group: ch.key.group,
                    port: ch.key.port,
                    clients: ch.client_count(),
                    packets_in: ch.stats.packets_in.load(Ordering::Relaxed),
                    bytes_in: ch.stats.bytes_in.load(Ordering::Relaxed),
                    bytes_out: ch.stats.bytes_out.load(Ordering::Relaxed),
                    dropped_slow: ch.stats.dropped_slow.load(Ordering::Relaxed),
                    fcc_state: ch.stats.fcc_state.lock().unwrap().clone(),
                    uptime_secs: ch.started.elapsed().as_secs(),
                });
            }
        }
        out.sort_by(|a, b| a.label.cmp(&b.label));
        out
    }
}

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

fn bind_to_device(sock: &Socket, iface: &str) {
    // SO_BINDTODEVICE needs CAP_NET_RAW/root; failure is non-fatal because
    // we also bind/join via the interface IP.
    if iface.parse::<Ipv4Addr>().is_ok() {
        return;
    }
    let cname = match std::ffi::CString::new(iface) {
        Ok(c) => c,
        Err(_) => return,
    };
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            cname.as_ptr() as *const libc::c_void,
            (iface.len() + 1) as libc::socklen_t,
        )
    };
    if rc != 0 {
        log(&format!(
            "SO_BINDTODEVICE {iface} failed ({}), continuing with interface IP",
            std::io::Error::last_os_error()
        ));
    }
}

fn make_udp_socket(rcvbuf: usize) -> std::io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    if rcvbuf > 0 {
        let _ = sock.set_recv_buffer_size(rcvbuf);
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

fn poll_readable(fds: &[i32], timeout_ms: i32, ready: &mut [bool; 4]) {
    let mut pfds = [libc::pollfd {
        fd: -1,
        events: libc::POLLIN,
        revents: 0,
    }; 4];
    for (i, &fd) in fds.iter().enumerate() {
        pfds[i].fd = fd;
    }
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
    for i in 0..4 {
        ready[i] = rc > 0 && i < fds.len() && pfds[i].revents & libc::POLLIN != 0;
    }
}

/// Reusable recvmmsg scratch: one syscall drains up to 32 datagrams.
/// Buffers are 2048 bytes (RTP/TS packets are ~1316); oversized
/// datagrams are reported via `truncated` and re-read with recv_from.
struct RecvBatch {
    bufs: Vec<[u8; 2048]>,
    lens: [usize; 32],
    srcs: [SocketAddr; 32],
    truncated: [bool; 32],
    count: usize,
}

impl RecvBatch {
    fn new() -> Self {
        RecvBatch {
            bufs: vec![[0u8; 2048]; 32],
            lens: [0; 32],
            srcs: [SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)); 32],
            truncated: [false; 32],
            count: 0,
        }
    }

    /// Returns number of datagrams received (0 = would block).
    fn recv(&mut self, fd: i32) -> usize {
        let mut iovs: [libc::iovec; 32] = unsafe { std::mem::zeroed() };
        let mut addrs: [libc::sockaddr_in; 32] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; 32] = unsafe { std::mem::zeroed() };
        for i in 0..32 {
            iovs[i].iov_base = self.bufs[i].as_mut_ptr() as *mut libc::c_void;
            iovs[i].iov_len = 2048;
            msgs[i].msg_hdr.msg_name =
                &mut addrs[i] as *mut libc::sockaddr_in as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as u32;
            msgs[i].msg_hdr.msg_iov = &mut iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        let rc = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                32,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if rc <= 0 {
            self.count = 0;
            return 0;
        }
        self.count = rc as usize;
        for i in 0..self.count {
            self.lens[i] = msgs[i].msg_len as usize;
            self.truncated[i] = msgs[i].msg_hdr.msg_flags & libc::MSG_TRUNC != 0;
            let a = &addrs[i];
            let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
            self.srcs[i] = SocketAddr::from((ip, u16::from_be(a.sin_port)));
        }
        self.count
    }
}

// ---------------------------------------------------------------------------
// FCC session state machine (telecom/ZTE), driven by the channel thread.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FccState {
    Requested,
    UnicastPending,
    UnicastActive,
    McastRequested,
    Done, // handed over or fallen back; pure multicast from here
}

struct FccSession {
    state: FccState,
    kind: FccKind,
    /// Signalling socket (telecom: also media; Huawei: P+1).
    sock: Option<UdpSocket>,
    /// Huawei media socket (P); None for telecom.
    media_sock: Option<UdpSocket>,
    local_ip: Ipv4Addr,
    server: SocketAddrV4,
    client_port: u16,
    media_port: u16,
    verify_server_ip: bool,
    term_sent: bool,
    term_sent_time: Instant,
    term_seq: Option<u16>,
    unicast_max_seq: Option<u16>,
    last_data: Instant,
    last_unicast: Instant,
    unicast_start: Option<Instant>,
    redirects: u32,
    pending_mcast: Vec<(Option<u16>, Box<[u8]>)>,
}

impl FccSession {
    fn termination(&self, seq: u16, group: Ipv4Addr) -> Vec<u8> {
        match self.kind {
            FccKind::Telecom => fcc::build_termination(seq, group).to_vec(),
            FccKind::Huawei => fcc_huawei::build_termination(seq, group).to_vec(),
        }
    }
    fn send_triple(&self, pkt: &[u8], dest: SocketAddrV4) -> std::io::Result<()> {
        let sock = self.sock.as_ref().expect("fcc socket");
        for _ in 0..3 {
            sock.send_to(pkt, SocketAddr::V4(dest))?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Channel thread
// ---------------------------------------------------------------------------

struct Upstream {
    channel: Arc<Channel>,
    cfg: Arc<Config>,
    mcast_sock: UdpSocket,
    joined: bool,
    reorder: ReorderBuffer,
    fcc: Option<FccSession>,
    last_rejoin: Instant,
    fec_groups: Vec<fec::FecGroup>,
    /// Only retain raw packets for FEC recovery once FEC is actually in
    /// play (fec= port configured or FEC packets seen); otherwise this
    /// is per-packet allocation + hashmap churn on the hot path.
    fec_active: bool,
    recent_raw: std::collections::HashMap<u16, Vec<u8>>,
    fec_sock: Option<UdpSocket>,
    /// TS bytes accumulated for the next broadcast batch.
    out_batch: Vec<u8>,
    batch_since: Option<Instant>,
    pending_packets: u64,
    pending_bytes: u64,
    last_tick: Instant,
}

impl Upstream {
    fn set_fcc_state_label(&self, label: &str) {
        *self.channel.stats.fcc_state.lock().unwrap() = label.to_string();
    }

    fn join_multicast(&mut self) -> Result<(), String> {
        if self.joined {
            return Ok(());
        }
        if !self.channel.key.group.is_multicast() {
            // /udp/<unicast-ip>:<port>: just receive on the bound port.
            self.joined = true;
            log(&format!(
                "receiving unicast UDP on port {} (group {})",
                self.channel.key.port, self.channel.key.group
            ));
            return Ok(());
        }
        let iface_ip = self
            .cfg
            .multicast_interface()
            .and_then(resolve_interface_ipv4)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let sock = Socket::from(self.mcast_sock.try_clone().map_err(|e| e.to_string())?);
        sock.join_multicast_v4(&self.channel.key.group, &iface_ip)
            .map_err(|e| {
                format!(
                    "join {} on {:?} ({}): {e}",
                    self.channel.key.group,
                    self.cfg.multicast_interface(),
                    iface_ip
                )
            })?;
        self.joined = true;
        log(&format!(
            "joined multicast {}:{} via {} ({})",
            self.channel.key.group,
            self.channel.key.port,
            self.cfg.multicast_interface().unwrap_or("any"),
            iface_ip
        ));
        Ok(())
    }

    fn leave_multicast(&mut self) {
        if !self.joined {
            return;
        }
        let iface_ip = self
            .cfg
            .multicast_interface()
            .and_then(resolve_interface_ipv4)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        if let Ok(clone) = self.mcast_sock.try_clone() {
            let _ = Socket::from(clone)
                .leave_multicast_v4(&self.channel.key.group, &iface_ip);
        }
        self.joined = false;
    }

    /// Send the accumulated batch to all subscribers (one mpsc item
    /// per client) and flush pending stats counters.
    fn flush_batch(&mut self) {
        if self.pending_packets > 0 {
            self.channel
                .stats
                .packets_in
                .fetch_add(self.pending_packets, Ordering::Relaxed);
            self.channel
                .stats
                .bytes_in
                .fetch_add(self.pending_bytes, Ordering::Relaxed);
            self.channel
                .stats
                .dropped_late
                .store(self.reorder.dropped_late, Ordering::Relaxed);
            self.pending_packets = 0;
            self.pending_bytes = 0;
        }
        if self.out_batch.is_empty() {
            self.batch_since = None;
            return;
        }
        let batch = std::mem::replace(&mut self.out_batch, Vec::with_capacity(64 * 1024));
        self.batch_since = None;
        self.channel.broadcast_batch(&Arc::new(batch));
    }

    fn feed_reorder(&mut self, seq: Option<u16>, payload: &[u8]) {
        if self.batch_since.is_none() {
            self.batch_since = Some(Instant::now());
        }
        match seq {
            Some(s) => self.reorder.push(s, payload, &mut self.out_batch),
            None => self.out_batch.extend_from_slice(payload),
        }
    }

    /// A media packet (already RTP-stripped) from the FCC unicast burst.
    fn on_unicast_media(&mut self, seq: Option<u16>, payload: &[u8]) {
        let mut became_active = false;
        {
            let Some(f) = self.fcc.as_mut() else { return };
            if f.state == FccState::Done {
                return; // late unicast after handoff
            }
            if f.state == FccState::UnicastPending {
                f.state = FccState::UnicastActive;
                became_active = true;
            }
            f.last_unicast = Instant::now();
            if let Some(s) = seq {
                f.unicast_max_seq = Some(match f.unicast_max_seq {
                    Some(cur) if rtp::seq_diff(s, cur) <= 0 => cur,
                    _ => s,
                });
            }
        }
        if became_active {
            self.set_fcc_state_label("unicast-active");
        }
        self.feed_reorder(seq, payload);
        self.check_handoff_complete();
    }

    /// A media packet from the multicast group.
    fn on_mcast_media(&mut self, seq: Option<u16>, payload: &[u8]) {
        let in_transition = matches!(
            self.fcc.as_ref().map(|f| f.state),
            Some(FccState::McastRequested)
        );
        if !in_transition {
            self.feed_reorder(seq, payload);
            return;
        }
        // Buffer multicast during transition; first packet's seq S
        // triggers the termination packet (S+2) to the FCC server.
        let f = self.fcc.as_mut().unwrap();
        if !f.term_sent {
            if let Some(s) = seq {
                f.term_seq = Some(s);
                let term = f.termination(s.wrapping_add(2), self.channel.key.group);
                let server = f.server;
                if let Err(e) = f.send_triple(&term, server) {
                    log(&format!("FCC termination send failed: {e}"));
                }
                f.term_sent = true;
                f.term_sent_time = Instant::now();
            }
        }
        f.pending_mcast.push((seq, payload.into()));
        self.check_handoff_complete();
    }

    fn check_handoff_complete(&mut self) {
        let complete = match self.fcc.as_ref() {
            Some(f) if f.state == FccState::McastRequested => match (f.term_seq, f.unicast_max_seq) {
                (Some(s), Some(max)) => rtp::seq_diff(max, s.wrapping_sub(1)) >= 0,
                _ => false,
            },
            _ => false,
        };
        if complete {
            self.complete_handoff("unicast caught up");
        }
    }

    fn complete_handoff(&mut self, why: &str) {
        // Drain remaining unicast from the reorder buffer, then feed the
        // buffered multicast packets through the same buffer; duplicates
        // in the overlap region are dropped by sequence number.
        self.reorder.drain_all(&mut self.out_batch);
        let pending = match self.fcc.as_mut() {
            Some(f) => {
                f.state = FccState::Done;
                f.sock = None; // release the FCC port
                f.media_sock = None;
                std::mem::take(&mut f.pending_mcast)
            }
            None => Vec::new(),
        };
        for (seq, payload) in pending {
            self.feed_reorder(seq, &payload);
        }
        self.flush_batch();
        self.set_fcc_state_label("multicast (fcc handoff done)");
        log(&format!(
            "FCC handoff complete for {}:{} ({why})",
            self.channel.key.group, self.channel.key.port
        ));
    }

    /// Give up on FCC and go pure multicast. Returns Err if even the
    /// multicast join fails (channel cannot continue).
    fn fallback_to_multicast(&mut self, why: &str) -> Result<(), String> {
        log(&format!(
            "FCC fallback to multicast for {}:{}: {why}",
            self.channel.key.group, self.channel.key.port
        ));
        if let Some(f) = self.fcc.as_mut() {
            if !f.term_sent && f.sock.is_some() {
                let term = f.termination(0, self.channel.key.group);
                let server = f.server;
                let _ = f.send_triple(&term, server);
                f.term_sent = true;
            }
        }
        self.join_multicast()?;
        // Reuse the handoff completion path to flush any pending packets.
        if self.fcc.is_some() {
            self.complete_handoff("fallback");
            self.set_fcc_state_label("multicast (fcc fallback)");
        }
        Ok(())
    }

    fn on_sync_notification(&mut self) -> Result<(), String> {
        let already = matches!(
            self.fcc.as_ref().map(|f| f.state),
            Some(FccState::McastRequested) | Some(FccState::Done) | None
        );
        if already {
            return Ok(());
        }
        self.join_multicast()?;
        if let Some(f) = self.fcc.as_mut() {
            f.state = FccState::McastRequested;
        }
        self.set_fcc_state_label("mcast-requested");
        Ok(())
    }

    fn on_fcc_response(&mut self, buf: &[u8]) -> Result<(), String> {
        let Some(resp) = fcc::parse_response(buf) else {
            return Ok(());
        };
        // Snapshot what we need, then act (borrow rules).
        let (state, client_port) = match self.fcc.as_ref() {
            Some(f) => (f.state, f.client_port),
            None => return Ok(()),
        };
        if state != FccState::Requested {
            return Ok(()); // duplicate response to the triple-send
        }
        if resp.result_code != 0 {
            return self.fallback_to_multicast(&format!(
                "server result_code={}",
                resp.result_code
            ));
        }
        // Apply endpoint updates first (same order as the C version).
        let mut punch_media: Option<SocketAddrV4> = None;
        let mut punch_signal: Option<SocketAddrV4> = None;
        let mut redirect_to: Option<SocketAddrV4> = None;
        {
            let f = self.fcc.as_mut().unwrap();
            let old_server = f.server;
            let old_media_port = f.media_port;
            if resp.new_fcc_ip != Ipv4Addr::UNSPECIFIED {
                f.server.set_ip(resp.new_fcc_ip);
                f.verify_server_ip = true;
            }
            if resp.new_signal_port != 0 {
                f.server.set_port(resp.new_signal_port);
            }
            if resp.new_media_port != 0 {
                if resp.new_media_port == client_port {
                    // Server echoed our client port back; it did not
                    // announce a media source port. Do not punch.
                    log("FCC media_port echoes client port; check inbound UDP firewall");
                    f.media_port = 0;
                } else {
                    f.media_port = resp.new_media_port;
                }
            }
            match resp.action {
                2 => {
                    if f.media_port != 0 && f.media_port != old_media_port {
                        punch_media = Some(SocketAddrV4::new(*f.server.ip(), f.media_port));
                    }
                    if f.server != old_server {
                        punch_signal = Some(f.server);
                    }
                }
                3 => redirect_to = Some(f.server),
                _ => {}
            }
        }
        match resp.action {
            1 => self.fallback_to_multicast("server says no unicast needed (action=1)"),
            2 => {
                // NAT pinhole: empty UDP packets to the announced ports.
                if let Some(f) = self.fcc.as_ref() {
                    if let Some(dest) = punch_media {
                        let _ = f.send_triple(&[], dest);
                    }
                    if let Some(dest) = punch_signal {
                        let _ = f.send_triple(&[], dest);
                    }
                }
                let f = self.fcc.as_mut().unwrap();
                f.state = FccState::UnicastPending;
                f.unicast_start = Some(Instant::now());
                self.set_fcc_state_label("unicast-pending");
                Ok(())
            }
            3 => {
                let f = self.fcc.as_mut().unwrap();
                f.redirects += 1;
                if f.redirects > fcc::MAX_REDIRECTS {
                    return self.fallback_to_multicast("too many FCC redirects");
                }
                let dest = redirect_to.unwrap_or(f.server);
                let req = fcc::build_request(
                    f.client_port,
                    self.channel.key.group,
                    self.channel.key.port,
                );
                match f.send_triple(&req, dest) {
                    Ok(()) => {
                        f.last_data = Instant::now();
                        Ok(())
                    }
                    Err(e) => self.fallback_to_multicast(&format!("redirect request failed: {e}")),
                }
            }
            other => self.fallback_to_multicast(&format!("unknown FCC action={other}")),
        }
    }

    fn on_huawei_response(
        &mut self,
        resp: &fcc_huawei::HuaweiResponse,
    ) -> Result<(), String> {
        let (state, server, redirects) = match self.fcc.as_ref() {
            Some(f) => (f.state, f.server, f.redirects),
            None => return Ok(()),
        };
        if state != FccState::Requested {
            return Ok(());
        }
        match fcc_huawei::decide(resp, redirects, (*server.ip(), server.port())) {
            fcc_huawei::HuaweiAction::Fallback(reason) => {
                self.fallback_to_multicast(&format!("huawei FCC fallback: {reason:?}"))
            }
            fcc_huawei::HuaweiAction::IgnoreDuplicateRedirect => Ok(()),
            fcc_huawei::HuaweiAction::Redirect {
                server_ip,
                server_port,
            } => {
                let dest = SocketAddrV4::new(server_ip, server_port);
                let f = self.fcc.as_mut().unwrap();
                f.server = dest;
                f.redirects += 1;
                let req = fcc_huawei::build_request(
                    f.local_ip,
                    f.client_port,
                    self.channel.key.group,
                );
                match f.send_triple(&req, dest) {
                    Ok(()) => {
                        f.last_data = Instant::now();
                        Ok(())
                    }
                    Err(e) => {
                        self.fallback_to_multicast(&format!("huawei redirect failed: {e}"))
                    }
                }
            }
            fcc_huawei::HuaweiAction::Unicast { nat, .. } => {
                if let Some(nat) = nat {
                    let punch_ip = nat.server_ip.unwrap_or(*server.ip());
                    let punch_port = nat.media_port.unwrap_or(server.port());
                    let dest = SocketAddrV4::new(punch_ip, punch_port);
                    if let Some(f) = self.fcc.as_mut() {
                        if nat.server_ip.is_some() {
                            f.server.set_ip(punch_ip);
                            f.verify_server_ip = true;
                        }
                        if let Some(media) = f.media_sock.as_ref() {
                            let pkt = fcc_huawei::build_nat_packet(nat.session_id);
                            for _ in 0..3 {
                                let _ = media.send_to(&pkt, SocketAddr::V4(dest));
                            }
                        }
                    }
                }
                let f = self.fcc.as_mut().unwrap();
                f.state = FccState::UnicastPending;
                f.unicast_start = Some(Instant::now());
                self.set_fcc_state_label("huawei-unicast-pending");
                Ok(())
            }
        }
    }

    fn on_fcc_packet(&mut self, buf: &[u8], src: SocketAddr, is_media: bool) -> Result<(), String> {
        let kind = self.fcc.as_ref().map(|f| f.kind);
        if kind == Some(FccKind::Huawei) {
            if let Some(f) = self.fcc.as_mut() {
                f.last_data = Instant::now();
            }
            if is_media {
                if let Some((seq, payload)) = strip_media(buf) {
                    self.stats_add(buf.len());
                    self.on_unicast_media(seq, payload);
                }
                return Ok(());
            }
            return match fcc_huawei::parse_message(buf) {
                Some(fcc_huawei::HuaweiMessage::Response(resp)) => {
                    self.on_huawei_response(&resp)
                }
                Some(fcc_huawei::HuaweiMessage::SyncNotification) => {
                    self.on_sync_notification()
                }
                _ => Ok(()),
            };
        }
        // Source IP verification once the server announced a new IP.
        if let Some(f) = self.fcc.as_ref() {
            if f.verify_server_ip {
                if let SocketAddr::V4(v4) = src {
                    if v4.ip() != f.server.ip() {
                        return Ok(());
                    }
                }
            }
        }
        if let Some(f) = self.fcc.as_mut() {
            f.last_data = Instant::now();
        }
        if fcc::is_rtcp(buf) {
            match fcc::rtcp_fmt(buf) {
                fcc::FMT_RESPONSE => self.on_fcc_response(buf),
                fcc::FMT_SYNC => self.on_sync_notification(),
                _ => Ok(()),
            }
        } else if let Some((seq, payload)) = strip_media(buf) {
            self.stats_add(buf.len());
            self.on_unicast_media(seq, payload);
            Ok(())
        } else {
            Ok(()) // junk on the media port (e.g. NAT punch replies)
        }
    }

    fn remember_raw(&mut self, buf: &[u8]) {
        if !self.fec_active {
            return;
        }
        if let Some(hdr) = rtp::parse_rtp(buf) {
            if self.recent_raw.len() > 1024 {
                // Drop the oldest half by sequence distance.
                let cur = hdr.sequence;
                self.recent_raw
                    .retain(|seq, _| fec::seq_diff(cur, *seq) < 512);
            }
            self.recent_raw.insert(hdr.sequence, buf.to_vec());
        }
    }

    fn on_fec_packet(&mut self, buf: &[u8]) {
        self.fec_active = true;
        let Some(pkt) = fec::parse_packet(buf) else {
            return;
        };
        let idx = match self.fec_groups.iter().position(|g| g.matches(&pkt)) {
            Some(i) => i,
            None => {
                if self.fec_groups.len() >= fec::MAX_GROUPS {
                    self.fec_groups.remove(0);
                }
                self.fec_groups.push(fec::FecGroup::new(&pkt));
                self.fec_groups.len() - 1
            }
        };
        if self.fec_groups[idx].received_count() > 0 {
            self.fec_groups[idx].add(&pkt);
        }
        // Try recovery for missing packets in this group.
        let group = self.fec_groups[idx].clone();
        let mut data: Vec<Option<&[u8]>> = Vec::with_capacity(group.k);
        let mut missing: Vec<u16> = Vec::new();
        for i in 0..group.k {
            let seq = group.begin_seq.wrapping_add(i as u16);
            match self.recent_raw.get(&seq) {
                Some(raw) => data.push(Some(raw.as_slice())),
                None => {
                    data.push(None);
                    missing.push(seq);
                }
            }
        }
        if missing.is_empty() || !group.can_recover(group.k - missing.len()) {
            return;
        }
        if let Some(recovered) = group.attempt_recovery(&data) {
            for seq in missing {
                let i = fec::seq_diff(seq, group.begin_seq) as usize;
                if let Some(raw) = recovered.get(i) {
                    if let Some(hdr) = rtp::parse_rtp(raw) {
                        if hdr.sequence == seq {
                            let payload = rtp::payload(raw, &hdr);
                            if !payload.is_empty() {
                                log(&format!(
                                    "FEC recovered packet seq={seq} for {}",
                                    self.channel.label
                                ));
                                self.feed_reorder(Some(seq), payload);
                            }
                        }
                    }
                }
            }
        }
    }

    fn stats_add(&mut self, n: usize) {
        self.pending_packets += 1;
        self.pending_bytes += n as u64;
    }

    /// Periodic timers. Returns Err to terminate the channel.
    fn tick(&mut self) -> Result<(), String> {
        // Reorder gap timeout.
        self.reorder.poll_timeout(&mut self.out_batch);

        // Periodic multicast rejoin: re-issue IP_ADD_MEMBERSHIP to make
        // the kernel send a fresh IGMP report upstream. Deliberately do
        // NOT drop the membership first (that would gap the stream);
        // a duplicate join failing with EADDRINUSE is expected/harmless.
        // (The C version sends raw IGMPv2+v3 reports instead.)
        if self.joined
            && self.cfg.mcast_rejoin_interval > 0
            && self.channel.key.group.is_multicast()
        {
            if self.last_rejoin.elapsed() >= Duration::from_secs(self.cfg.mcast_rejoin_interval) {
                self.last_rejoin = Instant::now();
                let iface_ip = self
                    .cfg
                    .multicast_interface()
                    .and_then(resolve_interface_ipv4)
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                if let Ok(clone) = self.mcast_sock.try_clone() {
                    match Socket::from(clone)
                        .join_multicast_v4(&self.channel.key.group, &iface_ip)
                    {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
                        Err(e) => log(&format!("multicast rejoin failed: {e}")),
                    }
                }
            }
        }

        let Some(f) = self.fcc.as_ref() else {
            return Ok(());
        };
        let now = Instant::now();
        match f.state {
            FccState::Requested | FccState::UnicastPending => {
                if now.duration_since(f.last_data)
                    >= Duration::from_millis(self.cfg.fcc_timeout_ms)
                {
                    let why = if f.state == FccState::Requested {
                        "no FCC response"
                    } else {
                        "no unicast stream after FCC accept (firewall/NAT?)"
                    };
                    return self.fallback_to_multicast(why);
                }
            }
            FccState::UnicastActive => {
                if let Some(start) = f.unicast_start {
                    if now.duration_since(start) >= Duration::from_secs(15) {
                        log("FCC sync notification timeout (15s), joining multicast");
                        return self.on_sync_notification();
                    }
                }
                if now.duration_since(f.last_data) >= Duration::from_secs(1) {
                    return self.fallback_to_multicast("unicast stream stalled");
                }
            }
            FccState::McastRequested => {
                if f.term_sent {
                    let since = f.last_unicast.max(f.term_sent_time);
                    if now.duration_since(since) >= Duration::from_millis(100) {
                        self.complete_handoff("unicast tail silent 100ms");
                        return Ok(());
                    }
                }
                if now.duration_since(f.last_data) >= Duration::from_secs(1)
                    && !f.term_sent
                {
                    // Unicast died before any multicast packet arrived.
                    return self.fallback_to_multicast("unicast stalled during transition");
                }
            }
            FccState::Done => {}
        }
        Ok(())
    }
}

/// Strip RTP header if present; accept bare TS; reject anything else.
fn strip_media(buf: &[u8]) -> Option<(Option<u16>, &[u8])> {
    if let Some(hdr) = rtp::parse_rtp(buf) {
        let p = rtp::payload(buf, &hdr);
        if !p.is_empty() {
            return Some((Some(hdr.sequence), p));
        }
        return None;
    }
    if rtp::looks_like_ts(buf) {
        return Some((None, buf));
    }
    None
}

fn create_fcc_session(
    cfg: &Config,
    key: ChannelKey,
    server: SocketAddrV4,
) -> Result<FccSession, String> {
    let iface = cfg.fcc_interface();
    let bind_ip = iface
        .and_then(resolve_interface_ipv4)
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let sock = make_udp_socket(cfg.udp_rcvbuf_size).map_err(|e| e.to_string())?;
    if let Some(name) = iface {
        bind_to_device(&sock, name);
    }
    // Bind in the configured port range if any (ring scan from a
    // time-based offset, like the C version), else ephemeral.
    let mut bound = false;
    if let Some((start, end)) = cfg.fcc_listen_port_range {
        let span = (end as u32 - start as u32 + 1) as usize;
        let offset = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as usize)
            .unwrap_or(0))
            % span;
        for i in 0..span {
            let port = start + ((offset + i) % span) as u16;
            if sock
                .bind(&SocketAddr::from((bind_ip, port)).into())
                .is_ok()
            {
                bound = true;
                break;
            }
        }
        if !bound {
            return Err(format!(
                "no free FCC listen port in {start}-{end} on {bind_ip}"
            ));
        }
    } else {
        sock.bind(&SocketAddr::from((bind_ip, 0)).into())
            .map_err(|e| format!("bind FCC socket: {e}"))?;
    }
    let std_sock: UdpSocket = sock.into();
    let client_port = std_sock
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();
    let now = Instant::now();
    let session = FccSession {
        state: FccState::Requested,
        kind: FccKind::Telecom,
        sock: Some(std_sock),
        media_sock: None,
        local_ip: bind_ip,
        server,
        client_port,
        media_port: 0,
        verify_server_ip: false,
        term_sent: false,
        term_sent_time: now,
        term_seq: None,
        unicast_max_seq: None,
        last_data: now,
        last_unicast: now,
        unicast_start: None,
        redirects: 0,
        pending_mcast: Vec::new(),
    };
    let req = fcc::build_request(client_port, key.group, key.port);
    session
        .send_triple(&req, server)
        .map_err(|e| format!("send FCC request to {server}: {e}"))?;
    log(&format!(
        "FCC request sent for {}:{} to {} from local port {}",
        key.group, key.port, server, client_port
    ));
    Ok(session)
}

fn create_huawei_fcc_session(
    cfg: &Config,
    key: ChannelKey,
    server: SocketAddrV4,
) -> Result<FccSession, String> {
    let iface = cfg.fcc_interface();
    let bind_ip = iface
        .and_then(resolve_interface_ipv4)
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    if bind_ip == Ipv4Addr::UNSPECIFIED {
        return Err("Huawei FCC needs a local IPv4 (set --upstream-interface-fcc)".to_string());
    }
    // Socket pair: media P, signalling P+1, both inside the FCC range.
    let (start, end) = cfg.fcc_listen_port_range.unwrap_or((40000, 40100));
    let mut pair: Option<(UdpSocket, UdpSocket, u16)> = None;
    let span = (end as u32).saturating_sub(start as u32);
    let offset = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u32)
        .unwrap_or(0))
        % span.max(1);
    for i in 0..span {
        let p = start + ((offset + i) % span) as u16;
        if p >= end {
            continue;
        }
        let media = match make_udp_socket(cfg.udp_rcvbuf_size) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if let Some(name) = iface {
            bind_to_device(&media, name);
        }
        if media.bind(&SocketAddr::from((bind_ip, p)).into()).is_err() {
            continue;
        }
        let signal = match make_udp_socket(cfg.udp_rcvbuf_size) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if let Some(name) = iface {
            bind_to_device(&signal, name);
        }
        if signal
            .bind(&SocketAddr::from((bind_ip, p + 1)).into())
            .is_err()
        {
            continue;
        }
        pair = Some((media.into(), signal.into(), p + 1));
        break;
    }
    let (media_sock, signal_sock, signal_port) =
        pair.ok_or_else(|| format!("no free Huawei FCC port pair in {start}-{end}"))?;
    let now = Instant::now();
    let session = FccSession {
        state: FccState::Requested,
        kind: FccKind::Huawei,
        sock: Some(signal_sock),
        media_sock: Some(media_sock),
        local_ip: bind_ip,
        server,
        client_port: signal_port,
        media_port: 0,
        verify_server_ip: false,
        term_sent: false,
        term_sent_time: now,
        term_seq: None,
        unicast_max_seq: None,
        last_data: now,
        last_unicast: now,
        unicast_start: None,
        redirects: 0,
        pending_mcast: Vec::new(),
    };
    let req = fcc_huawei::build_request(bind_ip, signal_port, key.group);
    session
        .send_triple(&req, server)
        .map_err(|e| format!("send Huawei FCC request to {server}: {e}"))?;
    log(&format!(
        "Huawei FCC request sent for {}:{} to {} (media {}, signal {})",
        key.group,
        key.port,
        server,
        signal_port - 1,
        signal_port
    ));
    Ok(session)
}

fn run_channel(channel: Arc<Channel>, cfg: Arc<Config>, source: ChannelSource) {
    let result = match &source {
        ChannelSource::Rtp { fcc, fec_port, .. } => {
            run_channel_inner(&channel, &cfg, *fcc, *fec_port)
        }
        ChannelSource::Rtsp { url, query } => run_rtsp_channel(&channel, &cfg, url, query),
    };
    if let Err(e) = result {
        log(&format!("channel {} ended: {e}", channel.label));
    } else {
        log(&format!("channel {} ended (no clients)", channel.label));
    }
    channel.alive.store(false, Ordering::Relaxed);
    // Dropping all senders closes client queues so writers exit.
    channel.subs.lock().unwrap().clear();
    channel.subs_count.store(0, Ordering::Relaxed);
}

fn run_rtsp_channel(
    channel: &Arc<Channel>,
    cfg: &Arc<Config>,
    url: &str,
    query: &str,
) -> Result<(), String> {
    let rtsp_cfg = crate::rtsp::RtspConfig {
        user_agent: cfg
            .rtsp_user_agent
            .clone()
            .unwrap_or_else(|| "Lavf/60.16.100".to_string()),
        interface: cfg.rtsp_interface().map(|s| s.to_string()),
        connect_timeout: Duration::from_secs(5),
    };
    let mut stream = crate::rtsp::RtspStream::open(url, query, &rtsp_cfg)?;
    stream.set_read_timeout(Some(Duration::from_millis(200)));
    channel
        .stats
        .fcc_state
        .lock()
        .unwrap()
        .clone_from(&"rtsp".to_string());
    let mut reorder = ReorderBuffer::new(
        cfg.reorder_window,
        Duration::from_millis(cfg.reorder_timeout_ms),
    );
    let mut buf = vec![0u8; 65536];
    let mut last_data = Instant::now();
    loop {
        if channel.client_count() == 0 {
            break;
        }
        match stream.recv(&mut buf) {
            Ok(n) if n > 0 => {
                last_data = Instant::now();
                if let Some((seq, payload)) = strip_media(&buf[..n]) {
                    channel.stats.packets_in.fetch_add(1, Ordering::Relaxed);
                    channel.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    let mut out = Vec::with_capacity(payload.len());
                    match seq {
                        Some(s) => reorder.push(s, payload, &mut out),
                        None => out.extend_from_slice(payload),
                    }
                    if !out.is_empty() {
                        channel.broadcast_batch(&Arc::new(out));
                    }
                }
            }
            Ok(_) => {}
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                let mut out = Vec::new();
                reorder.poll_timeout(&mut out);
                if !out.is_empty() {
                    channel.broadcast_batch(&Arc::new(out));
                }
                if last_data.elapsed() > Duration::from_secs(15) {
                    return Err("RTSP stream stalled (15s no data)".to_string());
                }
            }
            Err(e) => return Err(format!("RTSP recv: {e}")),
        }
    }
    Ok(())
}

fn run_channel_inner(
    channel: &Arc<Channel>,
    cfg: &Arc<Config>,
    fcc_server: Option<(SocketAddrV4, FccKind)>,
    fec_port: Option<u16>,
) -> Result<(), String> {
    // Multicast socket: bound to the group port, joined later if FCC.
    let mcast = make_udp_socket(cfg.udp_rcvbuf_size).map_err(|e| e.to_string())?;
    if let Some(name) = cfg.multicast_interface() {
        bind_to_device(&mcast, name);
    }
    // Bind to the group address, NOT UNSPECIFIED: with SO_REUSEADDR on
    // 0.0.0.0:port every channel socket receives *all* multicast groups
    // sharing the port (iptv-v2 omcproxy M2U delivers them all), which
    // flooded each channel with ~60x traffic and broke thumbnail
    // probing. The C version binds the group address too.
    mcast
        .bind(&SocketAddr::from((channel.key.group, key_port(channel))).into())
        .map_err(|e| {
            format!(
                "bind multicast socket {}:{}: {e}",
                channel.key.group, channel.key.port
            )
        })?;
    let mcast_sock: UdpSocket = mcast.into();

    let mut up = Upstream {
        channel: channel.clone(),
        cfg: cfg.clone(),
        mcast_sock,
        joined: false,
        reorder: ReorderBuffer::new(
            cfg.reorder_window,
            Duration::from_millis(cfg.reorder_timeout_ms),
        ),
        fcc: None,
        last_rejoin: Instant::now(),
        fec_groups: Vec::new(),
        fec_active: fec_port.is_some(),
        recent_raw: std::collections::HashMap::new(),
        fec_sock: None,
        out_batch: Vec::with_capacity(64 * 1024),
        batch_since: None,
        pending_packets: 0,
        pending_bytes: 0,
        last_tick: Instant::now(),
    };
    if let Some(fp) = fec_port {
        match make_udp_socket(cfg.udp_rcvbuf_size) {
            Ok(sock) => {
                if let Some(name) = cfg.multicast_interface() {
                    bind_to_device(&sock, name);
                }
                if sock
                    .bind(&SocketAddr::from((channel.key.group, fp)).into())
                    .is_ok()
                {
                    let iface_ip = cfg
                        .multicast_interface()
                        .and_then(resolve_interface_ipv4)
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let _ = sock.join_multicast_v4(&channel.key.group, &iface_ip);
                    up.fec_sock = Some(sock.into());
                    // C version widens the reorder window when FEC is on.
                    up.reorder = ReorderBuffer::new(
                        512,
                        Duration::from_millis(cfg.reorder_timeout_ms),
                    );
                    log(&format!("FEC socket joined {}:{fp}", channel.key.group));
                }
            }
            Err(e) => log(&format!("FEC socket failed: {e}")),
        }
    }

    match fcc_server {
        Some((server, FccKind::Huawei)) => {
            match create_huawei_fcc_session(cfg, channel.key, server) {
                Ok(session) => {
                    up.fcc = Some(session);
                    up.set_fcc_state_label("huawei-requested");
                }
                Err(e) => {
                    log(&format!("Huawei FCC init failed ({e}), pure multicast"));
                    up.set_fcc_state_label("multicast (huawei fcc init failed)");
                    up.join_multicast()?;
                }
            }
        }
        Some((server, FccKind::Telecom)) => match create_fcc_session(cfg, channel.key, server) {
            Ok(session) => {
                up.fcc = Some(session);
                up.set_fcc_state_label("requested");
            }
            Err(e) => {
                log(&format!("FCC init failed ({e}), pure multicast"));
                up.set_fcc_state_label("multicast (fcc init failed)");
                up.join_multicast()?;
            }
        },
        None => {
            up.join_multicast()?;
        }
    }

    let mut buf = vec![0u8; 65536];
    let mut batch = RecvBatch::new();
    loop {
        if channel.client_count() == 0 {
            break;
        }
        // fd list: [multicast, fcc-signal?, fcc-media? (Huawei), fec?]
        let mut fds = [up.mcast_sock.as_raw_fd(), -1, -1, -1];
        let mut nfds = 1usize;
        let mut media_idx = usize::MAX;
        let mut fec_idx = usize::MAX;
        if let Some(fd) = up.fcc.as_ref().and_then(|f| f.sock.as_ref().map(|s| s.as_raw_fd())) {
            fds[nfds] = fd;
            nfds += 1;
        }
        if let Some(fd) = up
            .fcc
            .as_ref()
            .and_then(|f| f.media_sock.as_ref().map(|s| s.as_raw_fd()))
        {
            media_idx = nfds;
            fds[nfds] = fd;
            nfds += 1;
        }
        if let Some(fd) = up.fec_sock.as_ref().map(|s| s.as_raw_fd()) {
            fec_idx = nfds;
            fds[nfds] = fd;
            nfds += 1;
        }
        let mut ready = [false; 4];
        poll_readable(&fds[..nfds], 20, &mut ready);
        drain_sockets(
            &mut up,
            &mut batch,
            &mut buf,
            ready[0],
            nfds > 1 && ready[1],
            media_idx != usize::MAX && ready[media_idx],
            fec_idx != usize::MAX && ready[fec_idx],
        )?;

        // Accumulation window: hold the batch up to ~8ms collecting
        // more packets so broadcast + writer wakeups happen ~200x/s
        // instead of per packet (~1200x/s). Added latency <=8ms, far
        // below a frame. Only FCC signalling states (Requested /
        // UnicastPending / McastRequested) flush immediately; the
        // unicast burst itself is steady media and accumulates too
        // (it fills 128KB quickly anyway during the initial burst).
        let steady = matches!(
            up.fcc.as_ref().map(|f| f.state),
            None | Some(FccState::Done) | Some(FccState::UnicastActive)
        );
        if steady && !up.out_batch.is_empty() && up.out_batch.len() < 128 * 1024 {
            // One sleep, then one drain: ~110 iterations/s/channel
            // instead of waking per packet. Socket buffers hold the
            // ~9 packets that arrive meanwhile.
            std::thread::sleep(Duration::from_millis(8));
            drain_sockets(&mut up, &mut batch, &mut buf, true, false, false, true)?;
        }
        if !up.out_batch.is_empty() {
            up.flush_batch();
        }
        if up.last_tick.elapsed() >= Duration::from_millis(10) {
            up.last_tick = Instant::now();
            up.tick()?;
            if !up.out_batch.is_empty() {
                up.flush_batch();
            }
        }
    }
    up.leave_multicast();
    // Best-effort forced termination so the server stops bursting.
    if let Some(f) = up.fcc.as_ref() {
        if !f.term_sent && f.sock.is_some() {
            let term = f.termination(0, channel.key.group);
            let _ = f.send_triple(&term, f.server);
        }
    }
    Ok(())
}


/// Drain ready sockets with recvmmsg (32 datagrams per syscall),
/// feeding media into the upstream batch buffer.
fn drain_sockets(
    up: &mut Upstream,
    batch: &mut RecvBatch,
    buf: &mut [u8],
    try_mcast: bool,
    try_fcc: bool,
    try_media: bool,
    try_fec: bool,
) -> Result<(), String> {
    if try_mcast && up.joined {
        let fd = up.mcast_sock.as_raw_fd();
        for _ in 0..16 {
            if batch.recv(fd) == 0 {
                break;
            }
            for i in 0..batch.count {
                if batch.truncated[i] {
                    // Oversized datagram already consumed truncated;
                    // payload is unusable, count and move on.
                    up.stats_add(batch.lens[i]);
                    continue;
                }
                let pkt = &batch.bufs[i][..batch.lens[i]];
                if fec::is_valid_packet(pkt) {
                    up.on_fec_packet(pkt);
                } else if let Some((seq, payload)) = strip_media(pkt) {
                    up.remember_raw(pkt);
                    up.stats_add(batch.lens[i]);
                    up.on_mcast_media(seq, payload);
                }
            }
        }
    }
    for (want, is_media) in [(try_fcc, false), (try_media, true)] {
        if !want {
            continue;
        }
        for _ in 0..16 {
            let fd = match up.fcc.as_ref() {
                Some(f) => {
                    let sock = if is_media {
                        f.media_sock.as_ref()
                    } else {
                        f.sock.as_ref()
                    };
                    match sock {
                        Some(s) => s.as_raw_fd(),
                        None => break,
                    }
                }
                None => break,
            };
            if batch.recv(fd) == 0 {
                break;
            }
            for i in 0..batch.count {
                if batch.truncated[i] {
                    up.stats_add(batch.lens[i]);
                    continue;
                }
                let pkt = &batch.bufs[i][..batch.lens[i]];
                up.on_fcc_packet(pkt, batch.srcs[i], is_media)?;
            }
        }
    }
    if try_fec {
        for _ in 0..512 {
            let recv = match up.fec_sock.as_ref() {
                Some(s) => s.recv_from(buf),
                None => break,
            };
            match recv {
                Ok((n, _src)) => up.on_fec_packet(&buf[..n]),
                Err(_) => break,
            }
        }
    }
    Ok(())
}

fn key_port(channel: &Channel) -> u16 {
    channel.key.port
}
