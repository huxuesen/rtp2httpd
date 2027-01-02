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
    let mut ring = log_ring().lock().unwrap();
    if ring.len() >= 500 {
        ring.pop_front();
    }
    ring.push_back(LogEntry {
        timestamp_ms: unix_ms(),
        level_name: "INFO".to_string(),
        message: msg.to_string(),
    });
}

pub fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct LogEntry {
    pub timestamp_ms: u64,
    pub level_name: String,
    pub message: String,
}

fn log_ring() -> &'static Mutex<std::collections::VecDeque<LogEntry>> {
    static RING: std::sync::OnceLock<Mutex<std::collections::VecDeque<LogEntry>>> =
        std::sync::OnceLock::new();
    RING.get_or_init(|| Mutex::new(std::collections::VecDeque::new()))
}

pub fn logs_snapshot() -> Vec<LogEntry> {
    log_ring().lock().unwrap().iter().cloned().collect()
}

pub fn clear_logs() {
    log_ring().lock().unwrap().clear();
}

static LOG_LEVEL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(1);
pub fn log_level() -> i32 {
    LOG_LEVEL.load(Ordering::Relaxed)
}
pub fn set_log_level(n: i32) {
    LOG_LEVEL.store(n, Ordering::Relaxed);
}

/// Live HTTP client registry for the status page (C-version payload).
#[derive(Clone)]
pub struct ClientInfo {
    pub client_id: String,
    pub worker_idx: usize,
    pub peer: String,
    pub service_url: String,
    pub state: u32,
    pub started: Instant,
    pub bytes_sent: u64,
    pub bandwidth: u64,
    pub queue_bytes: u64,
    pub queue_limit_bytes: u64,
    pub queue_highwater: u64,
    pub dropped_bytes: u64,
    pub slow: bool,
    last_bytes: u64,
    last_sample: Instant,
}

fn client_registry() -> &'static Mutex<HashMap<String, ClientInfo>> {
    static REG: std::sync::OnceLock<Mutex<HashMap<String, ClientInfo>>> =
        std::sync::OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn clients_snapshot() -> Vec<ClientInfo> {
    let mut v: Vec<ClientInfo> = client_registry().lock().unwrap().values().cloned().collect();
    v.sort_by(|a, b| a.client_id.cmp(&b.client_id));
    v
}

fn registry_upsert(info: ClientInfo) {
    let mut reg = client_registry().lock().unwrap();
    match reg.get_mut(&info.client_id) {
        Some(old) => {
            let dt = old.last_sample.elapsed().as_secs_f64();
            if dt >= 0.2 {
                old.bandwidth =
                    (info.bytes_sent.saturating_sub(old.last_bytes) as f64 / dt) as u64;
                old.last_bytes = info.bytes_sent;
                old.last_sample = Instant::now();
            }
            old.state = info.state;
            old.bytes_sent = info.bytes_sent;
            old.queue_bytes = info.queue_bytes;
            old.queue_highwater = old.queue_highwater.max(info.queue_highwater);
            old.dropped_bytes = info.dropped_bytes;
            old.slow = info.slow;
        }
        None => {
            reg.insert(info.client_id.clone(), info);
        }
    }
}

fn registry_remove(client_id: &str) {
    client_registry().lock().unwrap().remove(client_id);
}

/// Map our fcc_state label to the C ClientState enum values.
fn state_code(label: &str) -> u32 {
    match label {
        "init" => 1,
        "requested" | "huawei-requested" => 2,
        "unicast-pending" | "huawei-unicast-pending" => 3,
        "unicast-active" => 4,
        "mcast-requested" => 5,
        _ => 6, // multicast active / none
    }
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
        /// Per-request r2h-ifname / r2h-ifname-fcc overrides.
        ifname: Option<String>,
        ifname_fcc: Option<String>,
    },
    Rtsp {
        url: String,
        /// Raw HTTP query (catchup/playseek params), part of identity.
        query: String,
        ifname: Option<String>,
    },
}

impl ChannelSource {
    pub fn id(&self) -> String {
        match self {
            ChannelSource::Rtp {
                key,
                ifname,
                ifname_fcc,
                ..
            } => format!(
                "rtp:{}:{}:{}:{}",
                key.group,
                key.port,
                ifname.as_deref().unwrap_or(""),
                ifname_fcc.as_deref().unwrap_or("")
            ),
            ChannelSource::Rtsp { url, query, ifname } => format!(
                "rtsp:{url}?{query}:{}",
                ifname.as_deref().unwrap_or("")
            ),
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

    fn broadcast_batch(&self, batch: &Arc<Vec<u8>>) -> u64 {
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
        sent
    }
}

pub struct Subscription {
    pub channel: Arc<Channel>,
    pub rx: Receiver<Arc<Vec<u8>>>,
    pub dropped: Arc<AtomicU64>,
    pub id: u64,
    source_id: String,
    is_rtp: bool,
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
    pub total_clients: Arc<AtomicUsize>,
    workers: Mutex<Vec<WorkerHandle>>,
}

impl Manager {
    pub fn new(cfg: Arc<Config>) -> Self {
        Manager {
            cfg,
            channels: Mutex::new(HashMap::new()),
            next_sub_id: AtomicU64::new(1),
            total_clients: Arc::new(AtomicUsize::new(0)),
            workers: Mutex::new(Vec::new()),
        }
    }

    fn worker_for(&self, source_id: &str) -> WorkerHandle {
        let mut workers = self.workers.lock().unwrap();
        if workers.is_empty() {
            let n = self.cfg.workers.clamp(1, 32);
            for i in 0..n {
                workers.push(spawn_worker(i, self.cfg.clone(), self.total_clients.clone()));
            }
            log(&format!("started {n} epoll worker(s)"));
        }
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        source_id.hash(&mut h);
        workers[(h.finish() as usize) % workers.len()].clone()
    }

    /// Get or create the shared Channel for a source, pre-counting
    /// one client so a worker never reaps it before the add command
    /// is processed. Returns (channel, created).
    fn get_or_create_channel(
        &self,
        source: &ChannelSource,
    ) -> Result<(Arc<Channel>, bool), String> {
        if self.total_clients.load(Ordering::Relaxed) >= self.cfg.maxclients {
            return Err("too many clients".to_string());
        }
        let source_id = source.id();
        let mut map = self.channels.lock().unwrap();
        map.retain(|_, w| {
            w.upgrade()
                .map(|c| c.alive.load(Ordering::Relaxed))
                .unwrap_or(false)
        });
        if let Some(channel) = map.get(&source_id).and_then(|w| w.upgrade()) {
            if channel.alive.load(Ordering::Relaxed) {
                channel.subs_count.fetch_add(1, Ordering::Relaxed);
                self.total_clients.fetch_add(1, Ordering::Relaxed);
                return Ok((channel, false));
            }
        }
        let key = match source {
            ChannelSource::Rtp { key, .. } => *key,
            ChannelSource::Rtsp { .. } => ChannelKey {
                group: Ipv4Addr::UNSPECIFIED,
                port: 0,
            },
        };
        let has_fcc = matches!(source, ChannelSource::Rtp { fcc: Some(_), .. });
        let channel = Arc::new(Channel {
            key,
            label: source.label(),
            subs: Mutex::new(Vec::new()),
            subs_count: AtomicUsize::new(1),
            stats: ChannelStats {
                fcc_state: Mutex::new(if has_fcc { "init" } else { "none" }.to_string()),
                ..Default::default()
            },
            alive: AtomicBool::new(true),
            started: Instant::now(),
        });
        map.insert(source_id, Arc::downgrade(&channel));
        self.total_clients.fetch_add(1, Ordering::Relaxed);
        Ok((channel, true))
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
            ifname: None,
            ifname_fcc: None,
        })
    }

    /// Subscribe via an mpsc queue (snapshot / RTSP paths). RTP
    /// channels live in an epoll worker; RTSP keeps a dedicated
    /// thread (blocking handshake + x-NAT punch).
    pub fn subscribe_source(&self, source: ChannelSource) -> Result<Subscription, String> {
        let is_rtp = matches!(source, ChannelSource::Rtp { .. });
        let source_id = source.id();
        let (channel, created) = self.get_or_create_channel(&source)?;
        let (tx, rx) = sync_channel::<Arc<Vec<u8>>>(64);
        let dropped = Arc::new(AtomicU64::new(0));
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        channel.subs.lock().unwrap().push(Subscriber {
            id,
            tx,
            dropped: dropped.clone(),
        });
        if is_rtp {
            self.worker_for(&source_id).send(WorkerCmd::EnsureChannel {
                channel: channel.clone(),
                source,
            });
        } else if created {
            let cfg = self.cfg.clone();
            let ch = channel.clone();
            std::thread::Builder::new()
                .name(format!("chan-{}", channel.label))
                .stack_size(4 * 1024 * 1024)
                .spawn(move || run_channel(ch, cfg, source))
                .map_err(|e| format!("spawn channel thread: {e}"))?;
        }
        Ok(Subscription {
            channel,
            rx,
            dropped,
            id,
            source_id,
            is_rtp,
        })
    }

    /// Hand an HTTP client socket to the epoll worker owning this
    /// RTP channel. The worker sends lazy headers on first media,
    /// 503 after 5s without data, and owns disconnect cleanup.
    pub fn add_client(
        &self,
        source: ChannelSource,
        stream: std::net::TcpStream,
        peer: String,
    ) -> Result<(), String> {
        let source_id = source.id();
        let (channel, _created) = self.get_or_create_channel(&source)?;
        let service_url = source.label();
        self.worker_for(&source_id).send(WorkerCmd::AddClient {
            channel,
            source,
            stream,
            peer,
            service_url,
        });
        Ok(())
    }

    pub fn disconnect_client(&self, client_id: &str) -> bool {
        let exists = client_registry().lock().unwrap().contains_key(client_id);
        if exists {
            for w in self.workers.lock().unwrap().iter() {
                w.send(WorkerCmd::DisconnectClient(client_id.to_string()));
            }
        }
        exists
    }

    pub fn worker_count(&self) -> usize {
        self.cfg.workers.clamp(1, 32)
    }

    pub fn unsubscribe(&self, sub: &Subscription) {
        let mut subs = sub.channel.subs.lock().unwrap();
        let before = subs.len();
        subs.retain(|s| s.id != sub.id);
        if subs.len() < before {
            sub.channel
                .subs_count
                .fetch_sub(before - subs.len(), Ordering::Relaxed);
            self.total_clients.fetch_sub(1, Ordering::Relaxed);
        }
        drop(subs);
        if sub.is_rtp {
            self.worker_for(&sub.source_id)
                .send(WorkerCmd::CleanupCheck);
        }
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

pub fn bind_socket_to_device(sock: &Socket, iface: &str) {
    bind_to_device(sock, iface)
}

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

/// Reusable recvmmsg scratch: one syscall drains up to 32 datagrams.
/// Buffers are 2048 bytes (RTP/TS packets are ~1316); oversized
/// datagrams are flagged `truncated` and dropped (counted in stats):
/// a >2048-byte RTP/TS datagram is not valid on these lines.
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
    /// When the FCC request was sent (race deadline base).
    started: Instant,
    /// Multicast pre-joined in parallel with the FCC request and
    /// being buffered; cleared when FCC wins or fallback happens.
    racing: bool,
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
    /// Effective interfaces after r2h-ifname overrides.
    mcast_iface: Option<String>,
    fcc_iface: Option<String>,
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
    /// Batches ready for distribution by the owning worker.
    flushed: Vec<Arc<Vec<u8>>>,
    /// Reclaimed batch buffer for reuse (avoids a 64KB alloc/flush).
    spare_batch: Option<Vec<u8>>,
    /// Adaptive batching profile set by the owning worker from its
    /// current load (see Worker::batch_profile).
    batch_limit: usize,
    batch_wait: Duration,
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
            .mcast_iface
            .as_deref()
            .and_then(resolve_interface_ipv4)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let sock = Socket::from(self.mcast_sock.try_clone().map_err(|e| e.to_string())?);
        sock.join_multicast_v4(&self.channel.key.group, &iface_ip)
            .map_err(|e| {
                format!(
                    "join {} on {:?} ({}): {e}",
                    self.channel.key.group,
                    self.mcast_iface,
                    iface_ip
                )
            })?;
        self.joined = true;
        log(&format!(
            "joined multicast {}:{} via {} ({})",
            self.channel.key.group,
            self.channel.key.port,
            self.mcast_iface.as_deref().unwrap_or("any"),
            iface_ip
        ));
        Ok(())
    }

    /// Pre-join multicast in parallel with the FCC request. Packets
    /// are buffered (see on_mcast_media); if FCC wins we leave again,
    /// if it fails fallback starts from the buffer with no IGMP join
    /// latency. Best-effort: a failed pre-join just means FCC-only.
    fn start_fcc_race(&mut self) {
        match self.join_multicast() {
            Ok(()) => {
                if let Some(f) = self.fcc.as_mut() {
                    f.racing = true;
                }
            }
            Err(e) => log(&format!("FCC race pre-join failed ({e}), FCC only")),
        }
    }

    fn leave_multicast(&mut self) {
        if !self.joined {
            return;
        }
        let iface_ip = self
            .mcast_iface
            .as_deref()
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
        let spare = self
            .spare_batch
            .take()
            .unwrap_or_else(|| Vec::with_capacity(64 * 1024));
        let batch = std::mem::replace(&mut self.out_batch, spare);
        self.batch_since = None;
        self.flushed.push(Arc::new(batch));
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
            // FCC won the race: drop buffered multicast and leave the
            // group so we do not receive (and discard) the same stream
            // twice during the unicast burst. Sync notification will
            // re-join as before.
            let was_racing = match self.fcc.as_mut() {
                Some(f) if f.racing => {
                    f.racing = false;
                    f.pending_mcast.clear();
                    true
                }
                _ => false,
            };
            if was_racing {
                self.leave_multicast();
            }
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
            // Race window: FCC requested/pending and multicast was
            // pre-joined. Buffer instead of feeding so the winner
            // (FCC burst or early fallback) starts clean, with no
            // duplicate or out-of-order delivery to clients.
            let racing = matches!(
                self.fcc.as_ref().map(|f| (f.state, f.racing)),
                Some((FccState::Requested, true))
                    | Some((FccState::UnicastPending, true))
            );
            if racing {
                let f = self.fcc.as_mut().unwrap();
                if f.pending_mcast.len() >= 1024 {
                    f.pending_mcast.drain(..512);
                }
                f.pending_mcast.push((seq, payload.into()));
                return;
            }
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
        if let Some(f) = self.fcc.as_mut() {
            f.racing = false;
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
                    .mcast_iface
                    .as_deref()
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
                // Race deadline: multicast already flowing (buffered)
                // and FCC has not even answered -> do not wait out the
                // full signaling timeout, start from the buffer now.
                if f.state == FccState::Requested
                    && f.racing
                    && !f.pending_mcast.is_empty()
                    && self.cfg.fcc_race_ms > 0
                    && self.cfg.fcc_race_ms < self.cfg.fcc_timeout_ms
                    && now.duration_since(f.started)
                        >= Duration::from_millis(self.cfg.fcc_race_ms)
                {
                    return self.fallback_to_multicast(
                        "fcc race: multicast flowing, no FCC response",
                    );
                }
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
    iface: Option<&str>,
) -> Result<FccSession, String> {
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
        started: Instant::now(),
        racing: false,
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
    iface: Option<&str>,
) -> Result<FccSession, String> {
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
        started: Instant::now(),
        racing: false,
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
        ChannelSource::Rtsp { url, query, ifname } => {
            run_rtsp_channel(&channel, &cfg, url, query, ifname.as_deref())
        }
        ChannelSource::Rtp { .. } => Err("RTP channels run in epoll workers".to_string()),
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
    ifname: Option<&str>,
) -> Result<(), String> {
    let rtsp_cfg = crate::rtsp::RtspConfig {
        user_agent: cfg
            .rtsp_user_agent
            .clone()
            .unwrap_or_else(|| "Lavf/60.16.100".to_string()),
        interface: cfg.rtsp_interface_for(ifname),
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
    // Same batching as the RTP worker path: accumulate up to
    // 64KB / 32ms, reuse the buffer when subscribers release it.
    let mut out: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut batch_since: Option<Instant> = None;
    let mut pending_packets: u64 = 0;
    let mut pending_bytes: u64 = 0;
    macro_rules! flush {
        () => {
            if pending_packets > 0 {
                channel
                    .stats
                    .packets_in
                    .fetch_add(pending_packets, Ordering::Relaxed);
                channel
                    .stats
                    .bytes_in
                    .fetch_add(pending_bytes, Ordering::Relaxed);
                pending_packets = 0;
                pending_bytes = 0;
            }
            if !out.is_empty() {
                let batch = Arc::new(std::mem::replace(
                    &mut out,
                    Vec::with_capacity(64 * 1024),
                ));
                channel.broadcast_batch(&batch);
                if let Ok(mut v) = Arc::try_unwrap(batch) {
                    v.clear();
                    out = v;
                }
            }
            batch_since = None;
        };
    }
    // TCP-interleaved delivery is in-order: batch receive straight
    // into the output buffer, no reorder, first batch flushed at
    // once so the client sees bytes without waiting out the batch
    // window. Steady state coalesces up to 64KB / 8ms.
    if stream.is_tcp_interleaved() {
        let mut first = true;
        loop {
            if channel.client_count() == 0 {
                break;
            }
            match stream.recv_batch(&mut out) {
                Ok((packets, bytes)) => {
                    last_data = Instant::now();
                    pending_packets += packets;
                    pending_bytes += bytes;
                    if batch_since.is_none() {
                        batch_since = Some(Instant::now());
                    }
                    // Coalesce small drains briefly (not the first).
                    while !first
                        && out.len() < 64 * 1024
                        && batch_since
                            .map(|t| t.elapsed() < Duration::from_millis(8))
                            .unwrap_or(false)
                    {
                        stream.set_read_timeout(Some(Duration::from_millis(8)));
                        match stream.recv_batch(&mut out) {
                            Ok((p2, b2)) => {
                                pending_packets += p2;
                                pending_bytes += b2;
                                last_data = Instant::now();
                            }
                            Err(ref e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                break;
                            }
                            Err(e) => return Err(format!("RTSP recv: {e}")),
                        }
                    }
                    stream.set_read_timeout(Some(Duration::from_millis(200)));
                    flush!();
                    first = false;
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    flush!();
                    if last_data.elapsed() > Duration::from_secs(15) {
                        return Err("RTSP stream stalled (15s no data)".to_string());
                    }
                }
                Err(e) => return Err(format!("RTSP recv: {e}")),
            }
        }
        return Ok(());
    }
    loop {
        if channel.client_count() == 0 {
            break;
        }
        match stream.recv(&mut buf) {
            Ok(n) if n > 0 => {
                last_data = Instant::now();
                if let Some((seq, payload)) = strip_media(&buf[..n]) {
                    pending_packets += 1;
                    pending_bytes += n as u64;
                    if batch_since.is_none() {
                        batch_since = Some(Instant::now());
                    }
                    match seq {
                        Some(s) => reorder.push(s, payload, &mut out),
                        None => out.extend_from_slice(payload),
                    }
                    if out.len() >= 64 * 1024
                        || batch_since
                            .map(|t| t.elapsed() >= Duration::from_millis(32))
                            .unwrap_or(false)
                    {
                        flush!();
                    }
                }
            }
            Ok(_) => {}
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                reorder.poll_timeout(&mut out);
                flush!();
                if last_data.elapsed() > Duration::from_secs(15) {
                    return Err("RTSP stream stalled (15s no data)".to_string());
                }
            }
            Err(e) => return Err(format!("RTSP recv: {e}")),
        }
    }
    Ok(())
}

/// Build the upstream state machine for an RTP channel: multicast
/// socket bound to the group, optional FEC socket, FCC session or
/// immediate multicast join. Driven afterwards by an epoll worker.
fn new_upstream(
    channel: &Arc<Channel>,
    cfg: &Arc<Config>,
    fcc_server: Option<(SocketAddrV4, FccKind)>,
    fec_port: Option<u16>,
    ifname: Option<&str>,
    ifname_fcc: Option<&str>,
) -> Result<Upstream, String> {
    let mcast_iface = cfg.multicast_interface_for(ifname);
    let fcc_iface = cfg.fcc_interface_for(ifname, ifname_fcc);
    // Multicast socket: bound to the group port, joined later if FCC.
    let mcast = make_udp_socket(cfg.udp_rcvbuf_size).map_err(|e| e.to_string())?;
    if let Some(name) = mcast_iface.as_deref() {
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
        mcast_iface,
        fcc_iface,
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
        flushed: Vec::new(),
        spare_batch: None,
        batch_limit: 64 * 1024,
        batch_wait: Duration::from_millis(32),
    };
    if let Some(fp) = fec_port {
        match make_udp_socket(cfg.udp_rcvbuf_size) {
            Ok(sock) => {
                if let Some(name) = up.mcast_iface.as_deref() {
                    bind_to_device(&sock, name);
                }
                if sock
                    .bind(&SocketAddr::from((channel.key.group, fp)).into())
                    .is_ok()
                {
                    let iface_ip = up
                        .mcast_iface
                        .as_deref()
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
            match create_huawei_fcc_session(cfg, channel.key, server, up.fcc_iface.as_deref()) {
                Ok(session) => {
                    up.fcc = Some(session);
                    up.set_fcc_state_label("huawei-requested");
                    up.start_fcc_race();
                }
                Err(e) => {
                    log(&format!("Huawei FCC init failed ({e}), pure multicast"));
                    up.set_fcc_state_label("multicast (huawei fcc init failed)");
                    up.join_multicast()?;
                }
            }
        }
        Some((server, FccKind::Telecom)) => match create_fcc_session(cfg, channel.key, server, up.fcc_iface.as_deref()) {
            Ok(session) => {
                up.fcc = Some(session);
                up.set_fcc_state_label("requested");
                up.start_fcc_race();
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

    Ok(up)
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

// ---------------------------------------------------------------------------
// Epoll workers: a small pool of threads (cfg.workers, C-version
// semantics) each owning many RTP channels and their HTTP clients.
// No per-channel / per-client threads, no mpsc hop for media: the
// worker that receives UDP also writev()s to clients.
// ---------------------------------------------------------------------------

enum WorkerCmd {
    EnsureChannel {
        channel: Arc<Channel>,
        source: ChannelSource,
    },
    AddClient {
        channel: Arc<Channel>,
        source: ChannelSource,
        stream: std::net::TcpStream,
        peer: String,
        service_url: String,
    },
    DisconnectClient(String),
    CleanupCheck,
}

#[derive(Clone)]
struct WorkerHandle {
    tx: std::sync::mpsc::Sender<WorkerCmd>,
    wake_fd: i32,
}

impl WorkerHandle {
    fn send(&self, cmd: WorkerCmd) {
        if self.tx.send(cmd).is_ok() {
            let one: u64 = 1;
            unsafe {
                libc::write(
                    self.wake_fd,
                    &one as *const u64 as *const libc::c_void,
                    8,
                );
            }
        }
    }
}

fn spawn_worker(idx: usize, cfg: Arc<Config>, total_clients: Arc<AtomicUsize>) -> WorkerHandle {
    let wake_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    let (tx, rx) = std::sync::mpsc::channel::<WorkerCmd>();
    std::thread::Builder::new()
        .name(format!("worker-{idx}"))
        .stack_size(4 * 1024 * 1024)
        .spawn(move || run_worker(idx, cfg, total_clients, wake_fd, rx))
        .expect("spawn epoll worker");
    WorkerHandle { tx, wake_fd }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FdKind {
    Mcast,
    Fcc,
    FccMedia,
    Fec,
    Client(u64),
}

struct WClient {
    client_id: String,
    service_url: String,
    started: Instant,
    queue_highwater: u64,
    stream: std::net::TcpStream,
    queue: std::collections::VecDeque<Arc<Vec<u8>>>,
    offset: usize,
    peer: String,
    sent: u64,
    header_len: u64,
    dropped: u64,
    awaiting_first: Option<Instant>,
    close_after_write: bool,
    want_write: bool,
}

struct WChan {
    channel: Arc<Channel>,
    up: Upstream,
    clients: HashMap<u64, WClient>,
    /// fd -> (epoll token, registered events)
    registered: HashMap<i32, (u64, u32)>,
    masked: bool,
}

impl Upstream {
    fn steady(&self) -> bool {
        matches!(
            self.fcc.as_ref().map(|f| f.state),
            None | Some(FccState::Done) | Some(FccState::UnicastActive)
        )
    }
    fn maybe_flush(&mut self) {
        self.maybe_flush_forced(false);
    }
    /// Adaptive batching: profile (limit/wait) is set by the worker
    /// from its load -- small batches for low latency when idle,
    /// C-version 64KB/32ms when busy. Startup (a client awaiting
    /// its first bytes) and FCC transition always flush at once.
    fn maybe_flush_forced(&mut self, force: bool) {
        if self.out_batch.is_empty() {
            return;
        }
        let age_ok = self
            .batch_since
            .map(|t| t.elapsed() >= self.batch_wait)
            .unwrap_or(true);
        if force || !self.steady() || self.out_batch.len() >= self.batch_limit || age_ok {
            self.flush_batch();
        }
    }
}

struct Worker {
    idx: usize,
    cfg: Arc<Config>,
    total_clients: Arc<AtomicUsize>,
    epfd: i32,
    wake_fd: i32,
    rx: std::sync::mpsc::Receiver<WorkerCmd>,
    channels: HashMap<String, WChan>,
    tokens: HashMap<u64, (String, FdKind)>,
    next_token: u64,
    next_client: u64,
    headers: Arc<Vec<u8>>,
    batch: RecvBatch,
    buf: Vec<u8>,
    last_registry: Instant,
}

fn epoll_ctl(epfd: i32, op: i32, fd: i32, events: u32, token: u64) {
    let mut ev: libc::epoll_event = unsafe { std::mem::zeroed() };
    ev.events = events;
    ev.u64 = token;
    unsafe {
        libc::epoll_ctl(epfd, op, fd, &mut ev);
    }
}

impl Worker {
    fn headers(&self) -> Arc<Vec<u8>> {
        self.headers.clone()
    }

    fn ensure_channel(
        &mut self,
        channel: Arc<Channel>,
        source: &ChannelSource,
    ) -> Result<String, String> {
        let source_id = source.id();
        if self.channels.contains_key(&source_id) {
            return Ok(source_id);
        }
        let (fcc, fec_port, ifname, ifname_fcc) = match source {
            ChannelSource::Rtp {
                fcc,
                fec_port,
                ifname,
                ifname_fcc,
                ..
            } => (*fcc, *fec_port, ifname.clone(), ifname_fcc.clone()),
            ChannelSource::Rtsp { .. } => return Err("RTSP not in worker".to_string()),
        };
        let up = new_upstream(
            &channel,
            &self.cfg,
            fcc,
            fec_port,
            ifname.as_deref(),
            ifname_fcc.as_deref(),
        )?;
        self.channels.insert(
            source_id.clone(),
            WChan {
                channel,
                up,
                clients: HashMap::new(),
                registered: HashMap::new(),
                masked: false,
            },
        );
        self.sync_registrations(&source_id);
        Ok(source_id)
    }

    fn fail_channel(&mut self, channel: &Arc<Channel>, why: &str) {
        log(&format!("channel {} ended: {why}", channel.label));
        channel.alive.store(false, Ordering::Relaxed);
        let n_subs = {
            let mut subs = channel.subs.lock().unwrap();
            let n = subs.len();
            subs.clear();
            n
        };
        if n_subs > 0 {
            channel.subs_count.fetch_sub(n_subs, Ordering::Relaxed);
            self.total_clients.fetch_sub(n_subs, Ordering::Relaxed);
        }
    }

    fn handle_cmd(&mut self, cmd: WorkerCmd) {
        match cmd {
            WorkerCmd::EnsureChannel { channel, source } => {
                if let Err(e) = self.ensure_channel(channel.clone(), &source) {
                    self.fail_channel(&channel, &e);
                }
            }
            WorkerCmd::AddClient {
                channel,
                source,
                stream,
                peer,
                service_url,
            } => {
                let label = channel.label.clone();
                match self.ensure_channel(channel.clone(), &source) {
                    Ok(source_id) => {
                        let _ = stream.set_nonblocking(true);
                        let _ = stream.set_nodelay(true);
                        let id = self.next_client;
                        self.next_client += 1;
                        let headers = self.headers();
                        let header_len = headers.len() as u64;
                        let client_id =
                            format!("{peer}-worker{}-seq{id}", self.idx);
                        registry_upsert(ClientInfo {
                            client_id: client_id.clone(),
                            worker_idx: self.idx,
                            peer: peer.clone(),
                            service_url: service_url.clone(),
                            state: 0,
                            started: Instant::now(),
                            bytes_sent: 0,
                            bandwidth: 0,
                            queue_bytes: 0,
                            queue_limit_bytes: 64 * 64 * 1024,
                            queue_highwater: 0,
                            dropped_bytes: 0,
                            slow: false,
                            last_bytes: 0,
                            last_sample: Instant::now(),
                        });
                        if let Some(wc) = self.channels.get_mut(&source_id) {
                            wc.clients.insert(
                                id,
                                WClient {
                                    client_id,
                                    service_url,
                                    started: Instant::now(),
                                    queue_highwater: 0,
                                    stream,
                                    queue: std::collections::VecDeque::new(),
                                    offset: 0,
                                    peer,
                                    sent: 0,
                                    header_len,
                                    dropped: 0,
                                    awaiting_first: Some(Instant::now()),
                                    close_after_write: false,
                                    want_write: false,
                                },
                            );
                        }
                        self.sync_registrations(&source_id);
                    }
                    Err(e) => {
                        // 503 + close; undo the manager pre-count.
                        let _ = stream.set_nonblocking(true);
                        let body = format!("channel unavailable: {e}\n");
                        let resp = format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        use std::io::Write;
                        let mut s = stream;
                        let _ = s.write_all(resp.as_bytes());
                        channel.subs_count.fetch_sub(1, Ordering::Relaxed);
                        self.total_clients.fetch_sub(1, Ordering::Relaxed);
                        log(&format!("client {peer} -> {label} rejected: {e}"));
                        self.fail_channel(&channel, &e);
                    }
                }
            }
            WorkerCmd::DisconnectClient(client_id) => {
                let target = self.channels.iter().find_map(|(sid, wc)| {
                    wc.clients
                        .iter()
                        .find(|(_, c)| c.client_id == client_id)
                        .map(|(id, _)| (sid.clone(), *id))
                });
                if let Some((sid, id)) = target {
                    log(&format!("disconnecting client {client_id} (status api)"));
                    self.close_client(&sid, id);
                }
            }
            WorkerCmd::CleanupCheck => {}
        }
    }

    fn should_mask(wc: &WChan) -> bool {
        wc.up.steady()
            && !wc.up.out_batch.is_empty()
            && wc
                .up
                .batch_since
                .map(|t| t.elapsed() < wc.up.batch_wait)
                .unwrap_or(false)
    }

    /// Cheap dirty check so the hot path does not rebuild the
    /// registration set on every packet batch / tick.
    fn needs_sync(&self, source_id: &str) -> bool {
        let Some(wc) = self.channels.get(source_id) else {
            return false;
        };
        if Self::should_mask(wc) != wc.masked {
            return true;
        }
        let mut desired_count = 1 + wc.clients.len();
        if let Some(f) = wc.up.fcc.as_ref() {
            if f.sock.is_some() {
                desired_count += 1;
            }
            if f.media_sock.is_some() {
                desired_count += 1;
            }
        }
        if wc.up.fec_sock.is_some() {
            desired_count += 1;
        }
        if wc.registered.len() != desired_count {
            return true;
        }
        for c in wc.clients.values() {
            match wc.registered.get(&c.stream.as_raw_fd()) {
                Some((_, ev)) => {
                    let want_out = ev & libc::EPOLLOUT as u32 != 0;
                    if want_out != c.want_write {
                        return true;
                    }
                }
                None => return true,
            }
        }
        false
    }

    fn maybe_sync(&mut self, source_id: &str) {
        if self.needs_sync(source_id) {
            self.sync_registrations(source_id);
        }
    }

    fn sync_registrations(&mut self, source_id: &str) {
        // Desired (fd, kind, events) set.
        let mut desired: Vec<(i32, FdKind, u32)> = Vec::new();
        if let Some(wc) = self.channels.get(source_id) {
            let masked = Self::should_mask(wc);
            let media_events = if masked { 0 } else { libc::EPOLLIN as u32 };
            desired.push((wc.up.mcast_sock.as_raw_fd(), FdKind::Mcast, media_events));
            if let Some(f) = wc.up.fcc.as_ref() {
                if let Some(s) = f.sock.as_ref() {
                    // Telecom FCC carries media on the signalling
                    // socket; mask it too during steady unicast or
                    // epoll wakes per packet. A sync notification
                    // delayed by one batch window (<=32ms) is fine.
                    desired.push((s.as_raw_fd(), FdKind::Fcc, media_events));
                }
                if let Some(s) = f.media_sock.as_ref() {
                    desired.push((s.as_raw_fd(), FdKind::FccMedia, media_events));
                }
            }
            if let Some(s) = wc.up.fec_sock.as_ref() {
                desired.push((s.as_raw_fd(), FdKind::Fec, libc::EPOLLIN as u32));
            }
            for (id, c) in wc.clients.iter() {
                let mut ev = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
                if c.want_write {
                    ev |= libc::EPOLLOUT as u32;
                }
                desired.push((c.stream.as_raw_fd(), FdKind::Client(*id), ev));
            }
        }
        let wc = match self.channels.get_mut(source_id) {
            Some(w) => w,
            None => return,
        };
        wc.masked = Self::should_mask(wc);
        // Remove stale.
        let desired_fds: std::collections::HashSet<i32> =
            desired.iter().map(|d| d.0).collect();
        let stale: Vec<i32> = wc
            .registered
            .keys()
            .filter(|fd| !desired_fds.contains(fd))
            .copied()
            .collect();
        for fd in stale {
            if let Some((token, _)) = wc.registered.remove(&fd) {
                epoll_ctl(self.epfd, libc::EPOLL_CTL_DEL, fd, 0, token);
                self.tokens.remove(&token);
            }
        }
        for (fd, kind, events) in desired {
            match wc.registered.get(&fd).copied() {
                Some((token, old_events)) => {
                    if old_events != events {
                        epoll_ctl(self.epfd, libc::EPOLL_CTL_MOD, fd, events, token);
                        wc.registered.insert(fd, (token, events));
                    }
                    self.tokens.insert(token, (source_id.to_string(), kind));
                }
                None => {
                    let token = self.next_token;
                    self.next_token += 1;
                    epoll_ctl(self.epfd, libc::EPOLL_CTL_ADD, fd, events, token);
                    wc.registered.insert(fd, (token, events));
                    self.tokens.insert(token, (source_id.to_string(), kind));
                }
            }
        }
    }

    fn close_client(&mut self, source_id: &str, client_id: u64) {
        let removed = match self.channels.get_mut(source_id) {
            Some(wc) => wc.clients.remove(&client_id).map(|c| (c, wc.channel.clone())),
            None => None,
        };
        if let Some((c, channel)) = removed {
            registry_remove(&c.client_id);
            log(&format!(
                "client {} disconnected from {} after {} bytes (dropped_slow={})",
                c.peer,
                channel.label,
                c.sent.saturating_sub(c.header_len),
                c.dropped
            ));
            channel.subs_count.fetch_sub(1, Ordering::Relaxed);
            self.total_clients.fetch_sub(1, Ordering::Relaxed);
        }
        self.sync_registrations(source_id);
    }

    /// Try to write queued batches; returns false if client is dead.
    fn write_client(c: &mut WClient) -> bool {
        loop {
            if c.queue.is_empty() {
                c.want_write = false;
                return !c.close_after_write;
            }
            let mut iovs = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; 16];
            let mut n_iov = 0;
            for (i, b) in c.queue.iter().take(16).enumerate() {
                let skip = if i == 0 { c.offset } else { 0 };
                iovs[i].iov_base = unsafe { b.as_ptr().add(skip) } as *mut libc::c_void;
                iovs[i].iov_len = b.len() - skip;
                n_iov += 1;
            }
            let rc = unsafe {
                libc::writev(
                    c.stream.as_raw_fd(),
                    iovs.as_ptr(),
                    n_iov as i32,
                )
            };
            if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    c.want_write = true;
                    return true;
                }
                return false;
            }
            if rc == 0 {
                c.want_write = true;
                return true;
            }
            let mut n = rc as usize;
            c.sent += n as u64;
            while n > 0 {
                let front_len = c.queue.front().map(|b| b.len() - c.offset).unwrap_or(0);
                if n >= front_len {
                    n -= front_len;
                    c.queue.pop_front();
                    c.offset = 0;
                } else {
                    c.offset += n;
                    n = 0;
                }
            }
        }
    }

    fn distribute(&mut self, source_id: &str) {
        let batches: Vec<Arc<Vec<u8>>> = match self.channels.get_mut(source_id) {
            Some(wc) => std::mem::take(&mut wc.up.flushed),
            None => return,
        };
        if batches.is_empty() {
            return;
        }
        let headers = self.headers();
        let mut dead: Vec<u64> = Vec::new();
        if let Some(wc) = self.channels.get_mut(source_id) {
            for batch in &batches {
                wc.channel.broadcast_batch(batch);
                let mut epoll_sent = 0u64;
                for (_id, c) in wc.clients.iter_mut() {
                    if c.awaiting_first.is_some() {
                        c.awaiting_first = None;
                        c.queue.push_back(headers.clone());
                    }
                    if c.queue.len() >= 64 {
                        c.dropped += 1;
                        wc.channel
                            .stats
                            .dropped_slow
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        c.queue.push_back(batch.clone());
                        epoll_sent += 1;
                    }
                }
                if epoll_sent > 0 {
                    wc.channel
                        .stats
                        .bytes_out
                        .fetch_add(batch.len() as u64 * epoll_sent, Ordering::Relaxed);
                }
            }
            for (id, c) in wc.clients.iter_mut() {
                if !c.queue.is_empty() && !Self::write_client(c) {
                    dead.push(*id);
                }
            }
        }
        for id in dead {
            self.close_client(source_id, id);
        }
        // Reclaim batch buffers whose clones are all released
        // (mpsc subscribers may still hold some; those just drop).
        if let Some(wc) = self.channels.get_mut(source_id) {
            for batch in batches {
                if let Ok(mut v) = Arc::try_unwrap(batch) {
                    if v.capacity() >= 16 * 1024 && wc.up.spare_batch.is_none() {
                        v.clear();
                        wc.up.spare_batch = Some(v);
                    }
                }
            }
        }
        self.maybe_sync(source_id);
    }

    fn teardown_channel(&mut self, source_id: &str, why: Option<String>) {
        if let Some(mut wc) = self.channels.remove(source_id) {
            for (fd, (token, _)) in wc.registered.drain() {
                epoll_ctl(self.epfd, libc::EPOLL_CTL_DEL, fd, 0, token);
                self.tokens.remove(&token);
            }
            wc.up.leave_multicast();
            if let Some(f) = wc.up.fcc.as_ref() {
                if !f.term_sent && f.sock.is_some() {
                    let term = f.termination(0, wc.channel.key.group);
                    let _ = f.send_triple(&term, f.server);
                }
            }
            let channel = wc.channel.clone();
            // Close any remaining clients (error teardown).
            let client_ids: Vec<u64> = wc.clients.keys().copied().collect();
            for id in client_ids {
                if let Some(c) = wc.clients.remove(&id) {
                    registry_remove(&c.client_id);
                    log(&format!(
                        "client {} disconnected from {} after {} bytes (dropped_slow={})",
                        c.peer,
                        channel.label,
                        c.sent.saturating_sub(c.header_len),
                        c.dropped
                    ));
                    channel.subs_count.fetch_sub(1, Ordering::Relaxed);
                    self.total_clients.fetch_sub(1, Ordering::Relaxed);
                }
            }
            match why {
                Some(e) => log(&format!("channel {} ended: {e}", channel.label)),
                None => log(&format!("channel {} ended (no clients)", channel.label)),
            }
            channel.alive.store(false, Ordering::Relaxed);
            let n_subs = {
                let mut subs = channel.subs.lock().unwrap();
                let n = subs.len();
                subs.clear();
                n
            };
            if n_subs > 0 {
                channel.subs_count.fetch_sub(n_subs, Ordering::Relaxed);
                self.total_clients.fetch_sub(n_subs, Ordering::Relaxed);
            }
        }
    }

    /// (batch_limit, batch_wait) for this worker's current load.
    fn batch_profile(&self) -> (usize, Duration) {
        let chans = self.channels.len();
        let clients: usize = self.channels.values().map(|c| c.clients.len()).sum();
        if chans <= 1 && clients <= 2 {
            // 16KB/8ms measured worse on CPU (flush frequency);
            // 32KB/16ms halves steady-state latency vs C profile.
            (32 * 1024, Duration::from_millis(16))
        } else if chans <= 4 && clients <= 8 {
            (48 * 1024, Duration::from_millis(24))
        } else {
            (64 * 1024, Duration::from_millis(32))
        }
    }

    fn tick_all(&mut self) {
        // Refresh status registry ~2x/s.
        if self.last_registry.elapsed() >= Duration::from_millis(500) {
            self.last_registry = Instant::now();
            for wc in self.channels.values() {
                let state = state_code(&wc.channel.stats.fcc_state.lock().unwrap());
                for c in wc.clients.values() {
                    let queue_bytes: u64 =
                        c.queue.iter().map(|b| b.len() as u64).sum::<u64>()
                            .saturating_sub(c.offset as u64);
                    registry_upsert(ClientInfo {
                        client_id: c.client_id.clone(),
                        worker_idx: self.idx,
                        peer: c.peer.clone(),
                        service_url: c.service_url.clone(),
                        state: if c.awaiting_first.is_some() { 0 } else { state },
                        started: c.started,
                        bytes_sent: c.sent.saturating_sub(c.header_len),
                        bandwidth: 0,
                        queue_bytes,
                        queue_limit_bytes: 64 * 64 * 1024,
                        queue_highwater: c.queue_highwater.max(queue_bytes),
                        dropped_bytes: c.dropped,
                        slow: c.dropped > 0,
                        last_bytes: 0,
                        last_sample: Instant::now(),
                    });
                }
            }
        }
        let ids: Vec<String> = self.channels.keys().cloned().collect();
        for source_id in ids {
            // Timers + flush.
            let mut err: Option<String> = None;
            let (bl, bw) = self.batch_profile();
            if let Some(wc) = self.channels.get_mut(&source_id) {
                wc.up.batch_limit = bl;
                wc.up.batch_wait = bw;
                if wc.up.last_tick.elapsed() >= Duration::from_millis(10) {
                    wc.up.last_tick = Instant::now();
                    if let Err(e) = wc.up.tick() {
                        err = Some(e);
                    }
                }
                let startup = wc.clients.values().any(|c| c.awaiting_first.is_some());
                wc.up.maybe_flush_forced(startup);
            }
            if let Some(e) = err {
                self.distribute(&source_id);
                self.teardown_channel(&source_id, Some(e));
                continue;
            }
            self.distribute(&source_id);
            // Awaiting-first deadlines -> 503.
            let mut dead: Vec<u64> = Vec::new();
            if let Some(wc) = self.channels.get_mut(&source_id) {
                for (id, c) in wc.clients.iter_mut() {
                    if let Some(since) = c.awaiting_first {
                        if since.elapsed() >= Duration::from_secs(5) {
                            c.awaiting_first = None;
                            let body = "no stream data (channel unavailable or FCC/multicast not flowing)\n";
                            c.queue.push_back(Arc::new(
                                format!(
                                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .into_bytes(),
                            ));
                            c.close_after_write = true;
                            if !Self::write_client(c) {
                                dead.push(*id);
                            }
                        }
                    }
                }
            }
            for id in dead {
                self.close_client(&source_id, id);
            }
            self.maybe_sync(&source_id);
            // Reap empty channels.
            let empty = self
                .channels
                .get(&source_id)
                .map(|wc| wc.clients.is_empty() && wc.channel.client_count() == 0)
                .unwrap_or(false);
            if empty {
                self.teardown_channel(&source_id, None);
            }
        }
    }

    fn on_udp(&mut self, source_id: &str, kind: FdKind) {
        let result = match self.channels.get_mut(source_id) {
            Some(wc) => drain_sockets(
                &mut wc.up,
                &mut self.batch,
                &mut self.buf,
                kind == FdKind::Mcast,
                kind == FdKind::Fcc,
                kind == FdKind::FccMedia,
                kind == FdKind::Fec,
            ),
            None => return,
        };
        if let Err(e) = result {
            self.distribute(source_id);
            self.teardown_channel(source_id, Some(e));
            return;
        }
        if let Some(wc) = self.channels.get_mut(source_id) {
            let startup = wc.clients.values().any(|c| c.awaiting_first.is_some());
            wc.up.maybe_flush_forced(startup);
        }
        self.distribute(source_id);
        self.maybe_sync(source_id);
    }

    fn on_client_event(&mut self, source_id: &str, client_id: u64, events: u32) {
        let mut dead = false;
        if events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0 {
            dead = true;
        } else {
            if let Some(wc) = self.channels.get_mut(source_id) {
                if let Some(c) = wc.clients.get_mut(&client_id) {
                    if events & libc::EPOLLOUT as u32 != 0 {
                        if !Self::write_client(c) {
                            dead = true;
                        }
                    }
                    if !dead && events & (libc::EPOLLIN | libc::EPOLLRDHUP) as u32 != 0 {
                        // Peek: 0 = peer closed.
                        let mut byte = [0u8; 1];
                        let n = unsafe {
                            libc::recv(
                                c.stream.as_raw_fd(),
                                byte.as_mut_ptr() as *mut libc::c_void,
                                1,
                                libc::MSG_PEEK | libc::MSG_DONTWAIT,
                            )
                        };
                        if n == 0 {
                            dead = true;
                        } else if n < 0 {
                            let e = std::io::Error::last_os_error();
                            if e.kind() != std::io::ErrorKind::WouldBlock
                                && e.raw_os_error() != Some(libc::EAGAIN)
                            {
                                dead = true;
                            }
                        }
                    }
                }
            }
        }
        if dead {
            self.close_client(source_id, client_id);
        } else {
            self.maybe_sync(source_id);
        }
    }

    fn run(&mut self) {
        epoll_ctl(
            self.epfd,
            libc::EPOLL_CTL_ADD,
            self.wake_fd,
            libc::EPOLLIN as u32,
            0,
        );
        let mut events: [libc::epoll_event; 64] = unsafe { std::mem::zeroed() };
        loop {
            let timeout = if self.channels.is_empty() { -1 } else { 10 };
            let rc = unsafe {
                libc::epoll_wait(self.epfd, events.as_mut_ptr(), 64, timeout)
            };
            if rc > 0 {
                for ev in events.iter().take(rc as usize) {
                    let token = ev.u64;
                    if token == 0 {
                        let mut v: u64 = 0;
                        unsafe {
                            libc::read(
                                self.wake_fd,
                                &mut v as *mut u64 as *mut libc::c_void,
                                8,
                            );
                        }
                        while let Ok(cmd) = self.rx.try_recv() {
                            self.handle_cmd(cmd);
                        }
                        continue;
                    }
                    let Some((source_id, kind)) = self.tokens.get(&token).cloned() else {
                        continue;
                    };
                    match kind {
                        FdKind::Client(id) => {
                            self.on_client_event(&source_id, id, ev.events)
                        }
                        _ => self.on_udp(&source_id, kind),
                    }
                }
            }
            if !self.channels.is_empty() {
                self.tick_all();
            }
        }
    }
}

fn run_worker(
    idx: usize,
    cfg: Arc<Config>,
    total_clients: Arc<AtomicUsize>,
    wake_fd: i32,
    rx: std::sync::mpsc::Receiver<WorkerCmd>,
) {
    let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epfd < 0 {
        log("epoll_create1 failed; worker exiting");
        return;
    }
    let cors = cfg.cors_allow_origin.as_deref().unwrap_or("*").to_string();
    let headers = Arc::new(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: video/mp2t\r\nCache-Control: no-cache\r\nAccess-Control-Allow-Origin: {cors}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    );
    let mut worker = Worker {
        idx,
        cfg,
        headers,
        total_clients,
        epfd,
        wake_fd,
        rx,
        channels: HashMap::new(),
        tokens: HashMap::new(),
        next_token: 1,
        next_client: 1,
        batch: RecvBatch::new(),
        buf: vec![0u8; 65536],
        last_registry: Instant::now(),
    };
    worker.run();
}


fn key_port(channel: &Channel) -> u16 {
    channel.key.port
}
