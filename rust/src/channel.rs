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
    tx: SyncSender<Arc<[u8]>>,
    dropped: Arc<AtomicU64>,
}

pub struct Channel {
    pub key: ChannelKey,
    subs: Mutex<Vec<Subscriber>>,
    pub stats: ChannelStats,
    pub alive: AtomicBool,
    pub started: Instant,
}

impl Channel {
    fn client_count(&self) -> usize {
        self.subs.lock().unwrap().len()
    }

    fn broadcast(&self, payload: &Arc<[u8]>) {
        let mut subs = self.subs.lock().unwrap();
        let mut dead: Vec<u64> = Vec::new();
        for sub in subs.iter() {
            match sub.tx.try_send(payload.clone()) {
                Ok(()) => {
                    self.stats
                        .bytes_out
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
                Err(TrySendError::Full(_)) => {
                    sub.dropped.fetch_add(1, Ordering::Relaxed);
                    self.stats.dropped_slow.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => dead.push(sub.id),
            }
        }
        if !dead.is_empty() {
            subs.retain(|s| !dead.contains(&s.id));
        }
    }
}

pub struct Subscription {
    pub channel: Arc<Channel>,
    pub rx: Receiver<Arc<[u8]>>,
    pub dropped: Arc<AtomicU64>,
    pub id: u64,
}

pub struct ChannelInfo {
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
    channels: Mutex<HashMap<ChannelKey, Weak<Channel>>>,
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

    /// Subscribe to a channel, creating (and starting) it if needed.
    /// `fcc_server` is only honored when the channel is first created;
    /// later joiners share the existing upstream, same as the C version's
    /// same-source reuse.
    pub fn subscribe(
        &self,
        key: ChannelKey,
        fcc_server: Option<SocketAddrV4>,
    ) -> Result<Subscription, String> {
        if self.total_clients.load(Ordering::Relaxed) >= self.cfg.maxclients {
            return Err("too many clients".to_string());
        }
        let (tx, rx) = sync_channel::<Arc<[u8]>>(256);
        let dropped = Arc::new(AtomicU64::new(0));
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let sub = Subscriber {
            id,
            tx,
            dropped: dropped.clone(),
        };

        let mut map = self.channels.lock().unwrap();
        // Clean up dead entries opportunistically.
        map.retain(|_, w| w.upgrade().map(|c| c.alive.load(Ordering::Relaxed)).unwrap_or(false));
        if let Some(channel) = map.get(&key).and_then(|w| w.upgrade()) {
            if channel.alive.load(Ordering::Relaxed) {
                channel.subs.lock().unwrap().push(sub);
                self.total_clients.fetch_add(1, Ordering::Relaxed);
                return Ok(Subscription {
                    channel,
                    rx,
                    dropped,
                    id,
                });
            }
        }
        let channel = Arc::new(Channel {
            key,
            subs: Mutex::new(vec![sub]),
            stats: ChannelStats {
                fcc_state: Mutex::new(
                    if fcc_server.is_some() { "init" } else { "none" }.to_string(),
                ),
                ..Default::default()
            },
            alive: AtomicBool::new(true),
            started: Instant::now(),
        });
        map.insert(key, Arc::downgrade(&channel));
        drop(map);
        self.total_clients.fetch_add(1, Ordering::Relaxed);

        let cfg = self.cfg.clone();
        let ch = channel.clone();
        std::thread::Builder::new()
            .name(format!("chan-{}:{}", key.group, key.port))
            // musl's default thread stack (128 KiB) is too small for the
            // channel loop under burst load; it overflowed in the field.
            .stack_size(4 * 1024 * 1024)
            .spawn(move || run_channel(ch, cfg, fcc_server))
            .map_err(|e| format!("spawn channel thread: {e}"))?;

        Ok(Subscription {
            channel,
            rx,
            dropped,
            id,
        })
    }

    pub fn unsubscribe(&self, sub: &Subscription) {
        sub.channel
            .subs
            .lock()
            .unwrap()
            .retain(|s| s.id != sub.id);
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
        out.sort_by_key(|c| (c.group, c.port));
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

fn poll_readable(fds: &[i32], timeout_ms: i32) -> Vec<bool> {
    let mut pfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    if rc <= 0 {
        return vec![false; fds.len()];
    }
    pfds.iter().map(|p| p.revents & libc::POLLIN != 0).collect()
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
    sock: Option<UdpSocket>,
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
    pending_mcast: Vec<(Option<u16>, Arc<[u8]>)>,
}

impl FccSession {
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

    fn broadcast_payloads(&self, payloads: Vec<Arc<[u8]>>) {
        for p in payloads {
            self.channel.broadcast(&p);
        }
    }

    fn feed_reorder(&mut self, seq: Option<u16>, payload: Arc<[u8]>) {
        match seq {
            Some(s) => {
                let out = self.reorder.push(s, payload);
                self.channel
                    .stats
                    .dropped_late
                    .store(self.reorder.dropped_late, Ordering::Relaxed);
                self.broadcast_payloads(out);
            }
            None => self.channel.broadcast(&payload),
        }
    }

    /// A media packet (already RTP-stripped) from the FCC unicast burst.
    fn on_unicast_media(&mut self, seq: Option<u16>, payload: Arc<[u8]>) {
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
    fn on_mcast_media(&mut self, seq: Option<u16>, payload: Arc<[u8]>) {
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
                let term = fcc::build_termination(s.wrapping_add(2), self.channel.key.group);
                let server = f.server;
                if let Err(e) = f.send_triple(&term, server) {
                    log(&format!("FCC termination send failed: {e}"));
                }
                f.term_sent = true;
                f.term_sent_time = Instant::now();
            }
        }
        f.pending_mcast.push((seq, payload));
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
        let rest = self.reorder.drain_all();
        self.broadcast_payloads(rest);
        let pending = match self.fcc.as_mut() {
            Some(f) => {
                f.state = FccState::Done;
                f.sock = None; // release the FCC port
                std::mem::take(&mut f.pending_mcast)
            }
            None => Vec::new(),
        };
        for (seq, payload) in pending {
            self.feed_reorder(seq, payload);
        }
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
                let term = fcc::build_termination(0, self.channel.key.group);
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

    fn on_fcc_packet(&mut self, buf: &[u8], src: SocketAddr) -> Result<(), String> {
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

    fn stats_add(&self, n: usize) {
        self.channel.stats.packets_in.fetch_add(1, Ordering::Relaxed);
        self.channel
            .stats
            .bytes_in
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Periodic timers. Returns Err to terminate the channel.
    fn tick(&mut self) -> Result<(), String> {
        // Reorder gap timeout.
        let out = self.reorder.poll_timeout();
        self.broadcast_payloads(out);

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
fn strip_media(buf: &[u8]) -> Option<(Option<u16>, Arc<[u8]>)> {
    if let Some(hdr) = rtp::parse_rtp(buf) {
        let p = rtp::payload(buf, &hdr);
        if !p.is_empty() {
            return Some((Some(hdr.sequence), Arc::from(p)));
        }
        return None;
    }
    if rtp::looks_like_ts(buf) {
        return Some((None, Arc::from(buf)));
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
        sock: Some(std_sock),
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

fn run_channel(channel: Arc<Channel>, cfg: Arc<Config>, fcc_server: Option<SocketAddrV4>) {
    let key = channel.key;
    let result = run_channel_inner(&channel, &cfg, fcc_server);
    if let Err(e) = result {
        log(&format!("channel {}:{} ended: {e}", key.group, key.port));
    } else {
        log(&format!("channel {}:{} ended (no clients)", key.group, key.port));
    }
    channel.alive.store(false, Ordering::Relaxed);
    // Dropping all senders closes client queues so writers exit.
    channel.subs.lock().unwrap().clear();
}

fn run_channel_inner(
    channel: &Arc<Channel>,
    cfg: &Arc<Config>,
    fcc_server: Option<SocketAddrV4>,
) -> Result<(), String> {
    // Multicast socket: bound to the group port, joined later if FCC.
    let mcast = make_udp_socket(cfg.udp_rcvbuf_size).map_err(|e| e.to_string())?;
    if let Some(name) = cfg.multicast_interface() {
        bind_to_device(&mcast, name);
    }
    mcast
        .bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, key_port(channel))).into())
        .map_err(|e| format!("bind multicast socket port {}: {e}", channel.key.port))?;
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
    };

    match fcc_server {
        Some(server) => match create_fcc_session(cfg, channel.key, server) {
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
    loop {
        if channel.client_count() == 0 {
            break;
        }
        let mcast_fd = up.mcast_sock.as_raw_fd();
        let fcc_fd = up
            .fcc
            .as_ref()
            .and_then(|f| f.sock.as_ref().map(|s| s.as_raw_fd()));
        let fds: Vec<i32> = match fcc_fd {
            Some(fd) => vec![mcast_fd, fd],
            None => vec![mcast_fd],
        };
        let ready = poll_readable(&fds, 20);

        if ready[0] && up.joined {
            // Drain multicast socket.
            for _ in 0..512 {
                match up.mcast_sock.recv_from(&mut buf) {
                    Ok((n, _src)) => {
                        if let Some((seq, payload)) = strip_media(&buf[..n]) {
                            up.stats_add(n);
                            up.on_mcast_media(seq, payload);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        log(&format!("multicast recv error: {e}"));
                        break;
                    }
                }
            }
        }
        if fcc_fd.is_some() && ready.get(1).copied().unwrap_or(false) {
            for _ in 0..512 {
                let recv = match up.fcc.as_ref().and_then(|f| f.sock.as_ref()) {
                    Some(s) => s.recv_from(&mut buf),
                    None => break,
                };
                match recv {
                    Ok((n, src)) => {
                        let pkt = buf[..n].to_vec();
                        up.on_fcc_packet(&pkt, src)?;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        log(&format!("FCC recv error: {e}"));
                        break;
                    }
                }
            }
        }
        up.tick()?;
    }
    up.leave_multicast();
    // Best-effort forced termination so the server stops bursting.
    if let Some(f) = up.fcc.as_ref() {
        if !f.term_sent && f.sock.is_some() {
            let term = fcc::build_termination(0, channel.key.group);
            let _ = f.send_triple(&term, f.server);
        }
    }
    Ok(())
}

fn key_port(channel: &Channel) -> u16 {
    channel.key.port
}
