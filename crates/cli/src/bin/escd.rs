use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use clap::Parser;
use escape_cli::acl::Acl;
use escape_cli::tun::TunDevice;
use escape_core::{Endpoint, ServerAction, ServerMux};
use escape_proto::dns::{
    CLASS_IN, Edns, Message, Name, RCODE_NOERROR, RCODE_NXDOMAIN, Record, TYPE_A, TYPE_AAAA,
    TYPE_NS, TYPE_SOA, encode_response_full,
};
use escape_proto::frame::{FrameKind, decode_frame};
use escape_proto::mode::{MAX_UDP_PAYLOAD, Transport, WireMode};
use escape_proto::mux::{
    Address, FIN_READ, FIN_WRITE, REPLY_CONNECTION_REFUSED, REPLY_GENERAL_FAILURE,
    REPLY_HOST_UNREACHABLE, REPLY_NOT_ALLOWED,
};
use escape_proto::raw;
use escape_proto::reliable::CHANNEL_MUX;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{Instant as TokioInstant, timeout};
use tracing::{info, warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TCP_CONNS: usize = 256;
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Parser, Debug)]
#[command(name = "escd", about = "Escape tunnel server", version = escape_cli::VERSION)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:53")]
    listen: SocketAddr,
    #[arg(
        long,
        value_name = "HOST:PORT",
        help = "bind UDP here instead of --listen (e.g. fly-global-services:53)"
    )]
    udp_listen: Option<String>,
    #[arg(long, help = "tunnel domain, e.g. t.example.com")]
    domain: String,
    #[arg(
        long,
        env = "ESCD_PUBLIC_IP",
        value_delimiter = ',',
        value_name = "IP",
        help = "answer plain A/AAAA queries with this address (repeatable); autodetected if omitted"
    )]
    public_ip: Vec<IpAddr>,
    #[arg(
        long,
        help = "do not autodetect the public address for plain DNS answers"
    )]
    no_auto_ip: bool,
    #[arg(
        long,
        value_name = "NAME",
        help = "NS target advertised for the tunnel domain [default: ns.<domain>]"
    )]
    ns_name: Option<String>,
    #[arg(long)]
    tun: Option<String>,
    #[arg(long, default_value = "10.0.0.1")]
    tun_ip: String,
    #[arg(long, default_value = "10.0.0.2")]
    peer_ip: String,
    #[arg(long, default_value_t = 1400)]
    mtu: u16,
    #[arg(long)]
    no_config: bool,
    #[arg(long, help = "do not open a TUN device (testing)")]
    no_tun: bool,
    #[arg(long, help = "echo received packets back (testing)")]
    echo: bool,
    #[arg(long, default_value_t = 128)]
    window: usize,
    #[arg(
        long,
        help = "answer every UDP query immediately instead of holding idle queries for downstream data"
    )]
    no_lazy: bool,
    #[arg(long, value_name = "CIDR", help = "allow target CIDR (repeatable)")]
    socks_allow: Vec<String>,
    #[arg(long, value_name = "CIDR", help = "deny target CIDR (repeatable)")]
    socks_deny: Vec<String>,
    #[arg(long, help = "allow loopback/private/link-local SOCKS targets")]
    socks_allow_private: bool,
    #[arg(long, default_value_t = 256)]
    socks_max_streams: usize,
    #[arg(long, default_value_t = 120)]
    socks_idle_secs: u64,
    #[arg(
        long,
        default_value_t = 120,
        help = "forget a tunnel session after this many seconds without queries"
    )]
    session_idle_secs: u64,
    #[arg(
        long,
        default_value_t = 1024,
        help = "most tunnel sessions kept; the least recently active is dropped first"
    )]
    max_sessions: usize,
    #[arg(
        long,
        env = "ESCD_KEY",
        hide_env_values = true,
        value_name = "KEY",
        help = "shared key for authentication and encryption"
    )]
    key: Option<String>,
}

#[derive(Debug)]
enum ServerToTask {
    Data(Vec<u8>),
    Window(u32),
    Fin(u8),
}

#[derive(Debug)]
enum OpenResult {
    Ok { address: Address, port: u16 },
    Err { reply: u8, reason: String },
}

#[derive(Debug)]
enum TaskEvent {
    OpenResult {
        key: (u32, u8),
        stream_id: u32,
        result: OpenResult,
    },
    Data {
        key: (u32, u8),
        stream_id: u32,
        data: Vec<u8>,
    },
    Fin {
        key: (u32, u8),
        stream_id: u32,
        flags: u8,
    },
    Consumed {
        key: (u32, u8),
        stream_id: u32,
        n: u32,
    },
    Reset {
        key: (u32, u8),
        stream_id: u32,
        reason: u8,
    },
    Closed {
        key: (u32, u8),
        stream_id: u32,
    },
}

struct OpenTask {
    key: (u32, u8),
    stream_id: u32,
    address: Address,
    port: u16,
    credit: u32,
    rx: mpsc::UnboundedReceiver<ServerToTask>,
}

struct SessionStreams {
    mux: ServerMux,
    tasks: HashMap<u32, mpsc::UnboundedSender<ServerToTask>>,
}

impl SessionStreams {
    fn new(max_streams: usize) -> Self {
        Self {
            mux: ServerMux::new(max_streams),
            tasks: HashMap::new(),
        }
    }
}

struct LazyQuery {
    peer: SocketAddr,
    query: escape_core::ServerQuery,
}

struct Outgoing {
    wire: Vec<u8>,
    peer: SocketAddr,
}

struct UdpOutcome {
    opens: Vec<OpenTask>,
    packets: Vec<Vec<u8>>,
    outgoing: Vec<Outgoing>,
}

struct TcpOutcome {
    opens: Vec<OpenTask>,
    packets: Vec<Vec<u8>>,
    reply: Option<Vec<u8>>,
}

impl TaskEvent {
    fn key(&self) -> (u32, u8) {
        match self {
            TaskEvent::OpenResult { key, .. }
            | TaskEvent::Data { key, .. }
            | TaskEvent::Fin { key, .. }
            | TaskEvent::Consumed { key, .. }
            | TaskEvent::Reset { key, .. }
            | TaskEvent::Closed { key, .. } => *key,
        }
    }
}

struct StateConfig {
    domain: Name,
    ns_name: Name,
    public_ips: Vec<IpAddr>,
    plain_enabled: bool,
    window: usize,
    max_streams: usize,
    key: Option<escape_proto::crypto::Key>,
    session_idle: Duration,
    max_sessions: usize,
    lazy_enabled: bool,
}

struct State {
    domain: Name,
    ns_name: Name,
    public_ips: Vec<IpAddr>,
    plain_enabled: bool,
    window: usize,
    sessions: HashMap<(u32, u8), Endpoint>,
    last_active: HashMap<(u32, u8), Instant>,
    streams: HashMap<(u32, u8), SessionStreams>,
    lazy: HashMap<(u32, u8), LazyQuery>,
    raw_peers: HashMap<(u32, u8), SocketAddr>,
    lazy_enabled: bool,
    max_streams: usize,
    key: Option<escape_proto::crypto::Key>,
    clock: Instant,
    session_idle: Duration,
    max_sessions: usize,
}

impl State {
    fn new(cfg: StateConfig) -> Self {
        Self {
            domain: cfg.domain,
            ns_name: cfg.ns_name,
            public_ips: cfg.public_ips,
            plain_enabled: cfg.plain_enabled,
            window: cfg.window,
            sessions: HashMap::new(),
            last_active: HashMap::new(),
            streams: HashMap::new(),
            lazy: HashMap::new(),
            raw_peers: HashMap::new(),
            lazy_enabled: cfg.lazy_enabled,
            max_streams: cfg.max_streams.max(1),
            key: cfg.key,
            clock: Instant::now(),
            session_idle: cfg.session_idle,
            max_sessions: cfg.max_sessions.max(1),
        }
    }

    fn set_public_ips(&mut self, ips: Vec<IpAddr>) {
        if !ips.is_empty() {
            self.public_ips = ips;
            self.plain_enabled = true;
        }
    }

    fn now(&self) -> f64 {
        self.clock.elapsed().as_secs_f64()
    }

    fn plain_reply(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if !self.plain_enabled {
            return None;
        }
        let msg = Message::parse(wire).ok()?;
        let q = msg.questions.first()?;
        if q.qclass != CLASS_IN {
            return None;
        }
        let at_apex = q.name.eq_ignore_ascii_case(&self.domain);
        let at_ns = q.name.eq_ignore_ascii_case(&self.ns_name);
        if !at_ns && !q.name.ends_with(&self.domain) {
            return None;
        }

        let mut answers = Vec::new();
        let mut authority = Vec::new();
        let mut rcode = RCODE_NOERROR;
        if at_apex || at_ns {
            match q.qtype {
                TYPE_A => {
                    for ip in &self.public_ips {
                        if let IpAddr::V4(v4) = ip {
                            answers.push(Record::new(
                                q.name.clone(),
                                TYPE_A,
                                60,
                                v4.octets().to_vec(),
                            ));
                        }
                    }
                }
                TYPE_AAAA => {
                    for ip in &self.public_ips {
                        if let IpAddr::V6(v6) = ip {
                            answers.push(Record::new(
                                q.name.clone(),
                                TYPE_AAAA,
                                60,
                                v6.octets().to_vec(),
                            ));
                        }
                    }
                }
                TYPE_NS if at_apex => {
                    let mut rdata = Vec::new();
                    self.ns_name.encode(&mut rdata);
                    answers.push(Record::new(q.name.clone(), TYPE_NS, 300, rdata));
                }
                TYPE_SOA if at_apex => answers.push(soa_record(&self.domain, &self.ns_name)),
                _ => {}
            }
            if answers.is_empty() {
                authority.push(soa_record(&self.domain, &self.ns_name));
            }
        } else {
            rcode = RCODE_NXDOMAIN;
            authority.push(soa_record(&self.domain, &self.ns_name));
        }

        let edns = msg
            .opt_udp_payload()
            .map(|p| Edns::new(p.clamp(512, MAX_UDP_PAYLOAD)));
        Some(encode_response_full(
            msg.id,
            &msg.questions,
            answers,
            authority,
            edns.as_ref(),
            true,
            rcode,
        ))
    }

    fn evict(&mut self, key: (u32, u8)) {
        self.sessions.remove(&key);
        self.last_active.remove(&key);
        self.streams.remove(&key);
        self.lazy.remove(&key);
        self.raw_peers.remove(&key);
    }

    fn evict_idle(&mut self, now: Instant) -> usize {
        let idle: Vec<_> = self
            .last_active
            .iter()
            .filter(|(_, t)| now.saturating_duration_since(**t) > self.session_idle)
            .map(|(k, _)| *k)
            .collect();
        for key in &idle {
            self.evict(*key);
        }
        idle.len()
    }

    fn eviction_candidate(&self) -> Option<(u32, u8)> {
        if self.key.is_some() {
            let unauth = self
                .last_active
                .iter()
                .filter(|(k, _)| {
                    self.sessions
                        .get(*k)
                        .is_some_and(|ep| !ep.is_authenticated())
                })
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| *k);
            if unauth.is_some() {
                return unauth;
            }
        }
        self.last_active
            .iter()
            .min_by_key(|(_, t)| **t)
            .map(|(k, _)| *k)
    }

    fn endpoint(&mut self, session: [u8; 4], kind: u8) -> Option<&mut Endpoint> {
        let key = (u32::from_be_bytes(session), kind);
        if !self.sessions.contains_key(&key) {
            if self.sessions.len() >= self.max_sessions {
                if let Some(oldest) = self.eviction_candidate() {
                    self.evict(oldest);
                }
            }
            let mut ep =
                Endpoint::server(self.domain.clone(), session, WireMode::fallback()).ok()?;
            ep.set_max_cwnd(self.window);
            ep.set_key(self.key.clone());
            ep.auto_mode = false;
            ep.next_caps_probe = f64::INFINITY;
            if kind == 2 {
                ep.set_raw_mode(raw::SEG_SIZE);
            }
            self.sessions.insert(key, ep);
        }
        self.last_active.insert(key, Instant::now());
        self.sessions.get_mut(&key)
    }

    fn downstream(&mut self, packet: &[u8]) -> Vec<Outgoing> {
        let key = if self.key.is_some() {
            self.last_active
                .iter()
                .filter(|(k, _)| {
                    self.sessions
                        .get(*k)
                        .is_some_and(|ep| ep.is_authenticated())
                })
                .max_by_key(|(_, t)| **t)
                .map(|(k, _)| *k)
        } else {
            self.last_active
                .iter()
                .filter(|(k, _)| self.sessions.get(*k).is_some_and(|ep| ep.tunnel_used()))
                .max_by_key(|(_, t)| **t)
                .or_else(|| self.last_active.iter().max_by_key(|(_, t)| **t))
                .map(|(k, _)| *k)
        };
        if let Some(key) = key {
            if let Some(ep) = self.sessions.get_mut(&key) {
                let _ = ep.queue_packet(packet);
            }
            return self.flush_session(key);
        }
        Vec::new()
    }

    fn hold_lazy(&mut self, key: (u32, u8), peer: SocketAddr, query: escape_core::ServerQuery) {
        if self.lazy_enabled && key.1 == 0 {
            self.lazy.insert(key, LazyQuery { peer, query });
        }
    }

    fn respond_and_hold(
        &mut self,
        key: (u32, u8),
        peer: SocketAddr,
        query: escape_core::ServerQuery,
    ) -> Vec<Outgoing> {
        if key.1 != 0 {
            return Vec::new();
        }
        let prev = self.lazy.remove(&key);
        let now = self.now();
        let mut out = Vec::new();
        if let Some(old) = prev {
            if let Some(ep) = self.sessions.get_mut(&key) {
                if let Ok(reply) = ep.server_respond(&old.query, now) {
                    out.push(Outgoing {
                        wire: reply.wire,
                        peer: old.peer,
                    });
                }
            }
        }
        let reply = match self.sessions.get_mut(&key) {
            Some(ep) => match ep.server_respond(&query, now) {
                Ok(reply) => Some(reply),
                Err(e) => {
                    warn!("response: {e}");
                    None
                }
            },
            None => None,
        };
        match reply {
            Some(reply) if reply.deferred && query.caps.is_none() && self.lazy_enabled => {
                self.hold_lazy(key, peer, query);
            }
            Some(reply) => out.push(Outgoing {
                wire: reply.wire,
                peer,
            }),
            None => {}
        }
        out
    }

    fn flush_lazy(&mut self, key: (u32, u8)) -> Option<Outgoing> {
        if !self.lazy_enabled || key.1 != 0 {
            return None;
        }
        let held = self.lazy.remove(&key)?;
        let peer = held.peer;
        let now = self.now();
        let reply = match self.sessions.get_mut(&key) {
            Some(ep) => match ep.server_respond(&held.query, now) {
                Ok(reply) => Some(reply),
                Err(e) => {
                    warn!("lazy response: {e}");
                    None
                }
            },
            None => None,
        };
        match reply {
            Some(reply) if !reply.deferred => Some(Outgoing {
                wire: reply.wire,
                peer,
            }),
            _ => {
                self.lazy.insert(key, held);
                None
            }
        }
    }

    fn flush_raw(&mut self, key: (u32, u8)) -> Vec<Outgoing> {
        if key.1 != 2 {
            return Vec::new();
        }
        let Some(&peer) = self.raw_peers.get(&key) else {
            return Vec::new();
        };
        let now = self.now();
        let Some(ep) = self.sessions.get_mut(&key) else {
            return Vec::new();
        };
        if !ep.has_work(now) {
            return Vec::new();
        }
        let session = ep.session;
        ep.poll_raw_if_needed(now, 16)
            .into_iter()
            .map(|frame| Outgoing {
                wire: raw::encode(&session, &frame),
                peer,
            })
            .collect()
    }

    fn flush_session(&mut self, key: (u32, u8)) -> Vec<Outgoing> {
        match key.1 {
            0 => self.flush_lazy(key).into_iter().collect(),
            2 => self.flush_raw(key),
            _ => Vec::new(),
        }
    }

    fn handle_raw_packet(
        &mut self,
        session: [u8; 4],
        frame: &[u8],
        peer: SocketAddr,
        echo: bool,
    ) -> UdpOutcome {
        let key = session_key(session, 2);
        let is_ping = decode_frame(frame).is_ok_and(|f| f.kind == FrameKind::Ping);
        let now = self.now();
        let Some(ep) = self.endpoint(session, 2) else {
            return UdpOutcome {
                opens: Vec::new(),
                packets: Vec::new(),
                outgoing: Vec::new(),
            };
        };
        let records = ep.on_raw_frame(frame, now).unwrap_or_default();
        self.raw_peers.insert(key, peer);
        let opens = self.handle_incoming(key, records.mux);
        let mut packets = Vec::new();
        if echo {
            if let Some(ep) = self.sessions.get_mut(&key) {
                for pkt in &records.packets {
                    let _ = ep.queue_packet(pkt);
                }
            }
        } else {
            packets = records.packets;
        }
        let mut outgoing = self.flush_raw(key);
        if outgoing.is_empty() && is_ping {
            if let Some(ep) = self.sessions.get(&key) {
                let ctrl = ep.tunnel.control_frame(now);
                outgoing.push(Outgoing {
                    wire: raw::encode(&session, &ctrl),
                    peer,
                });
            }
        }
        UdpOutcome {
            opens,
            packets,
            outgoing,
        }
    }

    fn handle_udp_dns(
        &mut self,
        wire: &[u8],
        session: [u8; 4],
        peer: SocketAddr,
        echo: bool,
    ) -> Result<UdpOutcome, escape_core::CoreError> {
        let key = session_key(session, 0);
        let now = self.now();
        let mut query = {
            let Some(ep) = self.endpoint(session, 0) else {
                return Ok(UdpOutcome {
                    opens: Vec::new(),
                    packets: Vec::new(),
                    outgoing: Vec::new(),
                });
            };
            ep.server_process(wire, now, Transport::Udp)?
        };
        let in_packets = std::mem::take(&mut query.packets);
        let mux = std::mem::take(&mut query.mux);
        let opens = self.handle_incoming(key, mux);
        let mut packets = Vec::new();
        if echo {
            if let Some(ep) = self.sessions.get_mut(&key) {
                for pkt in &in_packets {
                    let _ = ep.queue_packet(pkt);
                }
            }
        } else {
            packets = in_packets;
        }
        let outgoing = self.respond_and_hold(key, peer, query);
        Ok(UdpOutcome {
            opens,
            packets,
            outgoing,
        })
    }

    fn handle_tcp_dns(
        &mut self,
        wire: &[u8],
        session: [u8; 4],
        echo: bool,
    ) -> Result<TcpOutcome, escape_core::CoreError> {
        let key = session_key(session, 1);
        let now = self.now();
        let mut query = {
            let Some(ep) = self.endpoint(session, 1) else {
                return Ok(TcpOutcome {
                    opens: Vec::new(),
                    packets: Vec::new(),
                    reply: None,
                });
            };
            ep.server_process(wire, now, Transport::Tcp)?
        };
        let in_packets = std::mem::take(&mut query.packets);
        let mux = std::mem::take(&mut query.mux);
        let opens = self.handle_incoming(key, mux);
        let reply = {
            let Some(ep) = self.sessions.get_mut(&key) else {
                return Ok(TcpOutcome {
                    opens,
                    packets: Vec::new(),
                    reply: None,
                });
            };
            ep.server_respond(&query, now)?
        };
        let mut packets = Vec::new();
        if echo {
            if let Some(ep) = self.sessions.get_mut(&key) {
                for pkt in &in_packets {
                    let _ = ep.queue_packet(pkt);
                }
            }
        } else {
            packets = in_packets;
        }
        Ok(TcpOutcome {
            opens,
            packets,
            reply: Some(reply.wire),
        })
    }

    fn queue_mux(&mut self, key: (u32, u8), frames: Vec<Vec<u8>>) {
        if frames.is_empty() {
            return;
        }
        if let Some(ep) = self.sessions.get_mut(&key) {
            for frame in frames {
                let _ = ep.queue_record(CHANNEL_MUX, &frame);
            }
        }
    }

    fn handle_incoming(&mut self, key: (u32, u8), records: Vec<Vec<u8>>) -> Vec<OpenTask> {
        if records.is_empty() {
            return Vec::new();
        }
        let max = self.max_streams;
        let mut out_frames = Vec::new();
        let mut opens = Vec::new();
        {
            let session = self
                .streams
                .entry(key)
                .or_insert_with(|| SessionStreams::new(max));
            for record in records {
                let (actions, frames) = match session.mux.on_frame(&record) {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("mux frame: {e}");
                        continue;
                    }
                };
                out_frames.extend(frames);
                for action in actions {
                    match action {
                        ServerAction::Open {
                            stream_id,
                            address,
                            port,
                            credit,
                        } => {
                            let (tx, rx) = mpsc::unbounded_channel();
                            session.tasks.insert(stream_id, tx);
                            opens.push(OpenTask {
                                key,
                                stream_id,
                                address,
                                port,
                                credit,
                                rx,
                            });
                        }
                        ServerAction::Data { stream_id, data } => {
                            if let Some(tx) = session.tasks.get(&stream_id) {
                                let _ = tx.send(ServerToTask::Data(data));
                            }
                        }
                        ServerAction::Window { stream_id, credit } => {
                            if let Some(tx) = session.tasks.get(&stream_id) {
                                let _ = tx.send(ServerToTask::Window(credit));
                            }
                        }
                        ServerAction::Fin { stream_id, flags } => {
                            if let Some(tx) = session.tasks.get(&stream_id) {
                                let _ = tx.send(ServerToTask::Fin(flags));
                            }
                        }
                        ServerAction::Reset { stream_id, .. } => {
                            session.tasks.remove(&stream_id);
                        }
                    }
                }
            }
        }
        self.queue_mux(key, out_frames);
        opens
    }

    fn handle_task_event(&mut self, event: TaskEvent) -> Vec<Outgoing> {
        let event_key = event.key();
        match event {
            TaskEvent::OpenResult {
                key,
                stream_id,
                result,
            } => {
                let mut frames = Vec::new();
                if let Some(session) = self.streams.get_mut(&key) {
                    let frame = match result {
                        OpenResult::Ok { address, port } => {
                            session.mux.on_open_ok(stream_id, address, port)
                        }
                        OpenResult::Err { reply, reason } => {
                            session.tasks.remove(&stream_id);
                            session.mux.on_open_err(stream_id, reply, &reason)
                        }
                    };
                    if let Some(frame) = frame {
                        frames.push(frame);
                    }
                }
                self.queue_mux(key, frames);
            }
            TaskEvent::Data {
                key,
                stream_id,
                data,
            } => {
                let frames = self
                    .streams
                    .get_mut(&key)
                    .map(|s| s.mux.on_local_data(stream_id, data))
                    .unwrap_or_default();
                self.queue_mux(key, frames);
            }
            TaskEvent::Fin {
                key,
                stream_id,
                flags,
            } => {
                let frame = self
                    .streams
                    .get_mut(&key)
                    .and_then(|s| s.mux.on_local_fin(stream_id, flags));
                if let Some(frame) = frame {
                    self.queue_mux(key, vec![frame]);
                }
            }
            TaskEvent::Consumed { key, stream_id, n } => {
                let frame = self
                    .streams
                    .get_mut(&key)
                    .and_then(|s| s.mux.on_local_consumed(stream_id, n));
                if let Some(frame) = frame {
                    self.queue_mux(key, vec![frame]);
                }
            }
            TaskEvent::Reset {
                key,
                stream_id,
                reason,
            } => {
                let frame = self.streams.get_mut(&key).and_then(|s| {
                    s.tasks.remove(&stream_id);
                    s.mux.on_local_reset(stream_id, reason)
                });
                if let Some(frame) = frame {
                    self.queue_mux(key, vec![frame]);
                }
            }
            TaskEvent::Closed { key, stream_id } => {
                if let Some(session) = self.streams.get_mut(&key) {
                    session.tasks.remove(&stream_id);
                    session.mux.remove(stream_id);
                }
            }
        }
        self.flush_session(event_key)
    }
}

#[derive(Default)]
struct ErrorLog {
    last: Option<Instant>,
    suppressed: u64,
}

impl ErrorLog {
    fn report(&mut self, what: &str, e: &io::Error) {
        if self
            .last
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            self.suppressed += 1;
            return;
        }
        if self.suppressed > 0 {
            warn!(
                "{what}: {e} ({} similar errors suppressed)",
                self.suppressed
            );
        } else {
            warn!("{what}: {e}");
        }
        self.suppressed = 0;
        self.last = Some(Instant::now());
    }
}

fn session_of(wire: &[u8], domain: &Name) -> Option<[u8; 4]> {
    let msg = Message::parse(wire).ok()?;
    let q = msg.questions.first()?;
    let prefix = q.name.strip_suffix(domain)?;
    let label = prefix.first()?;
    escape_proto::name::parse_session_label(label)
}

fn soa_record(domain: &Name, ns: &Name) -> Record {
    let mut rdata = Vec::new();
    ns.encode(&mut rdata);
    let rname = Name::from_dotted(&format!("hostmaster.{}", domain.to_dotted()))
        .unwrap_or_else(|_| ns.clone());
    rname.encode(&mut rdata);
    for value in [1u32, 3600, 600, 86400, 60] {
        rdata.extend_from_slice(&value.to_be_bytes());
    }
    Record::new(domain.clone(), TYPE_SOA, 60, rdata)
}

fn session_key(session: [u8; 4], kind: u8) -> (u32, u8) {
    (u32::from_be_bytes(session), kind)
}

fn spawn_opens(
    opens: Vec<OpenTask>,
    task_tx: &mpsc::UnboundedSender<TaskEvent>,
    acl: &Acl,
    idle: Duration,
) {
    for task in opens {
        let tx = task_tx.clone();
        let acl = acl.clone();
        tokio::spawn(server_stream_task(task, tx, acl, idle));
    }
}

fn io_reply(err: &io::Error) -> (u8, String) {
    let reply = match err.kind() {
        io::ErrorKind::ConnectionRefused => REPLY_CONNECTION_REFUSED,
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
            REPLY_HOST_UNREACHABLE
        }
        _ => REPLY_GENERAL_FAILURE,
    };
    (reply, err.to_string())
}

fn socket_address(addr: SocketAddr) -> Address {
    match addr.ip() {
        IpAddr::V4(v4) => Address::V4(v4),
        IpAddr::V6(v6) => Address::V6(v6),
    }
}

async fn resolve_target(
    address: &Address,
    port: u16,
    acl: &Acl,
) -> Result<SocketAddr, (u8, String)> {
    match address {
        Address::V4(v4) => {
            let ip = IpAddr::V4(*v4);
            if acl.is_allowed(ip) {
                Ok(SocketAddr::new(ip, port))
            } else {
                Err((REPLY_NOT_ALLOWED, "target denied by ACL".into()))
            }
        }
        Address::V6(v6) => {
            let ip = IpAddr::V6(*v6);
            if acl.is_allowed(ip) {
                Ok(SocketAddr::new(ip, port))
            } else {
                Err((REPLY_NOT_ALLOWED, "target denied by ACL".into()))
            }
        }
        Address::Domain(name) => {
            let lookup = timeout(
                RESOLVE_TIMEOUT,
                tokio::net::lookup_host((name.as_str(), port)),
            )
            .await
            .map_err(|_| (REPLY_HOST_UNREACHABLE, "resolve timeout".to_string()))?
            .map_err(|e| (REPLY_HOST_UNREACHABLE, e.to_string()))?;
            let mut denied = false;
            for addr in lookup {
                if acl.is_allowed(addr.ip()) {
                    return Ok(addr);
                }
                denied = true;
            }
            if denied {
                Err((REPLY_NOT_ALLOWED, "target denied by ACL".into()))
            } else {
                Err((REPLY_HOST_UNREACHABLE, "no addresses resolved".into()))
            }
        }
    }
}

async fn server_stream_task(
    task: OpenTask,
    task_tx: mpsc::UnboundedSender<TaskEvent>,
    acl: Acl,
    idle: Duration,
) {
    let key = task.key;
    let stream_id = task.stream_id;
    let mut rx = task.rx;

    let target = match resolve_target(&task.address, task.port, &acl).await {
        Ok(addr) => addr,
        Err((reply, reason)) => {
            let _ = task_tx.send(TaskEvent::OpenResult {
                key,
                stream_id,
                result: OpenResult::Err { reply, reason },
            });
            return;
        }
    };

    let connected = timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await;
    let stream = match connected {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            let (reply, reason) = io_reply(&e);
            let _ = task_tx.send(TaskEvent::OpenResult {
                key,
                stream_id,
                result: OpenResult::Err { reply, reason },
            });
            return;
        }
        Err(_) => {
            let _ = task_tx.send(TaskEvent::OpenResult {
                key,
                stream_id,
                result: OpenResult::Err {
                    reply: REPLY_HOST_UNREACHABLE,
                    reason: "connect timeout".into(),
                },
            });
            return;
        }
    };
    stream.set_nodelay(true).ok();

    let local = stream.local_addr().ok();
    let (bound_address, bound_port) = match local {
        Some(addr) => (socket_address(addr), addr.port()),
        None => (Address::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
    };
    let _ = task_tx.send(TaskEvent::OpenResult {
        key,
        stream_id,
        result: OpenResult::Ok {
            address: bound_address,
            port: bound_port,
        },
    });

    let (mut reader, mut writer) = stream.into_split();
    let mut buf = vec![0u8; 16 * 1024];
    let mut send_credit = task.credit;
    let mut local_read_open = true;
    let mut local_write_open = true;
    let idle_timer = tokio::time::sleep(idle);
    tokio::pin!(idle_timer);

    loop {
        if !local_read_open && !local_write_open {
            break;
        }
        let read_len = (send_credit as usize).min(buf.len());
        tokio::select! {
            _ = &mut idle_timer => {
                let _ = task_tx.send(TaskEvent::Reset { key, stream_id, reason: 0 });
                break;
            }
            ev = rx.recv() => {
                match ev {
                    Some(ServerToTask::Data(data)) => {
                        if writer.write_all(&data).await.is_err() {
                            let _ = task_tx.send(TaskEvent::Reset { key, stream_id, reason: 0 });
                            break;
                        }
                        let _ = task_tx.send(TaskEvent::Consumed {
                            key,
                            stream_id,
                            n: data.len() as u32,
                        });
                        idle_timer.as_mut().reset(TokioInstant::now() + idle);
                    }
                    Some(ServerToTask::Window(n)) => {
                        send_credit = send_credit.saturating_add(n);
                        idle_timer.as_mut().reset(TokioInstant::now() + idle);
                    }
                    Some(ServerToTask::Fin(flags)) => {
                        if flags & FIN_WRITE != 0 && local_write_open {
                            writer.shutdown().await.ok();
                            local_write_open = false;
                        }
                        if flags & FIN_READ != 0 {
                            local_read_open = false;
                        }
                        idle_timer.as_mut().reset(TokioInstant::now() + idle);
                    }
                    None => break,
                }
            }
            res = reader.read(&mut buf[..read_len]), if local_read_open && send_credit > 0 => {
                match res {
                    Ok(0) => {
                        local_read_open = false;
                        let _ = task_tx.send(TaskEvent::Fin {
                            key,
                            stream_id,
                            flags: FIN_WRITE,
                        });
                    }
                    Ok(n) => {
                        send_credit -= n as u32;
                        let _ = task_tx.send(TaskEvent::Data {
                            key,
                            stream_id,
                            data: buf[..n].to_vec(),
                        });
                        idle_timer.as_mut().reset(TokioInstant::now() + idle);
                    }
                    Err(_) => {
                        let _ = task_tx.send(TaskEvent::Reset { key, stream_id, reason: 0 });
                        break;
                    }
                }
            }
        }
    }
    let _ = task_tx.send(TaskEvent::Closed { key, stream_id });
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let domain = Name::from_dotted(&args.domain)?;
    let ns_name = match &args.ns_name {
        Some(name) => Name::from_dotted(name)?,
        None => {
            let mut labels = vec![b"ns".to_vec()];
            labels.extend(domain.labels.iter().cloned());
            Name::from_labels(labels)?
        }
    };
    let explicit_ips = args.public_ip.clone();
    let plain_enabled = !explicit_ips.is_empty();
    let acl = Acl::new(
        &args.socks_allow,
        &args.socks_deny,
        args.socks_allow_private,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let idle = Duration::from_secs(args.socks_idle_secs.max(1));
    let key = match &args.key {
        Some(passphrase) => {
            if passphrase.is_empty() {
                return Err("--key must not be empty".into());
            }
            Some(escape_proto::crypto::derive_key(passphrase))
        }
        None => None,
    };

    let tun_opt = if args.no_tun {
        None
    } else {
        Some(Arc::new(TunDevice::open(args.tun.as_deref())?))
    };
    if let Some(tun) = &tun_opt {
        if !args.no_config {
            tun.configure(&args.tun_ip, &args.peer_ip, args.mtu)?;
        }
    }
    info!(
        "server tun={} ip={} peer={} domain={} max_streams={} idle={}s encrypted={}",
        tun_opt.as_ref().map(|t| t.name()).unwrap_or("none"),
        args.tun_ip,
        args.peer_ip,
        args.domain,
        args.socks_max_streams,
        idle.as_secs(),
        key.is_some()
    );

    let (tun_in_tx, mut tun_in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (tun_out_tx, mut tun_out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    if let Some(read_tun) = tun_opt.clone() {
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            loop {
                match read_tun.read_packet(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => {
                        if tun_in_tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        warn!("tun read: {e}");
                        break;
                    }
                }
            }
        });
    } else {
        drop(tun_in_tx);
    }

    if let Some(write_tun) = tun_opt.clone() {
        std::thread::spawn(move || {
            while let Some(pkt) = tun_out_rx.blocking_recv() {
                if let Err(e) = write_tun.write_packet(&pkt) {
                    warn!("tun write: {e}");
                    break;
                }
            }
        });
    } else {
        drop(tun_out_rx);
    }

    let session_idle = Duration::from_secs(args.session_idle_secs.max(1));
    let lazy_enabled = !args.no_lazy;
    let state = Arc::new(Mutex::new(State::new(StateConfig {
        domain: domain.clone(),
        ns_name,
        public_ips: explicit_ips,
        plain_enabled,
        window: args.window,
        max_streams: args.socks_max_streams,
        key,
        session_idle,
        max_sessions: args.max_sessions,
        lazy_enabled,
    })));

    if !plain_enabled && !args.no_auto_ip {
        let auto_state = state.clone();
        tokio::spawn(async move {
            loop {
                let ips = escape_cli::public_ip::detect().await;
                if !ips.is_empty() {
                    info!("autodetected public address(es): {ips:?}");
                    lock(&auto_state).set_public_ips(ips);
                    break;
                }
                warn!("could not autodetect a public address; retrying in 60s");
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
    } else if !plain_enabled {
        info!("plain DNS answers disabled (no --public-ip and --no-auto-ip)");
    }

    let sweep_state = state.clone();
    tokio::spawn(async move {
        let period = (session_idle / 4).clamp(Duration::from_secs(1), Duration::from_secs(30));
        let mut sweep = tokio::time::interval(period);
        loop {
            sweep.tick().await;
            let evicted = lock(&sweep_state).evict_idle(Instant::now());
            if evicted > 0 {
                info!("evicted {evicted} idle session(s)");
            }
        }
    });

    let (lazy_tx, mut lazy_rx) = mpsc::unbounded_channel::<Outgoing>();
    let (task_tx, mut task_rx) = mpsc::unbounded_channel::<TaskEvent>();
    let task_state = state.clone();
    let task_lazy = lazy_tx.clone();
    tokio::spawn(async move {
        while let Some(event) = task_rx.recv().await {
            let outgoing = {
                let mut st = lock(&task_state);
                st.handle_task_event(event)
            };
            for out in outgoing {
                let _ = task_lazy.send(out);
            }
        }
    });

    let state_tun = state.clone();
    let tun_lazy = lazy_tx.clone();
    tokio::spawn(async move {
        while let Some(pkt) = tun_in_rx.recv().await {
            let outgoing = {
                let mut st = lock(&state_tun);
                st.downstream(&pkt)
            };
            for out in outgoing {
                let _ = tun_lazy.send(out);
            }
        }
    });

    let udp = match &args.udp_listen {
        Some(addr) => UdpSocket::bind(addr.as_str()).await?,
        None => UdpSocket::bind(args.listen).await?,
    };
    info!("udp listening on {}", udp.local_addr()?);
    let udp_state = state.clone();
    let udp_out = tun_out_tx.clone();
    let udp_domain = domain.clone();
    let udp_task_tx = task_tx.clone();
    let udp_acl = acl.clone();
    let echo = args.echo;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut udp_errors = ErrorLog::default();
        loop {
            let (n, peer) = tokio::select! {
                Some(out) = lazy_rx.recv() => {
                    if let Err(e) = udp.send_to(&out.wire, out.peer).await {
                        udp_errors.report("udp send", &e);
                    }
                    continue;
                }
                res = udp.recv_from(&mut buf) => {
                    match res {
                        Ok(v) => v,
                        Err(e) => {
                            udp_errors.report("udp recv", &e);
                            continue;
                        }
                    }
                }
            };
            if raw::is_raw(&buf[..n]) {
                let Some((session, frame)) = raw::decode(&buf[..n]) else {
                    continue;
                };
                let outcome = lock(&udp_state).handle_raw_packet(session, frame, peer, echo);
                spawn_opens(outcome.opens, &udp_task_tx, &udp_acl, idle);
                for pkt in outcome.packets {
                    let _ = udp_out.send(pkt);
                }
                for out in outcome.outgoing {
                    if let Err(e) = udp.send_to(&out.wire, out.peer).await {
                        udp_errors.report("udp send", &e);
                        break;
                    }
                }
                continue;
            }

            let Some(session) = session_of(&buf[..n], &udp_domain) else {
                let reply = lock(&udp_state).plain_reply(&buf[..n]);
                if let Some(reply) = reply {
                    if let Err(e) = udp.send_to(&reply, peer).await {
                        udp_errors.report("udp send", &e);
                    }
                }
                continue;
            };
            let outcome = match lock(&udp_state).handle_udp_dns(&buf[..n], session, peer, echo) {
                Ok(v) => v,
                Err(e) => {
                    warn!("udp query: {e}");
                    continue;
                }
            };
            spawn_opens(outcome.opens, &udp_task_tx, &udp_acl, idle);
            for pkt in outcome.packets {
                let _ = udp_out.send(pkt);
            }
            for out in outcome.outgoing {
                if let Err(e) = udp.send_to(&out.wire, out.peer).await {
                    udp_errors.report("udp send", &e);
                }
            }
        }
    });

    let tcp = TcpListener::bind(args.listen).await?;
    info!("tcp listening on {}", args.listen);
    let tcp_state = state.clone();
    let tcp_out = tun_out_tx.clone();
    let tcp_domain = domain.clone();
    let tcp_task_tx = task_tx.clone();
    let tcp_acl = acl.clone();
    let tcp_sem = Arc::new(Semaphore::new(MAX_TCP_CONNS));
    let tcp_idle = session_idle.clamp(Duration::from_secs(10), Duration::from_secs(120));
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            _ = &mut shutdown => {
                info!("shutting down");
                return Ok(());
            }
            res = tcp.accept() => res?,
        };
        let Ok(permit) = tcp_sem.clone().try_acquire_owned() else {
            warn!("tcp connection limit reached; rejecting {peer}");
            continue;
        };
        let state = tcp_state.clone();
        let out = tcp_out.clone();
        let domain = tcp_domain.clone();
        let task_tx = tcp_task_tx.clone();
        let acl = tcp_acl.clone();
        let echo = args.echo;
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_tcp(
                stream, peer, state, out, domain, task_tx, acl, idle, tcp_idle, echo,
            )
            .await
            {
                warn!("tcp {peer}: {e}");
            }
        });
    }
}

async fn write_tcp_dns(stream: &mut TcpStream, wire: &[u8]) -> io::Result<()> {
    let n = u16::try_from(wire.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dns tcp reply too large"))?;
    timeout(TCP_IO_TIMEOUT, async {
        stream.write_all(&n.to_be_bytes()).await?;
        stream.write_all(wire).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp write timed out"))?
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<Mutex<State>>,
    out: mpsc::UnboundedSender<Vec<u8>>,
    domain: Name,
    task_tx: mpsc::UnboundedSender<TaskEvent>,
    acl: Acl,
    idle: Duration,
    tcp_idle: Duration,
    echo: bool,
) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let mut buf = Vec::new();
    loop {
        let mut len_buf = [0u8; 2];
        match timeout(tcp_idle, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => return Ok(()),
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        buf.resize(len, 0);
        timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp read timed out"))??;
        let Some(session) = session_of(&buf, &domain) else {
            let reply = lock(&state).plain_reply(&buf);
            if let Some(reply) = reply {
                write_tcp_dns(&mut stream, &reply).await?;
            }
            continue;
        };
        let outcome = match lock(&state).handle_tcp_dns(&buf, session, echo) {
            Ok(v) => v,
            Err(e) => {
                warn!("tcp {peer} query: {e}");
                continue;
            }
        };
        spawn_opens(outcome.opens, &task_tx, &acl, idle);
        for pkt in outcome.packets {
            let _ = out.send(pkt);
        }
        if let Some(wire) = outcome.reply {
            write_tcp_dns(&mut stream, &wire).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(max_sessions: usize) -> State {
        State::new(StateConfig {
            domain: Name::from_dotted("t.example.com").unwrap(),
            ns_name: Name::from_dotted("ns.t.example.com").unwrap(),
            public_ips: Vec::new(),
            plain_enabled: false,
            window: 128,
            max_streams: 16,
            key: None,
            session_idle: Duration::from_secs(60),
            max_sessions,
            lazy_enabled: true,
        })
    }

    fn plain_state() -> State {
        State::new(StateConfig {
            domain: Name::from_dotted("t.example.com").unwrap(),
            ns_name: Name::from_dotted("tns.example.com").unwrap(),
            public_ips: vec![
                "203.0.113.7".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ],
            plain_enabled: true,
            window: 128,
            max_streams: 16,
            key: None,
            session_idle: Duration::from_secs(60),
            max_sessions: 16,
            lazy_enabled: true,
        })
    }

    fn plain_query(name: &str, qtype: u16) -> Vec<u8> {
        escape_proto::dns::encode_query(
            7,
            &[escape_proto::dns::Question::new(
                Name::from_dotted(name).unwrap(),
                qtype,
            )],
            None,
            true,
        )
    }

    #[test]
    fn plain_a_query_returns_advertised_addresses() {
        let st = plain_state();
        let reply = st
            .plain_reply(&plain_query("t.example.com", TYPE_A))
            .unwrap();
        let msg = Message::parse(&reply).unwrap();
        assert_eq!(msg.id, 7);
        assert!(msg.flags & escape_proto::dns::FLAG_AA != 0);
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].rtype, TYPE_A);
        assert_eq!(msg.answers[0].rdata, vec![203, 0, 113, 7]);
    }

    #[test]
    fn plain_a_query_for_sibling_ns_name() {
        let st = plain_state();
        let reply = st
            .plain_reply(&plain_query("tns.example.com", TYPE_A))
            .unwrap();
        let msg = Message::parse(&reply).unwrap();
        assert_eq!(msg.rcode(), RCODE_NOERROR);
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].rtype, TYPE_A);
        assert_eq!(msg.answers[0].rdata, vec![203, 0, 113, 7]);
    }

    #[test]
    fn plain_a_query_ignores_name_case() {
        let st = plain_state();
        let reply = st
            .plain_reply(&plain_query("T.ExAmPlE.CoM", TYPE_A))
            .unwrap();
        let msg = Message::parse(&reply).unwrap();
        assert_eq!(msg.rcode(), RCODE_NOERROR);
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].rtype, TYPE_A);
    }

    #[test]
    fn plain_aaaa_query_returns_advertised_addresses() {
        let st = plain_state();
        let reply = st
            .plain_reply(&plain_query("t.example.com", TYPE_AAAA))
            .unwrap();
        let msg = Message::parse(&reply).unwrap();
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].rtype, TYPE_AAAA);
        assert_eq!(msg.answers[0].rdata.len(), 16);
    }

    #[test]
    fn plain_ns_query_names_the_delegation() {
        let st = plain_state();
        let reply = st
            .plain_reply(&plain_query("t.example.com", TYPE_NS))
            .unwrap();
        let msg = Message::parse(&reply).unwrap();
        assert_eq!(msg.answers.len(), 1);
        let rdata = msg.answers[0].rdata.clone();
        let mut pos = 0;
        let name = Name::decode(&rdata, &mut pos).unwrap();
        assert_eq!(name, Name::from_dotted("tns.example.com").unwrap());
    }

    #[test]
    fn plain_unknown_name_is_nxdomain() {
        let st = plain_state();
        let reply = st
            .plain_reply(&plain_query("other.t.example.com", TYPE_A))
            .unwrap();
        let msg = Message::parse(&reply).unwrap();
        assert_eq!(msg.rcode(), RCODE_NXDOMAIN);
        assert_eq!(msg.authority.len(), 1);
        assert_eq!(msg.authority[0].rtype, TYPE_SOA);
    }

    #[test]
    fn plain_query_outside_domain_is_ignored() {
        let st = plain_state();
        assert!(
            st.plain_reply(&plain_query("example.net", TYPE_A))
                .is_none()
        );
    }

    #[test]
    fn plain_queries_are_ignored_without_advertised_addresses() {
        let st = state(16);
        assert!(
            st.plain_reply(&plain_query("t.example.com", TYPE_A))
                .is_none()
        );
    }

    fn sid(n: u32) -> [u8; 4] {
        n.to_be_bytes()
    }

    #[test]
    fn idle_sessions_are_evicted_with_their_streams() {
        let mut st = state(16);
        st.endpoint(sid(1), 0).unwrap();
        st.endpoint(sid(2), 0).unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut streams = SessionStreams::new(16);
        streams.tasks.insert(7, tx);
        st.streams.insert(session_key(sid(1), 0), streams);

        let later = Instant::now() + Duration::from_secs(61);
        st.last_active.insert(session_key(sid(2), 0), later);
        assert_eq!(st.evict_idle(later), 1);

        assert!(!st.sessions.contains_key(&session_key(sid(1), 0)));
        assert!(!st.last_active.contains_key(&session_key(sid(1), 0)));
        assert!(!st.streams.contains_key(&session_key(sid(1), 0)));
        assert!(st.sessions.contains_key(&session_key(sid(2), 0)));
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)),
            "the stream task's channel should close"
        );
    }

    #[test]
    fn recent_sessions_survive_a_sweep() {
        let mut st = state(16);
        st.endpoint(sid(1), 0).unwrap();
        assert_eq!(st.evict_idle(Instant::now() + Duration::from_secs(30)), 0);
        assert_eq!(st.sessions.len(), 1);
    }

    #[test]
    fn session_cap_drops_least_recently_active() {
        let mut st = state(2);
        st.endpoint(sid(1), 0).unwrap();
        st.endpoint(sid(2), 0).unwrap();
        st.last_active.insert(
            session_key(sid(1), 0),
            Instant::now() + Duration::from_secs(5),
        );
        st.endpoint(sid(3), 0).unwrap();

        assert_eq!(st.sessions.len(), 2);
        assert!(st.sessions.contains_key(&session_key(sid(1), 0)));
        assert!(!st.sessions.contains_key(&session_key(sid(2), 0)));
        assert!(st.sessions.contains_key(&session_key(sid(3), 0)));
    }

    #[test]
    fn unauthenticated_flood_evicts_unauthenticated_before_authenticated() {
        let key = escape_proto::crypto::derive_key("secret");
        let mut st = State::new(StateConfig {
            domain: Name::from_dotted("t.example.com").unwrap(),
            ns_name: Name::from_dotted("ns.t.example.com").unwrap(),
            public_ips: Vec::new(),
            plain_enabled: false,
            window: 128,
            max_streams: 16,
            key: Some(key.clone()),
            session_idle: Duration::from_secs(60),
            max_sessions: 2,
            lazy_enabled: true,
        });

        let mut client = Endpoint::client(
            Name::from_dotted("t.example.com").unwrap(),
            sid(1),
            WireMode::udp_txt(1232),
        )
        .unwrap();
        client.set_key(Some(key));
        client.auto_mode = false;
        client.next_caps_probe = f64::INFINITY;

        let mut now = 0.0;
        for _ in 0..10 {
            now += 0.01;
            for q in client.client_poll(now, 2) {
                let reply = st
                    .endpoint(sid(1), 0)
                    .unwrap()
                    .server_on_query(&q.wire, now, Transport::Udp)
                    .unwrap();
                let _ = client.client_on_response(&reply.wire, now).unwrap();
            }
            if st
                .sessions
                .get(&session_key(sid(1), 0))
                .is_some_and(|e| e.is_authenticated())
            {
                break;
            }
        }
        assert!(
            st.sessions
                .get(&session_key(sid(1), 0))
                .unwrap()
                .is_authenticated()
        );

        let newer = Instant::now() + Duration::from_secs(10);
        st.endpoint(sid(2), 0).unwrap();
        st.last_active.insert(session_key(sid(2), 0), newer);
        st.endpoint(sid(3), 0).unwrap();

        assert!(st.sessions.contains_key(&session_key(sid(1), 0)));
        assert!(!st.sessions.contains_key(&session_key(sid(2), 0)));
        assert!(st.sessions.contains_key(&session_key(sid(3), 0)));
    }
}
