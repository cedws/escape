use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use clap::Parser;
use escape_cli::acl::Acl;
use escape_cli::tun::TunDevice;
use escape_core::{Endpoint, ServerAction, ServerMux};
use escape_proto::dns::{Message, Name};
use escape_proto::mode::{Transport, WireMode};
use escape_proto::mux::{
    Address, FIN_READ, FIN_WRITE, REPLY_CONNECTION_REFUSED, REPLY_GENERAL_FAILURE,
    REPLY_HOST_UNREACHABLE, REPLY_NOT_ALLOWED,
};
use escape_proto::raw;
use escape_proto::reliable::CHANNEL_MUX;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{Instant as TokioInstant, timeout};
use tracing::{info, warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Locks the shared state. A panic aborts the process in release builds, so a
/// poisoned lock only shows up in tests, where carrying on is fine.
fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Parser, Debug)]
#[command(name = "escd", about = "Escape tunnel server", version = escape_cli::VERSION)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:53")]
    listen: SocketAddr,
    #[arg(long, help = "tunnel domain, e.g. t.example.com")]
    domain: String,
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

struct State {
    domain: Name,
    window: usize,
    sessions: HashMap<(u32, u8), Endpoint>,
    last_active: HashMap<(u32, u8), Instant>,
    streams: HashMap<(u32, u8), SessionStreams>,
    max_streams: usize,
    key: Option<escape_proto::crypto::Key>,
    /// One clock for every endpoint. A session outlives any single TCP
    /// connection, so its timestamps must not restart with each connection.
    clock: Instant,
    session_idle: Duration,
    max_sessions: usize,
}

impl State {
    fn new(
        domain: Name,
        window: usize,
        max_streams: usize,
        key: Option<escape_proto::crypto::Key>,
        session_idle: Duration,
        max_sessions: usize,
    ) -> Self {
        Self {
            domain,
            window,
            sessions: HashMap::new(),
            last_active: HashMap::new(),
            streams: HashMap::new(),
            max_streams: max_streams.max(1),
            key,
            clock: Instant::now(),
            session_idle,
            max_sessions: max_sessions.max(1),
        }
    }

    fn now(&self) -> f64 {
        self.clock.elapsed().as_secs_f64()
    }

    /// Drops a session's endpoint and its SOCKS streams. Dropping the stream
    /// table closes each stream task's channel, which ends the task and its
    /// outbound TCP connection.
    fn evict(&mut self, key: (u32, u8)) {
        self.sessions.remove(&key);
        self.last_active.remove(&key);
        self.streams.remove(&key);
    }

    /// Evicts every session that has sent nothing for `session_idle`. Clients
    /// poll continuously, so these are clients that went away, or sessions
    /// left behind when a client restarted its tunnel under a new id.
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

    fn endpoint(&mut self, session: [u8; 4], kind: u8) -> Option<&mut Endpoint> {
        let key = (u32::from_be_bytes(session), kind);
        if !self.sessions.contains_key(&key) {
            if self.sessions.len() >= self.max_sessions {
                let oldest = self
                    .last_active
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    self.evict(oldest);
                }
            }
            let mut ep =
                Endpoint::server(self.domain.clone(), session, WireMode::fallback()).ok()?;
            ep.set_max_cwnd(self.window);
            ep.set_key(self.key);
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

    fn downstream(&mut self, packet: &[u8]) {
        let key = self
            .last_active
            .iter()
            .max_by_key(|(_, t)| **t)
            .map(|(k, _)| *k);
        if let Some(key) = key {
            if let Some(ep) = self.sessions.get_mut(&key) {
                let _ = ep.queue_packet(packet);
            }
        }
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

    fn handle_task_event(&mut self, event: TaskEvent) {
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
    }
}

/// Logs I/O errors at most once per second, counting the ones it skips.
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
    let state = Arc::new(Mutex::new(State::new(
        domain.clone(),
        args.window,
        args.socks_max_streams,
        key,
        session_idle,
        args.max_sessions,
    )));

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

    let (task_tx, mut task_rx) = mpsc::unbounded_channel::<TaskEvent>();
    let task_state = state.clone();
    tokio::spawn(async move {
        while let Some(event) = task_rx.recv().await {
            let mut st = lock(&task_state);
            st.handle_task_event(event);
        }
    });

    let state_tun = state.clone();
    tokio::spawn(async move {
        while let Some(pkt) = tun_in_rx.recv().await {
            let mut st = lock(&state_tun);
            st.downstream(&pkt);
        }
    });

    let udp = UdpSocket::bind(args.listen).await?;
    info!("udp listening on {}", args.listen);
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
            // Errors here are per-datagram (on some platforms an ICMP error from
            // an earlier send surfaces on the next receive), so they must not
            // stop the listener.
            let (n, peer) = match udp.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    udp_errors.report("udp recv", &e);
                    continue;
                }
            };
            if raw::is_raw(&buf[..n]) {
                let Some((session, frame)) = raw::decode(&buf[..n]) else {
                    continue;
                };
                let key = session_key(session, 2);
                let (frames, records) = {
                    let mut st = lock(&udp_state);
                    let now = st.now();
                    let Some(ep) = st.endpoint(session, 2) else {
                        continue;
                    };
                    let records = ep.on_raw_frame(frame, now).unwrap_or_default();
                    let frames = ep.poll_raw(now, 1);
                    (frames, records)
                };
                let opens = {
                    let mut st = lock(&udp_state);
                    st.handle_incoming(key, records.mux)
                };
                spawn_opens(opens, &udp_task_tx, &udp_acl, idle);
                for frame in frames {
                    let packet = raw::encode(&session, &frame);
                    if let Err(e) = udp.send_to(&packet, peer).await {
                        udp_errors.report("udp send", &e);
                        break;
                    }
                }
                if echo {
                    let mut st = lock(&udp_state);
                    if let Some(ep) = st.endpoint(session, 2) {
                        for pkt in &records.packets {
                            let _ = ep.queue_packet(pkt);
                        }
                    }
                } else {
                    for pkt in records.packets {
                        let _ = udp_out.send(pkt);
                    }
                }
                continue;
            }

            let Some(session) = session_of(&buf[..n], &udp_domain) else {
                continue;
            };
            let key = session_key(session, 0);
            let reply = {
                let mut st = lock(&udp_state);
                let now = st.now();
                let Some(ep) = st.endpoint(session, 0) else {
                    continue;
                };
                ep.server_on_query(&buf[..n], now, Transport::Udp)
            };
            match reply {
                Ok(reply) => {
                    let opens = {
                        let mut st = lock(&udp_state);
                        st.handle_incoming(key, reply.mux)
                    };
                    spawn_opens(opens, &udp_task_tx, &udp_acl, idle);
                    if let Err(e) = udp.send_to(&reply.wire, peer).await {
                        udp_errors.report("udp send", &e);
                    }
                    if echo {
                        let mut st = lock(&udp_state);
                        if let Some(ep) = st.endpoint(session, 0) {
                            for pkt in &reply.packets {
                                let _ = ep.queue_packet(pkt);
                            }
                        }
                    } else {
                        for pkt in reply.packets {
                            let _ = udp_out.send(pkt);
                        }
                    }
                }
                Err(e) => warn!("udp query: {e}"),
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
    loop {
        let (stream, peer) = tcp.accept().await?;
        let state = tcp_state.clone();
        let out = tcp_out.clone();
        let domain = tcp_domain.clone();
        let task_tx = tcp_task_tx.clone();
        let acl = tcp_acl.clone();
        let echo = args.echo;
        tokio::spawn(async move {
            if let Err(e) =
                handle_tcp(stream, peer, state, out, domain, task_tx, acl, idle, echo).await
            {
                warn!("tcp {peer}: {e}");
            }
        });
    }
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
    echo: bool,
) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).await.is_err() {
            return Ok(());
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        let Some(session) = session_of(&buf, &domain) else {
            continue;
        };
        let key = session_key(session, 1);
        let reply = {
            let mut st = lock(&state);
            let now = st.now();
            let Some(ep) = st.endpoint(session, 1) else {
                continue;
            };
            ep.server_on_query(&buf, now, Transport::Tcp)
        };
        match reply {
            Ok(reply) => {
                let opens = {
                    let mut st = lock(&state);
                    st.handle_incoming(key, reply.mux)
                };
                spawn_opens(opens, &task_tx, &acl, idle);
                let n = reply.wire.len() as u16;
                stream.write_all(&n.to_be_bytes()).await?;
                stream.write_all(&reply.wire).await?;
                if echo {
                    let mut st = lock(&state);
                    if let Some(ep) = st.endpoint(session, 1) {
                        for pkt in &reply.packets {
                            let _ = ep.queue_packet(pkt);
                        }
                    }
                } else {
                    for pkt in reply.packets {
                        let _ = out.send(pkt);
                    }
                }
            }
            Err(e) => warn!("tcp {peer} query: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(max_sessions: usize) -> State {
        State::new(
            Name::from_dotted("t.example.com").unwrap(),
            128,
            16,
            None,
            Duration::from_secs(60),
            max_sessions,
        )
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

        // Session 2 stays active; session 1 has been silent past the limit.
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
        // Session 1 is the busy one, so the new session displaces session 2.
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
}
