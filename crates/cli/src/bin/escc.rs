use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use escape_cli::discover::{self, PathKind};
use escape_cli::socks5::{self, ClientCommand, Socks5Config, StreamEvent};
use escape_cli::transport::{ClientTransport, RawUdp};
use escape_cli::tun::TunDevice;
use escape_core::{
    ClientAction, ClientMux, Endpoint, choose_mode, downgrade, mode_code_for, tcp_mode_from_caps,
};
use escape_proto::dns::{Message, Name};
use escape_proto::mode::{MAX_UDP_PAYLOAD, RdataEncoding, RecordType, Transport, WireMode};
use escape_proto::mux::REPLY_GENERAL_FAILURE;
use escape_proto::name::NameEncoding;
use escape_proto::raw::SEG_SIZE as RAW_SEG_SIZE;
use escape_proto::reliable::CHANNEL_MUX;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const LINK_DEAD_AFTER: Duration = Duration::from_secs(30);
const RECONNECT_BACKOFF: Duration = Duration::from_millis(200);
const ACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(15);
const HOT_WINDOW: Duration = Duration::from_millis(200);

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum CliMode {
    Auto,
    #[value(alias = "txt512")]
    Fallback,
    Txt1232,
    Txt4096,
    Null1232,
    Null4096,
    Private1232,
    Private4096,
    Tcp,
    Direct,
}

impl CliMode {
    fn to_wire(self) -> (WireMode, bool) {
        match self {
            CliMode::Auto | CliMode::Fallback => (WireMode::fallback(), false),
            CliMode::Txt1232 => (WireMode::udp_txt(1232), false),
            CliMode::Txt4096 => (WireMode::udp_txt(4096), false),
            CliMode::Null1232 => (WireMode::udp_null(1232), false),
            CliMode::Null4096 => (WireMode::udp_null(4096), false),
            CliMode::Private1232 => (
                WireMode::udp_null(1232).with_record(RecordType::Private),
                false,
            ),
            CliMode::Private4096 => (
                WireMode::udp_null(4096).with_record(RecordType::Private),
                false,
            ),
            CliMode::Tcp => (WireMode::tcp(), true),
            CliMode::Direct => (WireMode::direct_tcp(), true),
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "escc", about = "Escape tunnel client", version = escape_cli::VERSION)]
struct Args {
    #[arg(
        long,
        help = "resolver (ip:port or host:port); defaults to the system resolver"
    )]
    resolver: Option<String>,
    #[arg(
        long,
        help = "authoritative server (ip:port or host:port); auto-discovered by default"
    )]
    server: Option<String>,
    #[arg(long, help = "tunnel domain, e.g. t.example.com")]
    domain: String,
    #[arg(long, value_enum, default_value_t = CliMode::Auto)]
    mode: CliMode,
    #[arg(
        long,
        default_value_t = 255,
        help = "maximum DNS name length for tunnel queries (100-255)"
    )]
    max_hostname: u16,
    #[arg(
        long,
        default_value_t = 0,
        help = "cap UDP response/fragment size in bytes (0 = negotiated, otherwise 512-1232)"
    )]
    max_fragment: u16,
    #[arg(
        long,
        default_value_t = 4,
        help = "seconds between keepalive queries when idle"
    )]
    idle_ping_secs: u64,
    #[arg(
        long,
        help = "keep polling continuously instead of using idle keepalives"
    )]
    no_lazy: bool,
    #[arg(
        long,
        help = "force direct authoritative routing; auto-detected in auto mode"
    )]
    direct: bool,
    #[arg(long, help = "disable raw UDP-on-port-53 probes")]
    no_raw: bool,
    #[arg(long, help = "utun/tun interface name")]
    tun: Option<String>,
    #[arg(long, default_value = "10.0.0.2")]
    tun_ip: String,
    #[arg(long, default_value = "10.0.0.1")]
    peer_ip: String,
    #[arg(long, default_value_t = 1400)]
    mtu: u16,
    #[arg(long, help = "do not run ifconfig/ip")]
    no_config: bool,
    #[arg(long, help = "do not open a TUN device (testing)")]
    no_tun: bool,
    #[arg(long, value_name = "ADDR", help = "enable the SOCKS5 listener")]
    socks5: Option<String>,
    #[arg(
        long,
        value_name = "ADDR",
        help = "SOCKS5 listen address (default 127.0.0.1:1080)"
    )]
    socks5_bind: Option<String>,
    #[arg(
        long,
        value_name = "USER",
        help = "require SOCKS5 username/password auth"
    )]
    socks5_user: Option<String>,
    #[arg(long, value_name = "PASS", help = "SOCKS5 password")]
    socks5_pass: Option<String>,
    #[arg(long, help = "run only the SOCKS5 listener, without a TUN device")]
    socks5_only: bool,
    #[arg(
        long,
        default_value_t = 0,
        help = "queue N bytes and exit on echo (testing)"
    )]
    test_bytes: usize,
    #[arg(long, default_value_t = 128)]
    window: usize,
    #[arg(
        long,
        env = "ESCC_KEY",
        hide_env_values = true,
        value_name = "KEY",
        help = "shared key for authentication and encryption"
    )]
    key: Option<String>,
    #[arg(long, default_value_t = 4000, help = "max DNS/raw packets per second")]
    qps: u32,
}

fn apply_mode_limits(mut mode: WireMode, max_hostname: u16, max_fragment: u16) -> WireMode {
    mode.max_wire_name = max_hostname.clamp(100, 255);
    if max_fragment > 0 && mode.transport == Transport::Udp {
        let fragment = max_fragment.clamp(512, MAX_UDP_PAYLOAD);
        mode.udp_payload = mode.udp_payload.min(fragment);
        mode.max_segment = mode.max_segment.min(fragment);
    }
    mode
}

struct Bucket {
    tokens: f64,
    qps: f64,
    last: Instant,
}

impl Bucket {
    fn new(qps: u32) -> Self {
        Self {
            tokens: qps as f64,
            qps: qps as f64,
            last: Instant::now(),
        }
    }

    fn take(&mut self, n: usize) -> usize {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.qps).min(self.qps.max(1.0));
        let allowed = self.tokens.floor().max(0.0) as usize;
        let n = n.min(allowed);
        self.tokens -= n as f64;
        n
    }
}

enum Link {
    Dns(ClientTransport),
    Raw(RawUdp),
}

impl Link {
    fn is_raw(&self) -> bool {
        matches!(self, Link::Raw(_))
    }

    fn is_tcp(&self) -> bool {
        matches!(self, Link::Dns(t) if t.is_tcp())
    }

    async fn reconnect(&mut self, target: SocketAddr) -> std::io::Result<()> {
        if let Link::Dns(t) = self {
            *t = ClientTransport::connect(target, true).await?;
        }
        Ok(())
    }

    async fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Link::Dns(t) => t.recv(buf).await,
            Link::Raw(t) => t.recv_frame(buf).await,
        }
    }

    async fn send_dns(&mut self, wire: &[u8]) -> std::io::Result<()> {
        match self {
            Link::Dns(t) => t.send(wire).await,
            Link::Raw(_) => Err(std::io::Error::other("raw link cannot send dns")),
        }
    }

    async fn send_raw(&self, frame: &[u8]) -> std::io::Result<()> {
        match self {
            Link::Raw(t) => t.send_frame(frame).await,
            Link::Dns(_) => Err(std::io::Error::other("dns link cannot send raw")),
        }
    }
}

struct LinkHealth {
    last_ok: Instant,
    last_warn: Option<Instant>,
    suppressed: u64,
}

impl LinkHealth {
    fn new() -> Self {
        Self {
            last_ok: Instant::now(),
            last_warn: None,
            suppressed: 0,
        }
    }

    fn ok(&mut self) {
        self.last_ok = Instant::now();
    }

    fn error(&mut self, what: &str, e: &std::io::Error) -> Result<(), Box<dyn std::error::Error>> {
        let silent = self.last_ok.elapsed();
        if silent > LINK_DEAD_AFTER {
            return Err(format!("{what}: {e} (nothing received for {}s)", silent.as_secs()).into());
        }
        if self
            .last_warn
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            self.suppressed += 1;
            return Ok(());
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
        self.last_warn = Some(Instant::now());
        Ok(())
    }

    async fn reconnect(
        &mut self,
        link: &mut Link,
        target: SocketAddr,
        cause: &std::io::Error,
    ) -> Result<(), Box<dyn std::error::Error>> {
        info!("dns tcp link lost ({cause}); reconnecting to {target}");
        loop {
            match link.reconnect(target).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    self.error("dns tcp reconnect", &e)?;
                    tokio::time::sleep(RECONNECT_BACKOFF).await;
                }
            }
        }
    }
}

fn mode_for_path(kind: PathKind, caps: Option<escape_proto::Caps>) -> WireMode {
    let mut mode = match kind {
        PathKind::Raw => WireMode::fallback(),
        PathKind::DirectUdp | PathKind::ResolverUdp => caps
            .map(|c| choose_mode(&c, false))
            .unwrap_or_else(WireMode::fallback),
        PathKind::DirectTcp => caps
            .map(|c| choose_mode(&c, true))
            .unwrap_or_else(WireMode::direct_tcp),
        PathKind::ResolverTcp => caps
            .map(|c| tcp_mode_from_caps(&c))
            .unwrap_or_else(WireMode::tcp),
    };
    if matches!(kind, PathKind::ResolverUdp | PathKind::ResolverTcp) {
        mode.upstream = NameEncoding::Base32;
    }
    mode
}

fn set_mode_logged(
    endpoint: &mut Endpoint,
    mode: WireMode,
    code: u8,
) -> Result<(), escape_core::CoreError> {
    let before = endpoint.session;
    endpoint.set_mode(mode, code)?;
    if endpoint.session != before {
        info!("mode change restarted the tunnel under a new session");
    }
    Ok(())
}

fn dispatch(
    actions: Vec<ClientAction>,
    events: &mut HashMap<u32, mpsc::UnboundedSender<StreamEvent>>,
) {
    for action in actions {
        match action {
            ClientAction::Opened {
                stream_id,
                address,
                port,
                credit,
            } => {
                if let Some(tx) = events.get(&stream_id) {
                    let _ = tx.send(StreamEvent::Opened {
                        address,
                        port,
                        credit,
                    });
                }
            }
            ClientAction::OpenFailed {
                stream_id,
                reply,
                reason,
            } => {
                if let Some(tx) = events.remove(&stream_id) {
                    let _ = tx.send(StreamEvent::OpenFailed { reply, reason });
                }
            }
            ClientAction::Data { stream_id, data } => {
                if let Some(tx) = events.get(&stream_id) {
                    let _ = tx.send(StreamEvent::Data(data));
                }
            }
            ClientAction::Window { stream_id, credit } => {
                if let Some(tx) = events.get(&stream_id) {
                    let _ = tx.send(StreamEvent::Window(credit));
                }
            }
            ClientAction::Fin { stream_id, flags } => {
                if let Some(tx) = events.get(&stream_id) {
                    let _ = tx.send(StreamEvent::Fin(flags));
                }
            }
            ClientAction::Reset { stream_id, reason } => {
                if let Some(tx) = events.remove(&stream_id) {
                    let _ = tx.send(StreamEvent::Reset(reason));
                }
            }
        }
    }
}

fn handle_mux_records(
    mux: &mut ClientMux,
    records: Vec<Vec<u8>>,
    events: &mut HashMap<u32, mpsc::UnboundedSender<StreamEvent>>,
) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for record in records {
        match mux.on_frame(&record) {
            Ok((actions, mut out)) => {
                frames.append(&mut out);
                dispatch(actions, events);
            }
            Err(e) => warn!("mux frame: {e}"),
        }
    }
    frames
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
    if args.socks5_pass.is_some() && args.socks5_user.is_none() {
        return Err("--socks5-pass requires --socks5-user".into());
    }

    let domain = Name::from_dotted(&args.domain)?;
    let session: [u8; 4] = rand::random();

    let server_override = match &args.server {
        Some(s) => Some(discover::resolve_addr(s).await?),
        None => None,
    };
    let resolver = match &args.resolver {
        Some(r) => discover::resolve_addr(r).await?,
        None => discover::system_resolver()
            .or(server_override)
            .ok_or("no system resolver found; pass --resolver or --server")?,
    };

    let mut endpoint = Endpoint::client(domain.clone(), session, WireMode::fallback())?;
    endpoint.set_max_cwnd(args.window);
    if let Some(passphrase) = &args.key {
        if passphrase.is_empty() {
            return Err("--key must not be empty".into());
        }
        endpoint.set_key(Some(escape_proto::crypto::derive_key(passphrase)));
    }

    let (mut link, path_kind, link_target) = if args.mode == CliMode::Auto {
        let selected =
            discover::select_path(&domain, resolver, server_override, session, !args.no_raw).await;
        info!("selected path: {}", selected.describe());
        let kind = selected.kind;
        let mode = apply_mode_limits(
            mode_for_path(kind, selected.caps),
            args.max_hostname,
            args.max_fragment,
        );
        if kind.is_raw() {
            endpoint.set_raw_mode(RAW_SEG_SIZE);
            let link = RawUdp::connect(selected.target, session).await?;
            (Link::Raw(link), kind, selected.target)
        } else {
            endpoint.set_mode(mode, mode_code_for(mode.downstream))?;
            endpoint.auto_mode = selected.caps.is_none();
            if selected.caps.is_some() {
                endpoint.next_caps_probe = f64::INFINITY;
            }
            let link = ClientTransport::connect(selected.target, kind.is_tcp()).await?;
            (Link::Dns(link), kind, selected.target)
        }
    } else {
        let (mode, use_tcp) = args.mode.to_wire();
        let mode = apply_mode_limits(mode, args.max_hostname, args.max_fragment);
        let target: SocketAddr = match server_override {
            Some(s) => s,
            None if args.direct || args.mode == CliMode::Direct => {
                return Err("--direct/--mode direct requires --server".into());
            }
            None => resolver,
        };
        endpoint.set_mode(mode, mode_code_for(mode.downstream))?;
        endpoint.auto_mode = false;
        endpoint.next_caps_probe = f64::INFINITY;
        let link = ClientTransport::connect(target, use_tcp).await?;
        (
            Link::Dns(link),
            if use_tcp {
                PathKind::DirectTcp
            } else {
                PathKind::DirectUdp
            },
            target,
        )
    };

    if endpoint.is_encrypted() {
        endpoint.auto_mode = false;
        endpoint.next_caps_probe = f64::INFINITY;
    }

    let tun_opt = if args.no_tun || args.socks5_only {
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
        "client tun={} ip={} peer={} path={} mode={} encrypted={}",
        tun_opt.as_ref().map(|t| t.name()).unwrap_or("none"),
        args.tun_ip,
        args.peer_ip,
        path_kind.name(),
        if link.is_raw() {
            "raw".to_string()
        } else {
            endpoint.mode.describe()
        },
        endpoint.is_encrypted()
    );

    let socks_bind = if let Some(bind) = args.socks5.clone().or(args.socks5_bind.clone()) {
        Some(bind)
    } else if args.socks5_only {
        Some("127.0.0.1:1080".to_string())
    } else {
        None
    };
    let (socks_cmd_tx, mut socks_cmd_rx) = mpsc::unbounded_channel::<ClientCommand>();
    let mut socks_listening: Option<SocketAddr> = None;
    if let Some(bind) = socks_bind {
        let addr = socks5::parse_bind(&bind)?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let cfg = Socks5Config {
            user: args.socks5_user.clone(),
            pass: args.socks5_pass.clone(),
        };
        tokio::spawn(async move {
            if let Err(e) = socks5::run_listener(listener, cfg, socks_cmd_tx).await {
                warn!("socks listener: {e}");
            }
        });
        socks_listening = Some(local);
    } else {
        drop(socks_cmd_tx);
    }

    let (tun_tx, mut tun_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    if let Some(read_tun) = tun_opt.clone() {
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            loop {
                match read_tun.read_packet(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => {
                        if tun_tx.send(buf[..n].to_vec()).is_err() {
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
        drop(tun_tx);
    }

    if let Some(write_tun) = tun_opt.clone() {
        std::thread::spawn(move || {
            while let Some(pkt) = out_rx.blocking_recv() {
                if let Err(e) = write_tun.write_packet(&pkt) {
                    warn!("tun write: {e}");
                    break;
                }
            }
        });
    } else {
        drop(out_rx);
    }

    if args.test_bytes > 0 {
        endpoint.queue_packet(&vec![0u8; args.test_bytes])?;
        info!("queued {} test bytes", args.test_bytes);
    }

    let start = Instant::now();
    let raw_path = link.is_raw();
    let has_tun = tun_opt.is_some();
    let mut outstanding: HashMap<u16, Instant> = HashMap::new();
    let mut raw_sent: VecDeque<Instant> = VecDeque::new();
    let mut bucket = Bucket::new(args.qps);
    let mut ticker = tokio::time::interval(Duration::from_millis(2));
    let mut recv_buf = vec![0u8; 65535];
    let mut last_log = Instant::now();
    let mut last_adapt = Instant::now();
    let mut last_retx = endpoint.tunnel.tx.retransmits;
    let mut last_sent = endpoint.tunnel.tx.segments_sent;
    let mut last_decrypt_failures = 0u64;
    let mut last_decrypt_warn: Option<Instant> = None;
    let mut last_rx_data = Instant::now() - HOT_WINDOW;
    let idle_interval = Duration::from_secs(args.idle_ping_secs.max(1));
    let lazy_client = !args.no_lazy;
    let mut next_idle_ping = Duration::ZERO;
    let mut mux = ClientMux::new();
    let mut stream_events: HashMap<u32, mpsc::UnboundedSender<StreamEvent>> = HashMap::new();
    let mut health = LinkHealth::new();
    if let Some(addr) = socks_listening {
        info!("socks5 listening on {addr}");
    }

    loop {
        tokio::select! {
            Some(pkt) = tun_rx.recv() => {
                endpoint.queue_packet(&pkt)?;
            }
            cmd = socks_cmd_rx.recv(), if socks_listening.is_some() => {
                let Some(cmd) = cmd else {
                    warn!("socks command channel closed");
                    socks_listening = None;
                    continue;
                };
                match cmd {
                    ClientCommand::Open { stream_id, address, port, events } => {
                        match mux.open(stream_id, address, port) {
                            Ok(frames) => {
                                for frame in frames {
                                    endpoint.queue_record(CHANNEL_MUX, &frame)?;
                                }
                                stream_events.insert(stream_id, events);
                            }
                            Err(e) => {
                                let _ = events.send(StreamEvent::OpenFailed {
                                    reply: REPLY_GENERAL_FAILURE,
                                    reason: e.to_string(),
                                });
                            }
                        }
                    }
                    ClientCommand::Data { stream_id, data } => {
                        for frame in mux.on_local_data(stream_id, data) {
                            endpoint.queue_record(CHANNEL_MUX, &frame)?;
                        }
                    }
                    ClientCommand::Fin { stream_id, flags } => {
                        if let Some(frame) = mux.on_local_fin(stream_id, flags) {
                            endpoint.queue_record(CHANNEL_MUX, &frame)?;
                        }
                    }
                    ClientCommand::Consumed { stream_id, n } => {
                        if let Some(frame) = mux.on_local_consumed(stream_id, n) {
                            endpoint.queue_record(CHANNEL_MUX, &frame)?;
                        }
                    }
                    ClientCommand::Reset { stream_id, reason } => {
                        if let Some(frame) = mux.on_local_reset(stream_id, reason) {
                            endpoint.queue_record(CHANNEL_MUX, &frame)?;
                        }
                        stream_events.remove(&stream_id);
                    }
                    ClientCommand::Close { stream_id } => {
                        mux.remove(stream_id);
                        stream_events.remove(&stream_id);
                    }
                }
            }
            res = link.recv(&mut recv_buf) => {
                match res {
                    Ok(n) => {
                        health.ok();
                        let now = start.elapsed().as_secs_f64();
                        if raw_path {
                            raw_sent.pop_front();
                            match endpoint.on_raw_frame(&recv_buf[..n], now) {
                                Ok(records) => {
                                    if !records.packets.is_empty() || !records.mux.is_empty() {
                                        last_rx_data = Instant::now();
                                    }
                                    for pkt in records.packets {
                                        let _ = out_tx.send(pkt);
                                    }
                                    let frames =
                                        handle_mux_records(&mut mux, records.mux, &mut stream_events);
                                    for frame in frames {
                                        endpoint.queue_record(CHANNEL_MUX, &frame)?;
                                    }
                                    if args.test_bytes > 0
                                        && endpoint.bytes_out >= args.test_bytes as u64
                                    {
                                        info!("echo ok: {} bytes", endpoint.bytes_out);
                                        return Ok(());
                                    }
                                }
                                Err(e) => warn!("raw frame: {e}"),
                            }
                        } else {
                            if let Ok(msg) = Message::parse(&recv_buf[..n]) {
                                outstanding.remove(&msg.id);
                            }
                            match endpoint.client_on_response(&recv_buf[..n], now) {
                                Ok(event) => {
                                    if !event.packets.is_empty() || !event.mux.is_empty() {
                                        last_rx_data = Instant::now();
                                    }
                                    for pkt in event.packets {
                                        let _ = out_tx.send(pkt);
                                    }
                                    let frames =
                                        handle_mux_records(&mut mux, event.mux, &mut stream_events);
                                    for frame in frames {
                                        endpoint.queue_record(CHANNEL_MUX, &frame)?;
                                    }
                                    if args.test_bytes > 0
                                        && endpoint.bytes_out >= args.test_bytes as u64
                                    {
                                        info!("echo ok: {} bytes", endpoint.bytes_out);
                                        return Ok(());
                                    }
                                    if let Some(caps) = event.caps {
                                        if endpoint.auto_mode && mux.is_empty() {
                                            let chosen = apply_mode_limits(
                                                mode_for_path(path_kind, Some(caps)),
                                                args.max_hostname,
                                                args.max_fragment,
                                            );
                                            let code = mode_code_for(chosen.downstream);
                                            info!("caps: chosen mode {}", chosen.describe());
                                            if chosen != endpoint.mode {
                                                set_mode_logged(&mut endpoint, chosen, code)?;
                                            }
                                            endpoint.auto_mode = false;
                                            endpoint.next_caps_probe = f64::INFINITY;
                                        }
                                    }
                                }
                                Err(e) => warn!("response decode: {e}"),
                            }
                            if lazy_client && !link.is_tcp() {
                                next_idle_ping = start.elapsed() + idle_interval;
                            }
                        }
                        let failures = endpoint.tunnel.decrypt_failures;
                        if failures > last_decrypt_failures {
                            last_decrypt_failures = failures;
                            if last_decrypt_warn
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
                            {
                                warn!(
                                    "record decryption failed ({failures} total); check that --key matches the server"
                                );
                                last_decrypt_warn = Some(Instant::now());
                            }
                        }
                    }
                    Err(e) if raw_path && e.kind() == std::io::ErrorKind::InvalidData => {
                        debug!("raw recv: {e}");
                    }
                    Err(e) if link.is_tcp() => {
                        outstanding.clear();
                        health.reconnect(&mut link, link_target, &e).await?;
                    }
                    Err(e) => {
                        if !raw_path {
                            outstanding.clear();
                        }
                        health.error("link recv", &e)?;
                    }
                }
            }
            _ = ticker.tick() => {}
        }

        let now = start.elapsed();
        let now_s = now.as_secs_f64();
        if raw_path {
            while let Some(t) = raw_sent.front() {
                if t.elapsed() > Duration::from_secs(2) {
                    raw_sent.pop_front();
                } else {
                    break;
                }
            }
            let avail = args.window.saturating_sub(raw_sent.len());
            if endpoint.has_work(now_s) {
                let max = bucket.take(avail);
                if max > 0 {
                    let frames = endpoint.poll_raw_if_needed(now_s, max);
                    for frame in frames {
                        if let Err(e) = link.send_raw(&frame).await {
                            health.error("raw send", &e)?;
                            break;
                        }
                        raw_sent.push_back(Instant::now());
                        next_idle_ping = now + idle_interval;
                    }
                }
            } else if now >= next_idle_ping && avail > 0 && bucket.take(1) > 0 {
                let frame = endpoint.tunnel.control_frame(now_s);
                if let Err(e) = link.send_raw(&frame).await {
                    health.error("raw send", &e)?;
                } else {
                    raw_sent.push_back(Instant::now());
                    next_idle_ping = now + idle_interval;
                }
            }
        } else {
            outstanding.retain(|_, t| t.elapsed() < Duration::from_secs(5));
            let idle_path = lazy_client
                && !link.is_tcp()
                && !matches!(
                    endpoint.mode.downstream,
                    RdataEncoding::TxtBase32 | RdataEncoding::TxtBase64
                );
            let caps_due = endpoint.auto_mode && now_s >= endpoint.next_caps_probe;
            let auth_in_flight = endpoint.is_encrypted() && !endpoint.is_authenticated();
            let hot_rx = last_rx_data.elapsed() < HOT_WINDOW && (!mux.is_empty() || has_tun);
            let avail = args.window.saturating_sub(outstanding.len());
            let mut queries = Vec::new();
            if endpoint.has_work(now_s) || caps_due {
                let max_q = bucket.take(avail);
                if max_q > 0 {
                    queries = endpoint.client_poll_needed(now_s, max_q);
                }
            }
            if queries.is_empty() {
                let want_poll = if idle_path {
                    if hot_rx {
                        avail.min(8)
                    } else if (outstanding.is_empty()
                        && (!mux.is_empty() || has_tun || auth_in_flight))
                        || now >= next_idle_ping
                    {
                        avail.min(1)
                    } else {
                        0
                    }
                } else if hot_rx {
                    avail
                } else if now >= next_idle_ping {
                    avail.min(1)
                } else {
                    0
                };
                let max_q = bucket.take(want_poll);
                if max_q > 0 {
                    queries = endpoint.client_poll(now_s, max_q);
                }
            }
            if !queries.is_empty() {
                for q in queries {
                    if let Err(e) = link.send_dns(&q.wire).await {
                        if link.is_tcp() {
                            outstanding.clear();
                            health.reconnect(&mut link, link_target, &e).await?;
                        } else {
                            health.error("dns send", &e)?;
                        }
                        break;
                    }
                    outstanding.insert(q.id, Instant::now());
                }
                let next_wait = if idle_path {
                    idle_interval
                } else if !mux.is_empty()
                    || has_tun
                    || auth_in_flight
                    || endpoint.tunnel.tx.has_pending()
                    || !lazy_client
                {
                    ACTIVE_POLL_INTERVAL
                } else {
                    idle_interval
                };
                next_idle_ping = now + next_wait;
            }
        }

        if !raw_path && last_adapt.elapsed() >= Duration::from_secs(10) {
            let retx = endpoint.tunnel.tx.retransmits;
            let sent = endpoint.tunnel.tx.segments_sent;
            let dr = retx.saturating_sub(last_retx);
            let ds = sent.saturating_sub(last_sent).max(1);
            if dr * 20 > ds && mux.is_empty() && !endpoint.auth_started() {
                let next = downgrade(&endpoint.mode);
                if next != endpoint.mode {
                    info!(
                        "high retransmit rate ({dr}/{ds}); downgrading to {}",
                        next.describe()
                    );
                    set_mode_logged(&mut endpoint, next, mode_code_for(next.downstream))?;
                }
            }
            last_retx = retx;
            last_sent = sent;
            last_adapt = Instant::now();
        }

        if last_log.elapsed() >= Duration::from_secs(5) {
            last_log = Instant::now();
            info!(
                "path={} up={} down={} out={} in={} retx={} t/o={} fast={} mode={}",
                path_kind.name(),
                endpoint.bytes_in,
                endpoint.bytes_out,
                endpoint.packets_in,
                endpoint.packets_out,
                endpoint.tunnel.tx.retransmits,
                endpoint.tunnel.tx.timeouts,
                endpoint.tunnel.tx.fast_retx,
                if raw_path {
                    "raw".to_string()
                } else {
                    endpoint.mode.describe()
                }
            );
        }
    }
}
