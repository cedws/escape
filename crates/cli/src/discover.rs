use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use escape_core::{caps_probe_query, probe_modes};
use escape_proto::dns::{
    Message, Name, Question, RCODE_NOERROR, TYPE_A, TYPE_AAAA, TYPE_NS, encode_query,
};
use escape_proto::frame::Caps;
use escape_proto::mode::WireMode;
use escape_proto::name::{MODE_CODE_PROBE, session_label_code};
use escape_proto::wire::WireCodec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const RESOLVE_TIMEOUT: Duration = Duration::from_millis(800);
const DNS_PROBE_TIMEOUT: Duration = Duration::from_millis(450);
const RAW_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    Raw,
    DirectUdp,
    DirectTcp,
    ResolverUdp,
    ResolverTcp,
}

impl PathKind {
    pub fn is_raw(self) -> bool {
        matches!(self, PathKind::Raw)
    }

    pub fn is_tcp(self) -> bool {
        matches!(self, PathKind::DirectTcp | PathKind::ResolverTcp)
    }

    pub fn is_direct(self) -> bool {
        matches!(
            self,
            PathKind::Raw | PathKind::DirectUdp | PathKind::DirectTcp
        )
    }

    pub fn name(self) -> &'static str {
        match self {
            PathKind::Raw => "direct-raw-udp",
            PathKind::DirectUdp => "direct-dns-udp",
            PathKind::DirectTcp => "direct-dns-tcp",
            PathKind::ResolverUdp => "resolver-dns-udp",
            PathKind::ResolverTcp => "resolver-dns-tcp",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Selected {
    pub kind: PathKind,
    pub target: SocketAddr,
    pub caps: Option<Caps>,
    pub rtt: Duration,
}

impl Selected {
    pub fn describe(&self) -> String {
        format!(
            "{} target={} rtt={:.1}ms",
            self.kind.name(),
            self.target,
            self.rtt.as_secs_f64() * 1000.0
        )
    }
}

#[derive(Clone, Copy, Debug)]
enum Probe {
    Raw {
        target: SocketAddr,
        rtt: Duration,
    },
    Udp {
        target: SocketAddr,
        direct: bool,
        rtt: Duration,
        caps: Option<Caps>,
    },
    Tcp {
        target: SocketAddr,
        direct: bool,
        rtt: Duration,
        caps: Option<Caps>,
    },
}

impl Probe {
    fn rtt(&self) -> Duration {
        match self {
            Probe::Raw { rtt, .. } | Probe::Udp { rtt, .. } | Probe::Tcp { rtt, .. } => *rtt,
        }
    }

    fn direct(&self) -> bool {
        match self {
            Probe::Raw { .. } => true,
            Probe::Udp { direct, .. } | Probe::Tcp { direct, .. } => *direct,
        }
    }
}

pub async fn select_path(
    domain: &Name,
    resolver: SocketAddr,
    server: Option<SocketAddr>,
    session: [u8; 4],
    allow_raw: bool,
) -> Selected {
    let direct_port = server.map(|s| s.port()).unwrap_or(53);
    let mut direct_ips: Vec<IpAddr> = Vec::new();
    if let Some(server) = server {
        direct_ips.push(server.ip());
    } else {
        direct_ips = discover_direct_ips(domain, resolver).await;
    }
    direct_ips.sort();
    direct_ips.dedup();
    direct_ips.truncate(6);

    let mut set = tokio::task::JoinSet::new();

    if allow_raw {
        for ip in &direct_ips {
            let target = SocketAddr::new(*ip, direct_port);
            set.spawn(async move {
                probe_raw(target, session)
                    .await
                    .map(|rtt| Probe::Raw { target, rtt })
            });
        }
    }

    for ip in &direct_ips {
        let target = SocketAddr::new(*ip, direct_port);
        let d = domain.clone();
        set.spawn(async move { probe_dns_udp(&d, target, session, true).await });
        let d = domain.clone();
        set.spawn(async move { probe_dns_tcp(&d, target, session, true).await });
    }

    {
        let d = domain.clone();
        set.spawn(async move { probe_dns_udp(&d, resolver, session, false).await });
        let d = domain.clone();
        set.spawn(async move { probe_dns_tcp(&d, resolver, session, false).await });
    }

    let mut probes = Vec::new();
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Some(Probe::Raw { target, rtt })) => {
                set.abort_all();
                return Selected {
                    kind: PathKind::Raw,
                    target,
                    caps: None,
                    rtt,
                };
            }
            Ok(Some(p)) => probes.push(p),
            _ => {}
        }
    }

    let direct = probes
        .iter()
        .filter(|p| p.direct())
        .min_by_key(|p| p.rtt())
        .copied();
    let via_resolver = probes
        .iter()
        .filter(|p| !p.direct())
        .min_by_key(|p| p.rtt())
        .copied();

    let chosen = match (direct, via_resolver) {
        (Some(d), Some(r)) if d.rtt() <= r.rtt().mul_f64(2.0) => d,
        (Some(d), None) => d,
        (None, Some(r)) => r,
        (Some(_), Some(r)) => r,
        (None, None) => {
            return Selected {
                kind: PathKind::ResolverUdp,
                target: resolver,
                caps: None,
                rtt: Duration::ZERO,
            };
        }
    };

    match chosen {
        Probe::Raw { target, rtt } => Selected {
            kind: PathKind::Raw,
            target,
            caps: None,
            rtt,
        },
        Probe::Udp {
            target,
            direct,
            rtt,
            caps,
        } => Selected {
            kind: if direct {
                PathKind::DirectUdp
            } else {
                PathKind::ResolverUdp
            },
            target,
            caps,
            rtt,
        },
        Probe::Tcp {
            target,
            direct,
            rtt,
            caps,
        } => Selected {
            kind: if direct {
                PathKind::DirectTcp
            } else {
                PathKind::ResolverTcp
            },
            target,
            caps,
            rtt,
        },
    }
}

async fn discover_direct_ips(domain: &Name, resolver: SocketAddr) -> Vec<IpAddr> {
    let (a, aaaa, ns) = tokio::join!(
        dns_udp_query(resolver, domain, TYPE_A, RESOLVE_TIMEOUT),
        dns_udp_query(resolver, domain, TYPE_AAAA, RESOLVE_TIMEOUT),
        dns_udp_query(resolver, domain, TYPE_NS, RESOLVE_TIMEOUT),
    );
    let mut ips = Vec::new();
    for wire in [a, aaaa].into_iter().flatten() {
        ips.extend(parse_ips(&wire));
    }

    if let Ok(wire) = ns {
        ips.extend(parse_ips(&wire));
        let mut names = ns_names(&wire);
        names.truncate(4);
        let mut set = tokio::task::JoinSet::new();
        for name in names {
            set.spawn(async move { resolve_ips(&name, resolver).await });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(v) = res {
                ips.extend(v);
            }
        }
    }

    let mut seen = HashSet::new();
    ips.retain(|ip| seen.insert(*ip));
    ips
}

async fn resolve_ips(name: &Name, resolver: SocketAddr) -> Vec<IpAddr> {
    let (a, aaaa) = tokio::join!(
        dns_udp_query(resolver, name, TYPE_A, RESOLVE_TIMEOUT),
        dns_udp_query(resolver, name, TYPE_AAAA, RESOLVE_TIMEOUT),
    );
    let mut ips = Vec::new();
    if let Ok(wire) = a {
        ips.extend(parse_ips(&wire));
    }
    if let Ok(wire) = aaaa {
        ips.extend(parse_ips(&wire));
    }
    ips
}

fn parse_ips(wire: &[u8]) -> Vec<IpAddr> {
    let Ok(msg) = Message::parse(wire) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for rec in msg.answers.iter().chain(msg.additional.iter()) {
        match rec.rtype {
            TYPE_A if rec.rdata.len() == 4 => {
                out.push(IpAddr::from([
                    rec.rdata[0],
                    rec.rdata[1],
                    rec.rdata[2],
                    rec.rdata[3],
                ]));
            }
            TYPE_AAAA if rec.rdata.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&rec.rdata);
                out.push(IpAddr::from(b));
            }
            _ => {}
        }
    }
    out
}

fn ns_names(wire: &[u8]) -> Vec<Name> {
    let mut out = Vec::new();
    if wire.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let an = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        if Name::decode(wire, &mut pos).is_err() || pos + 4 > wire.len() {
            return out;
        }
        pos += 4;
    }
    for _ in 0..an {
        if Name::decode(wire, &mut pos).is_err() || pos + 10 > wire.len() {
            break;
        }
        let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
        let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > wire.len() {
            break;
        }
        if rtype == TYPE_NS {
            let mut p = pos;
            if let Ok(name) = Name::decode(wire, &mut p) {
                out.push(name);
            }
        }
        pos += rdlen;
    }
    out
}

async fn dns_udp_query(
    target: SocketAddr,
    name: &Name,
    qtype: u16,
    wait: Duration,
) -> io::Result<Vec<u8>> {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(target).await?;
    let id = rand::random::<u16>();
    let wire = encode_query(id, &[Question::new(name.clone(), qtype)], None, true);
    sock.send(&wire).await?;
    let mut buf = vec![0u8; 65535];
    let n = timeout(wait, sock.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns query timeout"))??;
    let msg = Message::parse(&buf[..n]).map_err(|e| io::Error::other(e.to_string()))?;
    if msg.id != id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns id mismatch",
        ));
    }
    Ok(buf[..n].to_vec())
}

async fn probe_dns_udp(
    domain: &Name,
    target: SocketAddr,
    session: [u8; 4],
    direct: bool,
) -> Option<Probe> {
    let mut fallback = None;
    let mut buf = vec![0u8; 65535];
    for mode in probe_modes() {
        let Some((id, wire, _)) = caps_probe_query(domain, &session, mode) else {
            continue;
        };
        let bind = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = UdpSocket::bind(bind).await.ok()?;
        sock.connect(target).await.ok()?;
        let start = Instant::now();
        sock.send(&wire).await.ok()?;
        let Ok(Ok(n)) = timeout(DNS_PROBE_TIMEOUT, sock.recv(&mut buf)).await else {
            continue;
        };
        let rtt = start.elapsed();
        let Ok(msg) = Message::parse(&buf[..n]) else {
            continue;
        };
        if msg.id != id || msg.rcode() != RCODE_NOERROR {
            continue;
        }
        let codec = WireCodec::new(
            domain.clone(),
            WireMode::fallback(),
            session_label_code(&session, MODE_CODE_PROBE),
        );
        let caps = codec.decode_response(&msg).ok().and_then(|d| d.caps);
        if caps.is_some() {
            return Some(Probe::Udp {
                target,
                direct,
                rtt,
                caps,
            });
        }
        fallback.get_or_insert(rtt);
    }
    fallback.map(|rtt| Probe::Udp {
        target,
        direct,
        rtt,
        caps: None,
    })
}

async fn probe_dns_tcp(
    domain: &Name,
    target: SocketAddr,
    session: [u8; 4],
    direct: bool,
) -> Option<Probe> {
    let mut fallback = None;
    for mode in probe_modes() {
        let Some((id, wire, _)) = caps_probe_query(domain, &session, mode) else {
            continue;
        };
        let Ok(len) = u16::try_from(wire.len()) else {
            continue;
        };
        let start = Instant::now();
        let Ok(stream) = timeout(DNS_PROBE_TIMEOUT, TcpStream::connect(target)).await else {
            continue;
        };
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        if stream.write_all(&len.to_be_bytes()).await.is_err()
            || stream.write_all(&wire).await.is_err()
        {
            continue;
        }
        let mut len_buf = [0u8; 2];
        let Ok(Ok(_)) = timeout(DNS_PROBE_TIMEOUT, stream.read_exact(&mut len_buf)).await else {
            continue;
        };
        let n = u16::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; n];
        let Ok(Ok(_)) = timeout(DNS_PROBE_TIMEOUT, stream.read_exact(&mut buf)).await else {
            continue;
        };
        let rtt = start.elapsed();
        let Ok(msg) = Message::parse(&buf) else {
            continue;
        };
        if msg.id != id || msg.rcode() != RCODE_NOERROR {
            continue;
        }
        let codec = WireCodec::new(
            domain.clone(),
            WireMode::fallback(),
            session_label_code(&session, MODE_CODE_PROBE),
        );
        let caps = codec.decode_response(&msg).ok().and_then(|d| d.caps);
        if caps.is_some() {
            return Some(Probe::Tcp {
                target,
                direct,
                rtt,
                caps,
            });
        }
        fallback.get_or_insert(rtt);
    }
    fallback.map(|rtt| Probe::Tcp {
        target,
        direct,
        rtt,
        caps: None,
    })
}

async fn probe_raw(target: SocketAddr, session: [u8; 4]) -> Option<Duration> {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(target).await.ok()?;
    let padding = vec![0u8; 1000];
    let frame = escape_proto::Frame {
        kind: escape_proto::FrameKind::Ping,
        flags: 0,
        seq: 0,
        ack: 0,
        sack: 0,
        window: 128,
        ack_delay: 0,
        payload: &padding,
    }
    .encode();
    let packet = escape_proto::raw::encode(&session, &frame);
    let mut successes = 0usize;
    let mut best = None;
    for _ in 0..3 {
        let start = Instant::now();
        if sock.send(&packet).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 2048];
        let Ok(Ok(n)) = timeout(RAW_PROBE_TIMEOUT, sock.recv(&mut buf)).await else {
            continue;
        };
        let Some((got, _)) = escape_proto::raw::decode(&buf[..n]) else {
            continue;
        };
        if got != session {
            continue;
        }
        successes += 1;
        let rtt = start.elapsed();
        best = Some(best.map_or(rtt, |b: Duration| b.min(rtt)));
    }
    if successes >= 2 { best } else { None }
}

pub fn system_resolver() -> Option<SocketAddr> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("scutil").arg("--dns").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let line = line.trim();
                if !line.starts_with("nameserver[") {
                    continue;
                }
                if let Some((_, value)) = line.split_once(':') {
                    if let Ok(ip) = value.trim().parse::<IpAddr>() {
                        return Some(SocketAddr::new(ip, 53));
                    }
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("nameserver") {
                    if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                        return Some(SocketAddr::new(ip, 53));
                    }
                }
            }
        }
    }
    None
}

pub fn with_default_port(s: &str) -> String {
    if s.parse::<SocketAddr>().is_ok() {
        return s.to_string();
    }
    if s.contains(':') && !s.starts_with('[') {
        format!("[{s}]:53")
    } else {
        format!("{s}:53")
    }
}

pub async fn resolve_addr(s: &str) -> io::Result<SocketAddr> {
    tokio::net::lookup_host(with_default_port(s))
        .await?
        .next()
        .ok_or_else(|| io::Error::other("cannot resolve address"))
}
