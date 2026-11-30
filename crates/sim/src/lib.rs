use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

use escape_core::{Endpoint, mode_code_for};
use escape_proto::dns::Name;
use escape_proto::mode::{MAX_UDP_PAYLOAD, RecordType, Transport, WireMode};
use escape_proto::name::NameEncoding;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

#[derive(Clone, Debug)]
pub struct LinkConfig {
    pub rtt_ms: f64,
    pub loss: f64,
    pub link_mbps: f64,
    pub resolver_qps: f64,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            rtt_ms: 20.0,
            loss: 0.0,
            link_mbps: 100.0,
            resolver_qps: 0.0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SimConfig {
    pub domain: String,
    pub link: LinkConfig,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub max_seconds: f64,
    pub tcp_supported: bool,
    pub edns_supported: bool,
    pub null_supported: bool,
    pub case_preserved: bool,
    pub opt_forwarded: bool,
    pub multiq_supported: bool,
    pub max_udp_payload: u16,
    pub seed: u64,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            domain: "t.example.com".into(),
            link: LinkConfig::default(),
            down_bytes: 2 * 1024 * 1024,
            up_bytes: 1024 * 1024,
            max_seconds: 120.0,
            tcp_supported: true,
            edns_supported: true,
            null_supported: true,
            case_preserved: true,
            opt_forwarded: true,
            multiq_supported: true,
            max_udp_payload: 4096,
            seed: 1,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ModeCase {
    pub name: String,
    pub mode: WireMode,
    pub window: usize,
    pub cwnd: usize,
}

#[derive(Clone, Debug)]
pub struct SimResult {
    pub name: String,
    pub mode: String,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub elapsed_s: f64,
    pub down_mbps: f64,
    pub up_mbps: f64,
    pub queries: u64,
    pub responses: u64,
    pub wire_bytes: u64,
    pub retransmits: u64,
    pub timeouts: u64,
    pub fast_retx: u64,
    pub loss_events: u64,
    pub overhead: f64,
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dir {
    Query,
    Response,
}

#[derive(Debug)]
struct Event {
    at: u64,
    seq: u64,
    dir: Dir,
    wire: Vec<u8>,
}

impl PartialEq for Event {
    fn eq(&self, other: &Self) -> bool {
        (self.at, self.seq) == (other.at, other.seq)
    }
}
impl Eq for Event {}
impl PartialOrd for Event {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Event {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.at, self.seq).cmp(&(other.at, other.seq))
    }
}

pub fn mode_supported(mode: &WireMode, cfg: &SimConfig) -> Result<(), String> {
    if mode.transport == Transport::Tcp && !cfg.tcp_supported {
        return Err("tcp unsupported".into());
    }
    if mode.edns && !cfg.edns_supported {
        return Err("edns unsupported".into());
    }
    if mode.record == RecordType::Null && !cfg.null_supported {
        return Err("null unsupported".into());
    }
    if mode.upstream != NameEncoding::Base32 && !cfg.case_preserved {
        return Err("mixed case/high-byte names stripped".into());
    }
    if mode.opt_options && !cfg.opt_forwarded {
        return Err("edns options stripped".into());
    }
    if mode.multi_question > 1 && !cfg.multiq_supported {
        return Err("qdcount>1 rejected".into());
    }
    if mode.record == RecordType::Srv
        || mode.record == RecordType::Mx
        || mode.record == RecordType::Cname
    {
        return Err("name-rdata records not implemented".into());
    }
    Ok(())
}

fn effective_mode(mode: &WireMode, cfg: &SimConfig) -> WireMode {
    let mut m = *mode;
    if m.transport == Transport::Udp && m.edns {
        m.udp_payload = m
            .udp_payload
            .min(cfg.max_udp_payload)
            .clamp(512, MAX_UDP_PAYLOAD);
    }
    m
}

pub fn run(case: &ModeCase, cfg: &SimConfig) -> Result<SimResult, String> {
    mode_supported(&case.mode, cfg)?;
    let mode = effective_mode(&case.mode, cfg);
    let domain = Name::from_dotted(&cfg.domain).map_err(|e| e.to_string())?;
    let session = [0x12, 0x34, 0x56, 0x78];
    let mode_code = mode_code_for(mode.downstream);

    let mut client = Endpoint::client(domain.clone(), session, mode).map_err(|e| e.to_string())?;
    client.set_max_cwnd(case.cwnd);
    client
        .set_mode(mode, mode_code)
        .map_err(|e| e.to_string())?;
    client.auto_mode = false;
    client.next_caps_probe = f64::INFINITY;

    let mut server = Endpoint::server(domain, session, mode).map_err(|e| e.to_string())?;
    server.set_max_cwnd(case.cwnd);
    server.auto_mode = false;
    server.next_caps_probe = f64::INFINITY;

    queue_bulk(&mut client, cfg.up_bytes, 1200)?;
    queue_bulk(&mut server, cfg.down_bytes, 1200)?;

    let mut rng = StdRng::seed_from_u64(cfg.seed);
    let rtt_us = (cfg.link.rtt_ms.max(0.1) * 1000.0) as u64;
    let mut sched = Scheduler {
        heap: BinaryHeap::new(),
        seq: 0,
        rtt_us,
        qps: cfg.link.resolver_qps,
        resolver_next_us: 0,
        loss: cfg.link.loss,
        loss_events: 0,
        link_mbps: cfg.link.link_mbps,
    };
    let mut now_us = 0u64;
    let mut queries = 0u64;
    let mut responses = 0u64;
    let mut wire_bytes = 0u64;
    let max_us = (cfg.max_seconds * 1e6) as u64;
    let mut down_done_us: Option<u64> = None;
    let mut up_done_us: Option<u64> = None;

    loop {
        while sched.heap.peek().is_some_and(|e| e.0.at <= now_us) {
            let Some(Reverse(ev)) = sched.heap.pop() else {
                break;
            };
            let now_s = now_us as f64 / 1e6;
            match ev.dir {
                Dir::Query => {
                    queries += 1;
                    if let Ok(reply) = server.server_on_query(&ev.wire, now_s, mode.transport) {
                        responses += 1;
                        wire_bytes += reply.wire.len() as u64;
                        sched.schedule(Dir::Response, reply.wire, now_us, &mut rng);
                    }
                }
                Dir::Response => {
                    let _ = client.client_on_response(&ev.wire, now_s);
                }
            }
        }

        if down_done_us.is_none() && client.bytes_out >= cfg.down_bytes {
            down_done_us = Some(now_us);
        }
        if up_done_us.is_none() && server.bytes_out >= cfg.up_bytes {
            up_done_us = Some(now_us);
        }
        if done(cfg, &client, &server) || now_us >= max_us {
            break;
        }

        let max_q = case.window.saturating_sub(sched.heap.len());
        if max_q > 0 {
            let queries_out = client.client_poll(now_us as f64 / 1e6, max_q);
            for q in queries_out {
                wire_bytes += q.wire.len() as u64;
                sched.schedule(Dir::Query, q.wire, now_us, &mut rng);
            }
        }

        let next = sched.heap.peek().map(|e| e.0.at).unwrap_or(now_us + 1000);
        now_us = next.max(now_us + 1);
    }
    let loss_events = sched.loss_events;

    let elapsed = (now_us as f64 / 1e6).max(0.001);
    let complete = done(cfg, &client, &server);
    let down_bytes = client.bytes_out.min(cfg.down_bytes);
    let up_bytes = server.bytes_out.min(cfg.up_bytes);
    let retransmits = client.tunnel.tx.retransmits + server.tunnel.tx.retransmits;
    let timeouts = client.tunnel.tx.timeouts + server.tunnel.tx.timeouts;
    let fast_retx = client.tunnel.tx.fast_retx + server.tunnel.tx.fast_retx;
    let payload = (down_bytes + up_bytes).max(1);
    let down_elapsed = down_done_us
        .map(|t| t as f64 / 1e6)
        .unwrap_or(elapsed)
        .max(0.001);
    let up_elapsed = up_done_us
        .map(|t| t as f64 / 1e6)
        .unwrap_or(elapsed)
        .max(0.001);
    Ok(SimResult {
        name: case.name.clone(),
        mode: mode.describe(),
        down_bytes,
        up_bytes,
        elapsed_s: elapsed,
        down_mbps: if cfg.down_bytes == 0 {
            0.0
        } else {
            down_bytes as f64 * 8.0 / down_elapsed / 1e6
        },
        up_mbps: if cfg.up_bytes == 0 {
            0.0
        } else {
            up_bytes as f64 * 8.0 / up_elapsed / 1e6
        },
        queries,
        responses,
        wire_bytes,
        retransmits,
        timeouts,
        fast_retx,
        loss_events,
        overhead: wire_bytes as f64 / payload as f64,
        complete,
    })
}

fn done(cfg: &SimConfig, client: &Endpoint, server: &Endpoint) -> bool {
    client.bytes_out >= cfg.down_bytes && server.bytes_out >= cfg.up_bytes
}

struct Scheduler {
    heap: BinaryHeap<Reverse<Event>>,
    seq: u64,
    rtt_us: u64,
    qps: f64,
    resolver_next_us: u64,
    loss: f64,
    loss_events: u64,
    link_mbps: f64,
}

impl Scheduler {
    fn ser_us(&self, len: usize) -> u64 {
        if self.link_mbps <= 0.0 {
            0
        } else {
            (len as f64 * 8.0 / self.link_mbps) as u64
        }
    }

    fn schedule(&mut self, dir: Dir, wire: Vec<u8>, base_us: u64, rng: &mut StdRng) {
        let mut at = base_us + self.rtt_us / 2 + self.ser_us(wire.len());
        if dir == Dir::Query && self.qps > 0.0 {
            at = at.max(self.resolver_next_us);
            self.resolver_next_us = at + (1e6 / self.qps) as u64;
        }
        if self.loss > 0.0 && rng.random::<f64>() < self.loss {
            self.loss_events += 1;
            return;
        }
        self.seq += 1;
        let seq = self.seq;
        self.heap.push(Reverse(Event { at, seq, dir, wire }));
    }
}

fn queue_bulk(ep: &mut Endpoint, total: u64, packet_size: usize) -> Result<(), String> {
    let mut queued = 0u64;
    while queued < total {
        let n = packet_size.min((total - queued) as usize);
        let pkt = vec![0u8; n];
        ep.queue_packet(&pkt).map_err(|e| e.to_string())?;
        queued += n as u64;
    }
    Ok(())
}

pub fn default_cases() -> Vec<ModeCase> {
    vec![
        ModeCase {
            name: "iodine-like".into(),
            mode: WireMode::fallback(),
            window: 1,
            cwnd: 1,
        },
        ModeCase {
            name: "pipelined-txt-512".into(),
            mode: WireMode::fallback().with_multi_question(1),
            window: 128,
            cwnd: 128,
        },
        ModeCase {
            name: "pipelined-txt-1232".into(),
            mode: WireMode::udp_txt(1232),
            window: 128,
            cwnd: 128,
        },
        ModeCase {
            name: "pipelined-null-1232".into(),
            mode: WireMode::udp_null(1232),
            window: 128,
            cwnd: 128,
        },
        ModeCase {
            name: "pipelined-null-4096".into(),
            mode: WireMode::udp_null(4096),
            window: 128,
            cwnd: 128,
        },
        ModeCase {
            name: "tcp-pipelined".into(),
            mode: WireMode::tcp(),
            window: 128,
            cwnd: 128,
        },
        ModeCase {
            name: "tcp+multiq+opt".into(),
            mode: WireMode::direct_tcp()
                .with_multi_question(2)
                .with_opt_options(512, 512),
            window: 128,
            cwnd: 128,
        },
    ]
}

pub fn run_matrix(cfg: &SimConfig, cases: &[ModeCase]) -> Vec<SimResult> {
    let mut out = Vec::new();
    for case in cases {
        if let Ok(r) = run(case, cfg) {
            out.push(r);
        }
    }
    out
}

pub fn print_table(results: &[SimResult]) {
    println!(
        "{:<20} {:<38} {:>9} {:>9} {:>8} {:>7} {:>6} {:>6} {:>7} {:>6}",
        "case",
        "wire mode",
        "down Mbps",
        "up Mbps",
        "overhead",
        "qps",
        "retx",
        "t/o",
        "fast",
        "done"
    );
    for r in results {
        println!(
            "{:<20} {:<38} {:>9.3} {:>9.3} {:>8.2} {:>7.0} {:>6} {:>6} {:>7} {:>6}",
            r.name,
            r.mode,
            r.down_mbps,
            r.up_mbps,
            r.overhead,
            r.queries as f64 / r.elapsed_s,
            r.retransmits,
            r.timeouts,
            r.fast_retx,
            if r.complete { "yes" } else { "no" }
        );
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn json(results: &[SimResult]) -> String {
    let mut out = String::from("[\n");
    for (i, r) in results.iter().enumerate() {
        out.push_str(&format!(
            "  {{\"case\":\"{}\",\"mode\":\"{}\",\"down_mbps\":{:.4},\"up_mbps\":{:.4},\"overhead\":{:.4},\"retransmits\":{},\"loss_events\":{},\"elapsed_s\":{:.4},\"complete\":{}}}{}\n",
            escape_json(&r.name),
            escape_json(&r.mode),
            r.down_mbps,
            r.up_mbps,
            r.overhead,
            r.retransmits,
            r.loss_events,
            r.elapsed_s,
            r.complete,
            if i + 1 == results.len() { "" } else { "," }
        ));
    }
    out.push(']');
    out
}

pub fn csv(results: &[SimResult]) -> String {
    let mut out = String::from(
        "case,mode,down_mbps,up_mbps,overhead,queries,responses,retransmits,loss_events,elapsed_s,complete\n",
    );
    for r in results {
        out.push_str(&format!(
            "{},{},{:.4},{:.4},{:.4},{},{},{},{},{:.4},{}\n",
            r.name,
            r.mode,
            r.down_mbps,
            r.up_mbps,
            r.overhead,
            r.queries,
            r.responses,
            r.retransmits,
            r.loss_events,
            r.elapsed_s,
            r.complete
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipelining_beats_stop_and_wait() {
        let cfg = SimConfig {
            down_bytes: 256 * 1024,
            up_bytes: 64 * 1024,
            max_seconds: 120.0,
            link: LinkConfig {
                rtt_ms: 40.0,
                loss: 0.0,
                link_mbps: 0.0,
                resolver_qps: 0.0,
            },
            ..Default::default()
        };
        let cases = default_cases();
        let slow = run(&cases[0], &cfg).unwrap();
        let fast = run(&cases[1], &cfg).unwrap();
        assert!(
            fast.down_mbps > slow.down_mbps * 1.5,
            "{} vs {}",
            fast.down_mbps,
            slow.down_mbps
        );
    }

    #[test]
    fn edns_beats_512() {
        let cfg = SimConfig {
            down_bytes: 256 * 1024,
            up_bytes: 0,
            max_seconds: 120.0,
            link: LinkConfig {
                rtt_ms: 20.0,
                loss: 0.0,
                link_mbps: 0.0,
                resolver_qps: 0.0,
            },
            ..Default::default()
        };
        let cases = default_cases();
        let small = run(&cases[1], &cfg).unwrap();
        let big = run(&cases[3], &cfg).unwrap();
        assert!(
            big.down_mbps > small.down_mbps * 2.0,
            "{} vs {}",
            big.down_mbps,
            small.down_mbps
        );
    }
}
