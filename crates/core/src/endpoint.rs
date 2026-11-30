use std::collections::VecDeque;

use escape_proto::Tunnel;
use escape_proto::crypto::{Key, derive_session_keys};
use escape_proto::dns::{Message, Name};
use escape_proto::frame::{
    CAP_CASE_OK, CAP_EDNS_SEEN, CAP_MULTIQ_SEEN, CAP_OPT_FORWARDED, CAP_RAW_NAME_OK, CAP_TCP, Caps,
    FRAME_HEADER_LEN, FrameKind, decode_frame,
};
use escape_proto::mode::{MAX_UDP_PAYLOAD, RdataEncoding, RecordType, Transport, WireMode};
use escape_proto::name::{MODE_CODE_AUTO, MODE_CODE_PROBE, NameEncoding, session_label_code};
use escape_proto::reliable::{CHANNEL_AUTH, CHANNEL_MUX, CHANNEL_TUN};
use escape_proto::wire::{DecodedQuery, OPT_FRAME_CODE, WireCodec, WireError, caps_frame};
use rand::Rng;

const AUTH_HELLO: u8 = 1;
const AUTH_CHALLENGE: u8 = 2;
const AUTH_FINISH: u8 = 3;
const AUTH_NONCE_LEN: usize = 16;
const MAX_PENDING_RECORDS: usize = 4096;

fn random_nonce() -> [u8; AUTH_NONCE_LEN] {
    let mut nonce = [0u8; AUTH_NONCE_LEN];
    rand::rng().fill(&mut nonce);
    nonce
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("dns: {0}")]
    Dns(#[from] escape_proto::dns::DnsError),
    #[error("wire: {0}")]
    Wire(#[from] WireError),
    #[error("frame: {0}")]
    Frame(#[from] escape_proto::frame::FrameError),
    #[error("no session id in query")]
    NoSession,
    #[error("mode has no upstream capacity")]
    NoUpstreamCapacity,
    #[error("mode has no downstream capacity")]
    NoDownstreamCapacity,
    #[error("cannot change mode while authenticated")]
    AuthActive,
}

#[derive(Clone, Debug)]
pub struct Query {
    pub id: u16,
    pub wire: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct EndpointRecords {
    pub packets: Vec<Vec<u8>>,
    pub mux: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct ClientEvent {
    pub packets: Vec<Vec<u8>>,
    pub mux: Vec<Vec<u8>>,
    pub caps: Option<Caps>,
}

#[derive(Clone, Debug)]
pub struct ServerReply {
    pub wire: Vec<u8>,
    pub session: Option<[u8; 4]>,
    pub caps: Option<Caps>,
    pub packets: Vec<Vec<u8>>,
    pub mux: Vec<Vec<u8>>,
    pub frames_sent: usize,
    pub deferred: bool,
}

#[derive(Clone, Debug)]
pub struct ServerQuery {
    pub dq: DecodedQuery,
    pub caps: Option<Caps>,
    pub packets: Vec<Vec<u8>>,
    pub mux: Vec<Vec<u8>>,
    pub transport: Transport,
}

pub struct Endpoint {
    pub role: Role,
    pub tunnel: Tunnel,
    pub domain: Name,
    pub session: [u8; 4],
    pub mode: WireMode,
    pub mode_code: u8,
    pub codec: WireCodec,
    pub caps: Option<Caps>,
    pub caps_nonce: u32,
    pub next_caps_probe: f64,
    pub caps_probe_interval: f64,
    pub max_cwnd: usize,
    pub probe_modes: Vec<WireMode>,
    pub probe_index: usize,
    pub auto_mode: bool,
    pub direct_tcp: bool,
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    key: Option<Key>,
    authenticated: bool,
    auth_nonce: Option<[u8; AUTH_NONCE_LEN]>,
    server_nonce: Option<[u8; AUTH_NONCE_LEN]>,
    pending: VecDeque<(u8, Vec<u8>)>,
}

impl Endpoint {
    pub fn client(domain: Name, session: [u8; 4], mode: WireMode) -> Result<Self, CoreError> {
        Self::new(Role::Client, domain, session, mode, MODE_CODE_AUTO)
    }

    pub fn server(domain: Name, session: [u8; 4], mode: WireMode) -> Result<Self, CoreError> {
        Self::new(Role::Server, domain, session, mode, MODE_CODE_AUTO)
    }

    fn new(
        role: Role,
        domain: Name,
        session: [u8; 4],
        mode: WireMode,
        mode_code: u8,
    ) -> Result<Self, CoreError> {
        let label = session_label_code(&session, mode_code);
        let codec = WireCodec::new(domain.clone(), mode, label.clone());
        let seg = Self::seg_size_for(role, &mode, &domain, label.len())?;
        let mut tunnel = Tunnel::new(seg, 128);
        tunnel.set_auth_context(session, role == Role::Client);
        Ok(Self {
            role,
            tunnel,
            domain,
            session,
            mode,
            mode_code,
            codec,
            caps: None,
            caps_nonce: rand::random(),
            next_caps_probe: 0.0,
            caps_probe_interval: 0.5,
            max_cwnd: 128,
            probe_modes: probe_modes(),
            probe_index: 0,
            auto_mode: true,
            direct_tcp: false,
            packets_in: 0,
            packets_out: 0,
            bytes_in: 0,
            bytes_out: 0,
            key: None,
            authenticated: false,
            auth_nonce: None,
            server_nonce: None,
            pending: VecDeque::new(),
        })
    }

    fn seg_size_for(
        role: Role,
        mode: &WireMode,
        domain: &Name,
        session_label_len: usize,
    ) -> Result<usize, CoreError> {
        let seg = match role {
            Role::Client => mode.upstream_frame_capacity(domain, session_label_len),
            Role::Server => mode.downstream_frame_capacity(255, 1, 0),
        };
        if seg <= FRAME_HEADER_LEN {
            return Err(match role {
                Role::Client => CoreError::NoUpstreamCapacity,
                Role::Server => CoreError::NoDownstreamCapacity,
            });
        }
        Ok(seg - FRAME_HEADER_LEN)
    }

    /// Switches to a new wire mode, which needs a new tunnel sized for it.
    ///
    /// The peer keeps its sequence state per session, so a client whose tunnel
    /// has already carried traffic moves to a fresh random session id; the
    /// server then starts a matching fresh endpoint. Data still queued or in
    /// flight on the old tunnel is discarded in that case. A tunnel that has
    /// not sent or received anything keeps its session and its queued data.
    pub fn set_mode(&mut self, mode: WireMode, mode_code: u8) -> Result<(), CoreError> {
        if self.key.is_some() && self.auth_nonce.is_some() {
            return Err(CoreError::AuthActive);
        }
        let used = self.tunnel_used();
        let session = if used && self.role == Role::Client {
            rand::random()
        } else {
            self.session
        };
        let label = session_label_code(&session, mode_code);
        let seg = Self::seg_size_for(self.role, &mode, &self.domain, label.len())?;
        let carried = if used {
            None
        } else {
            self.tunnel.tx.take_unsent()
        };
        self.session = session;
        self.mode = mode;
        self.mode_code = mode_code;
        self.codec = WireCodec::new(self.domain.clone(), mode, label);
        self.tunnel = Tunnel::new(seg, self.max_cwnd);
        self.tunnel
            .set_auth_context(self.session, self.role == Role::Client);
        self.tunnel.set_master_key(self.key.clone());
        if let Some(bytes) = carried {
            self.tunnel.tx.push_bytes(&bytes);
        }
        Ok(())
    }

    pub fn tunnel_used(&self) -> bool {
        self.tunnel.tx.segments_sent > 0
            || self.tunnel.rx.bytes_received > 0
            || self.tunnel.rx.buffered() > 0
    }

    pub fn set_key(&mut self, key: Option<Key>) {
        self.key = key;
        self.authenticated = false;
        self.auth_nonce = None;
        self.server_nonce = None;
        self.pending.clear();
        self.tunnel.set_master_key(self.key.clone());
    }

    pub fn is_encrypted(&self) -> bool {
        self.key.is_some()
    }

    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    pub fn auth_started(&self) -> bool {
        self.auth_nonce.is_some()
    }

    pub fn has_work(&self, now: f64) -> bool {
        let needs_auth = self.role == Role::Client
            && self.key.is_some()
            && !self.authenticated
            && !self.auto_mode
            && self.auth_nonce.is_none();
        needs_auth || self.tunnel.has_work(now)
    }

    pub fn set_max_cwnd(&mut self, cwnd: usize) {
        self.max_cwnd = cwnd.clamp(1, 128);
        self.tunnel.tx.set_max_cwnd(self.max_cwnd);
    }

    pub fn set_raw_mode(&mut self, seg_size: usize) {
        self.tunnel.tx.set_seg_size(seg_size.max(64));
        self.tunnel.tx.set_max_cwnd(self.max_cwnd);
        self.auto_mode = false;
        self.next_caps_probe = f64::INFINITY;
    }

    pub fn poll_raw(&mut self, now: f64, max: usize) -> Vec<Vec<u8>> {
        self.maybe_start_auth();
        self.tunnel.poll_frames(now, max)
    }

    pub fn poll_raw_if_needed(&mut self, now: f64, max: usize) -> Vec<Vec<u8>> {
        self.maybe_start_auth();
        self.tunnel.poll_frames_if_needed(now, max)
    }

    pub fn on_raw_frame(&mut self, bytes: &[u8], now: f64) -> Result<EndpointRecords, CoreError> {
        let frame = decode_frame(bytes)?;
        if frame.kind == FrameKind::Caps {
            return Ok(EndpointRecords::default());
        }
        self.tunnel.on_frame(frame, now);
        Ok(self.drain_records())
    }

    pub fn queue_record(&mut self, channel: u8, payload: &[u8]) -> Result<(), CoreError> {
        if self.key.is_some() && !self.authenticated && channel != CHANNEL_AUTH {
            if self.role == Role::Client && self.pending.len() < MAX_PENDING_RECORDS {
                self.pending.push_back((channel, payload.to_vec()));
            }
            return Ok(());
        }
        self.push_record(channel, payload)
    }

    fn push_record(&mut self, channel: u8, payload: &[u8]) -> Result<(), CoreError> {
        self.tunnel
            .queue_record(channel, payload)
            .map_err(|_| CoreError::NoUpstreamCapacity)
    }

    pub fn queue_packet(&mut self, packet: &[u8]) -> Result<(), CoreError> {
        self.queue_record(CHANNEL_TUN, packet)?;
        self.packets_in += 1;
        self.bytes_in += packet.len() as u64;
        Ok(())
    }

    fn maybe_start_auth(&mut self) {
        if self.role != Role::Client
            || self.key.is_none()
            || self.authenticated
            || self.auto_mode
            || self.auth_nonce.is_some()
        {
            return;
        }
        let nonce = random_nonce();
        self.auth_nonce = Some(nonce);
        let mut payload = Vec::with_capacity(1 + AUTH_NONCE_LEN);
        payload.push(AUTH_HELLO);
        payload.extend_from_slice(&nonce);
        let _ = self.push_record(CHANNEL_AUTH, &payload);
    }

    fn handle_auth(&mut self, payload: &[u8], replies: &mut Vec<(u8, Vec<u8>)>) {
        let Some(master) = self.key.clone() else {
            return;
        };
        match self.role {
            Role::Client => {
                if self.authenticated
                    || payload.len() != 1 + AUTH_NONCE_LEN * 2
                    || payload[0] != AUTH_CHALLENGE
                {
                    return;
                }
                let Some(client_nonce) = self.auth_nonce else {
                    return;
                };
                if payload[1..1 + AUTH_NONCE_LEN] != client_nonce {
                    return;
                }
                let mut server_nonce = [0u8; AUTH_NONCE_LEN];
                server_nonce.copy_from_slice(&payload[1 + AUTH_NONCE_LEN..]);
                self.server_nonce = Some(server_nonce);
                let (c2s, s2c) =
                    derive_session_keys(&master, &self.session, &client_nonce, &server_nonce);
                let mut finish = Vec::with_capacity(1 + AUTH_NONCE_LEN);
                finish.push(AUTH_FINISH);
                finish.extend_from_slice(&server_nonce);
                replies.push((CHANNEL_AUTH, finish));
                self.tunnel.set_session_keys(c2s, s2c);
                self.authenticated = true;
            }
            Role::Server => {
                if self.authenticated {
                    return;
                }
                match payload.first().copied() {
                    Some(AUTH_HELLO) if payload.len() == 1 + AUTH_NONCE_LEN => {
                        let mut client_nonce = [0u8; AUTH_NONCE_LEN];
                        client_nonce.copy_from_slice(&payload[1..]);
                        self.auth_nonce = Some(client_nonce);
                        let server_nonce = *self.server_nonce.get_or_insert_with(random_nonce);
                        let mut reply = Vec::with_capacity(1 + AUTH_NONCE_LEN * 2);
                        reply.push(AUTH_CHALLENGE);
                        reply.extend_from_slice(&client_nonce);
                        reply.extend_from_slice(&server_nonce);
                        replies.push((CHANNEL_AUTH, reply));
                    }
                    Some(AUTH_FINISH) if payload.len() == 1 + AUTH_NONCE_LEN => {
                        let (Some(client_nonce), Some(server_nonce)) =
                            (self.auth_nonce, self.server_nonce)
                        else {
                            return;
                        };
                        if payload[1..] != server_nonce {
                            return;
                        }
                        let (c2s, s2c) = derive_session_keys(
                            &master,
                            &self.session,
                            &client_nonce,
                            &server_nonce,
                        );
                        self.tunnel.set_session_keys(s2c, c2s);
                        self.authenticated = true;
                    }
                    _ => {}
                }
            }
        }
    }

    fn drain_all(&mut self) -> EndpointRecords {
        let mut out = EndpointRecords::default();
        let mut replies = Vec::new();
        while let Some((channel, payload)) = self.tunnel.next_record() {
            if channel == CHANNEL_AUTH {
                self.handle_auth(&payload, &mut replies);
                continue;
            }
            if self.key.is_some() && !self.authenticated {
                continue;
            }
            match channel {
                CHANNEL_TUN => {
                    self.packets_out += 1;
                    self.bytes_out += payload.len() as u64;
                    out.packets.push(payload);
                }
                CHANNEL_MUX => out.mux.push(payload),
                _ => {}
            }
        }
        for (channel, payload) in replies {
            let _ = self.push_record(channel, &payload);
        }
        if self.authenticated && !self.pending.is_empty() {
            let pending: Vec<_> = self.pending.drain(..).collect();
            for (channel, payload) in pending {
                let _ = self.push_record(channel, &payload);
            }
        }
        out
    }

    pub fn drain_records(&mut self) -> EndpointRecords {
        self.drain_all()
    }

    pub fn client_poll_needed(&mut self, now: f64, max_queries: usize) -> Vec<Query> {
        self.maybe_start_auth();
        let mut out = Vec::new();
        if now >= self.next_caps_probe {
            if let Some(q) = self.build_caps_query(now) {
                out.push(q);
            }
            self.next_caps_probe = now + self.caps_probe_interval;
        }
        let remaining = max_queries.saturating_sub(out.len());
        if remaining == 0 {
            return out;
        }
        let per_query = self.mode.frames_per_query().max(1);
        let frames = self
            .tunnel
            .poll_frames_if_needed(now, remaining * per_query);
        for chunk in frames.chunks(per_query) {
            let chunk_vec = chunk.to_vec();
            let id = rand::random::<u16>();
            match self.codec.encode_query(id, &chunk_vec, true) {
                Ok(wire) => out.push(Query { id, wire }),
                Err(_) if chunk_vec.len() > 1 => {
                    for frame in chunk_vec {
                        let id = rand::random::<u16>();
                        if let Ok(wire) = self.codec.encode_query(id, &[frame], true) {
                            out.push(Query { id, wire });
                        }
                    }
                }
                Err(_) => {}
            }
        }
        out
    }

    pub fn client_poll(&mut self, now: f64, max_queries: usize) -> Vec<Query> {
        self.maybe_start_auth();
        let mut out = Vec::new();
        if now >= self.next_caps_probe {
            if let Some(q) = self.build_caps_query(now) {
                out.push(q);
            }
            self.next_caps_probe = now + self.caps_probe_interval;
        }
        let remaining = max_queries.saturating_sub(out.len());
        if remaining == 0 {
            return out;
        }
        let per_query = self.mode.frames_per_query().max(1);
        let frames = self.tunnel.poll_frames(now, remaining * per_query);
        let mut groups: Vec<Vec<Vec<u8>>> = frames.chunks(per_query).map(|c| c.to_vec()).collect();
        if groups.len() < remaining {
            let ctrl = self.tunnel.control_frame(now);
            while groups.len() < remaining {
                groups.push(vec![ctrl.clone()]);
            }
        }
        for chunk in groups {
            let id = rand::random::<u16>();
            match self.codec.encode_query(id, &chunk, true) {
                Ok(wire) => out.push(Query { id, wire }),
                Err(_) => {
                    if chunk.len() > 1 {
                        for frame in chunk {
                            let id = rand::random::<u16>();
                            if let Ok(wire) = self.codec.encode_query(id, &[frame], true) {
                                out.push(Query { id, wire });
                            }
                        }
                    }
                }
            }
        }
        out
    }

    fn build_caps_query(&mut self, _now: f64) -> Option<Query> {
        if self.probe_modes.is_empty() {
            return None;
        }
        let idx = self.probe_index % self.probe_modes.len();
        self.probe_index += 1;
        let mode = self.probe_modes[idx];
        let (id, wire, nonce) = caps_probe_query(&self.domain, &self.session, mode)?;
        self.caps_nonce = nonce;
        Some(Query { id, wire })
    }

    pub fn client_on_response(&mut self, wire: &[u8], now: f64) -> Result<ClientEvent, CoreError> {
        let msg = Message::parse(wire)?;
        let decoded = self.codec.decode_response(&msg)?;
        let mut caps = decoded.caps;
        for bytes in &decoded.frames {
            let frame = decode_frame(bytes)?;
            if frame.kind == FrameKind::Caps {
                if let Some(c) = Caps::decode(frame.payload) {
                    caps = Some(c);
                    self.caps = Some(c);
                    self.next_caps_probe = f64::INFINITY;
                }
                continue;
            }
            self.tunnel.on_frame(frame, now);
        }
        let records = self.drain_records();
        Ok(ClientEvent {
            packets: records.packets,
            mux: records.mux,
            caps,
        })
    }

    pub fn server_process(
        &mut self,
        wire: &[u8],
        now: f64,
        transport: Transport,
    ) -> Result<ServerQuery, CoreError> {
        let msg = Message::parse(wire)?;
        let dq = self.codec.decode_query(&msg)?;
        if let Some(req) = dq.caps {
            let caps = self.build_caps(&dq, req.nonce, transport);
            return Ok(ServerQuery {
                dq,
                caps: Some(caps),
                packets: Vec::new(),
                mux: Vec::new(),
                transport,
            });
        }

        self.update_mode_from_query(&dq, transport)?;

        for bytes in &dq.frames {
            let frame = decode_frame(bytes)?;
            if frame.kind == FrameKind::Caps {
                continue;
            }
            self.tunnel.on_frame(frame, now);
        }
        let records = self.drain_records();
        Ok(ServerQuery {
            dq,
            caps: None,
            packets: records.packets,
            mux: records.mux,
            transport,
        })
    }

    pub fn server_respond(
        &mut self,
        query: &ServerQuery,
        now: f64,
    ) -> Result<ServerReply, CoreError> {
        let dq = &query.dq;
        if let Some(caps) = query.caps {
            let fallback = WireCodec::new(
                self.domain.clone(),
                WireMode::fallback(),
                dq.session_label.clone(),
            );
            let frame = caps_frame(&caps);
            let rwire = fallback.encode_response(dq, &[frame])?;
            return Ok(ServerReply {
                wire: rwire,
                session: dq.session,
                caps: Some(caps),
                packets: Vec::new(),
                mux: Vec::new(),
                frames_sent: 1,
                deferred: false,
            });
        }

        let holdable = !matches!(
            self.mode.downstream,
            RdataEncoding::TxtBase32 | RdataEncoding::TxtBase64
        );
        let deferred = query.transport == Transport::Udp
            && !self.tunnel.tx.has_pending()
            && !self.tunnel.ack_pending()
            && holdable;
        let frames = self.pack_response(dq, now);
        let codec = WireCodec::new(self.domain.clone(), self.mode, dq.session_label.clone());
        let rwire = codec.encode_response(dq, &frames)?;
        Ok(ServerReply {
            wire: rwire,
            session: dq.session,
            caps: None,
            packets: Vec::new(),
            mux: Vec::new(),
            frames_sent: frames.len(),
            deferred,
        })
    }

    pub fn server_on_query(
        &mut self,
        wire: &[u8],
        now: f64,
        transport: Transport,
    ) -> Result<ServerReply, CoreError> {
        let query = self.server_process(wire, now, transport)?;
        let mut reply = self.server_respond(&query, now)?;
        reply.packets = query.packets;
        reply.mux = query.mux;
        Ok(reply)
    }

    fn update_mode_from_query(
        &mut self,
        dq: &DecodedQuery,
        transport: Transport,
    ) -> Result<(), CoreError> {
        let record = match dq.qtype {
            escape_proto::dns::TYPE_NULL => RecordType::Null,
            escape_proto::dns::TYPE_PRIVATE => RecordType::Private,
            escape_proto::dns::TYPE_TXT => RecordType::Txt,
            _ => RecordType::Txt,
        };
        self.mode.transport = transport;
        self.mode.record = record;
        self.mode.upstream = dq.upstream;
        self.mode.edns = dq.edns_payload.is_some();
        self.mode.udp_payload = match transport {
            Transport::Udp => dq.edns_payload.unwrap_or(512).clamp(512, MAX_UDP_PAYLOAD),
            Transport::Tcp => dq.edns_payload.unwrap_or(u16::MAX),
        };
        self.mode.multi_question = dq.questions.len().max(1) as u8;
        let opt_frames = dq
            .opt_options
            .iter()
            .filter(|o| o.code == OPT_FRAME_CODE)
            .count();
        self.mode.opt_options = opt_frames > 0;
        self.mode.opt_option_count = opt_frames as u8;
        self.mode.downstream = match (record.is_raw(), dq.mode_code) {
            (true, _) => escape_proto::mode::RdataEncoding::Raw,
            (false, escape_proto::name::MODE_CODE_TXT_BASE32) => {
                escape_proto::mode::RdataEncoding::TxtBase32
            }
            (false, escape_proto::name::MODE_CODE_TXT_BASE64) => {
                escape_proto::mode::RdataEncoding::TxtBase64
            }
            (false, _) => escape_proto::mode::RdataEncoding::TxtRaw,
        };
        if transport == Transport::Tcp {
            self.mode.max_segment = self.mode.max_segment.max(8192);
        }
        let seg = self
            .mode
            .downstream_frame_capacity(255, 1, 0)
            .min(self.mode.max_segment as usize)
            .saturating_sub(FRAME_HEADER_LEN)
            .max(16);
        self.codec = WireCodec::new(self.domain.clone(), self.mode, dq.session_label.clone());
        self.tunnel.tx.set_seg_size(seg);
        Ok(())
    }

    fn pack_response(&mut self, dq: &DecodedQuery, now: f64) -> Vec<Vec<u8>> {
        let budget = self
            .mode
            .answer_budget(dq.qname_wire, dq.questions.len(), 0);
        let downstream = self.mode.downstream;
        let mut used = 0usize;
        let frames = self.tunnel.poll_frames_budget(now, 128, |payload_len| {
            let cost = 12 + downstream.rdata_len(FRAME_HEADER_LEN + payload_len);
            if used + cost <= budget {
                used += cost;
                true
            } else {
                false
            }
        });
        let codec = WireCodec::new(self.domain.clone(), self.mode, dq.session_label.clone());
        if codec.encode_response(dq, &frames).is_ok() {
            return frames;
        }
        vec![self.tunnel.control_frame(now)]
    }

    fn build_caps(&self, dq: &DecodedQuery, nonce: u32, transport: Transport) -> Caps {
        let mut flags = 0u8;
        if dq.upstream != NameEncoding::Base32 {
            flags |= CAP_CASE_OK;
        }
        if dq.upstream == NameEncoding::Base128 {
            flags |= CAP_RAW_NAME_OK;
        }
        if dq.edns_payload.is_some() {
            flags |= CAP_EDNS_SEEN;
        }
        if dq.opt_options.iter().any(|o| o.code == OPT_FRAME_CODE) {
            flags |= CAP_OPT_FORWARDED;
        }
        if dq.questions.len() > 1 {
            flags |= CAP_MULTIQ_SEEN;
        }
        if transport == Transport::Tcp {
            flags |= CAP_TCP;
        }
        let up_cap = self
            .mode
            .upstream_capacity(&self.domain, dq.session_label.len())
            .min(u16::MAX as usize) as u16;
        let down_cap = self
            .mode
            .downstream_frame_capacity(dq.qname_wire, dq.questions.len(), 0)
            .min(u16::MAX as usize) as u16;
        Caps {
            version: 1,
            record_mask: RecordType::ALL.iter().fold(0, |m, r| m | r.bit()),
            upstream_mask: 0x07,
            downstream_mask: 0x0F,
            flags,
            multi_question: dq.questions.len().max(1) as u8,
            observed_record: observed_record(dq.qtype),
            edns_payload: dq.edns_payload.unwrap_or(512).clamp(512, MAX_UDP_PAYLOAD),
            upstream_cap: up_cap,
            downstream_cap: down_cap,
            nonce,
        }
    }
}

fn observed_record(qtype: u16) -> u8 {
    match qtype {
        escape_proto::dns::TYPE_NULL => RecordType::Null.bit(),
        escape_proto::dns::TYPE_PRIVATE => RecordType::Private.bit(),
        escape_proto::dns::TYPE_TXT => RecordType::Txt.bit(),
        _ => 0,
    }
}

pub fn probe_modes() -> Vec<WireMode> {
    vec![
        WireMode::udp_null(4096)
            .with_upstream(NameEncoding::Base64Url)
            .with_opt_options(512, 512),
        WireMode::udp_txt(1232)
            .with_upstream(NameEncoding::Base64Url)
            .with_opt_options(256, 256),
        WireMode::fallback(),
    ]
}

pub fn caps_probe_query(
    domain: &Name,
    session: &[u8; 4],
    mode: WireMode,
) -> Option<(u16, Vec<u8>, u32)> {
    let nonce = rand::random::<u32>();
    let caps = Caps {
        version: 1,
        record_mask: RecordType::ALL.iter().fold(0, |m, r| m | r.bit()),
        upstream_mask: 0x07,
        downstream_mask: 0x0F,
        flags: 0,
        multi_question: 1,
        observed_record: 0,
        edns_payload: 512,
        upstream_cap: 0,
        downstream_cap: 0,
        nonce,
    };
    let codec = WireCodec::new(
        domain.clone(),
        mode,
        session_label_code(session, MODE_CODE_PROBE),
    );
    let id = rand::random::<u16>();
    let mut frames = vec![caps_frame(&caps)];
    if mode.opt_options {
        let ctrl = escape_proto::Frame {
            kind: FrameKind::Ping,
            flags: 0,
            seq: 0,
            ack: 0,
            sack: 0,
            window: 128,
            ack_delay: 0,
            payload: &[],
        }
        .encode();
        frames.push(ctrl);
    }
    codec
        .encode_query(id, &frames, true)
        .ok()
        .map(|wire| (id, wire, nonce))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::selector::downgrade;

    fn domain() -> Name {
        Name::from_dotted("t.example.com").unwrap()
    }

    fn query_session(wire: &[u8]) -> [u8; 4] {
        let msg = Message::parse(wire).unwrap();
        let prefix = msg.questions[0].name.strip_suffix(&domain()).unwrap();
        escape_proto::name::parse_session_label(&prefix[0]).unwrap()
    }

    /// Stands in for escd: one server endpoint per session id.
    #[derive(Default)]
    struct Servers {
        sessions: HashMap<[u8; 4], Endpoint>,
        received: Vec<Vec<u8>>,
    }

    impl Servers {
        fn get(&mut self, session: [u8; 4]) -> &mut Endpoint {
            self.sessions.entry(session).or_insert_with(|| {
                let mut ep = Endpoint::server(domain(), session, WireMode::fallback()).unwrap();
                ep.auto_mode = false;
                ep.next_caps_probe = f64::INFINITY;
                ep
            })
        }
    }

    /// Runs query/response rounds until `done` holds. Returns packets the client received.
    fn run(
        client: &mut Endpoint,
        servers: &mut Servers,
        now: &mut f64,
        what: &str,
        done: impl Fn(&Servers, &[Vec<u8>]) -> bool,
    ) -> Vec<Vec<u8>> {
        let mut client_received = Vec::new();
        for _ in 0..500 {
            *now += 0.01;
            for q in client.client_poll(*now, 8) {
                let server = servers.get(query_session(&q.wire));
                let reply = server
                    .server_on_query(&q.wire, *now, Transport::Udp)
                    .unwrap();
                servers.received.extend(reply.packets);
                let ev = client.client_on_response(&reply.wire, *now).unwrap();
                client_received.extend(ev.packets);
            }
            if done(servers, &client_received) {
                return client_received;
            }
        }
        panic!("{what}: transfer did not complete");
    }

    fn client(mode: WireMode) -> Endpoint {
        let mut c = Endpoint::client(domain(), [1, 2, 3, 4], mode).unwrap();
        c.set_mode(mode, crate::mode_code_for(mode.downstream))
            .unwrap();
        c.auto_mode = false;
        c.next_caps_probe = f64::INFINITY;
        c
    }

    #[test]
    fn udp_ping_is_deferred_until_data_arrives() {
        let mode = WireMode::udp_txt(1232);
        let mut server = Endpoint::server(domain(), [1, 2, 3, 4], mode).unwrap();
        server.auto_mode = false;
        server.next_caps_probe = f64::INFINITY;
        let codec = WireCodec::new(
            domain(),
            mode,
            escape_proto::name::session_label(&[1, 2, 3, 4]),
        );
        let ping = escape_proto::frame::Frame {
            kind: FrameKind::Ping,
            flags: 0,
            seq: 0,
            ack: 0,
            sack: 0,
            window: 128,
            ack_delay: 0,
            payload: &[],
        }
        .encode();
        let query = codec.encode_query(1, &[ping], true).unwrap();

        let reply = server.server_on_query(&query, 0.0, Transport::Udp).unwrap();
        assert!(reply.deferred);

        server.queue_packet(b"hello").unwrap();
        let reply = server.server_on_query(&query, 0.1, Transport::Udp).unwrap();
        assert!(!reply.deferred);
        assert!(reply.frames_sent >= 1);
    }

    #[test]
    fn mode_change_after_traffic_keeps_tunnel_working() {
        let mode = WireMode::udp_txt(1232).with_upstream(NameEncoding::Base64Url);
        let mut c = client(mode);
        let mut servers = Servers::default();
        let mut now = 0.0;

        c.queue_packet(b"up-before").unwrap();
        run(&mut c, &mut servers, &mut now, "up-before", |s, _| {
            s.received.iter().any(|p| p == b"up-before")
        });
        servers.get(c.session).queue_packet(b"down-before").unwrap();
        run(&mut c, &mut servers, &mut now, "down-before", |_, got| {
            got.iter().any(|p| p == b"down-before")
        });

        let next = downgrade(&c.mode);
        assert_ne!(next, c.mode);
        c.set_mode(next, crate::mode_code_for(next.downstream))
            .unwrap();

        c.queue_packet(b"up-after").unwrap();
        run(&mut c, &mut servers, &mut now, "up-after", |s, _| {
            s.received.iter().any(|p| p == b"up-after")
        });
        servers.get(c.session).queue_packet(b"down-after").unwrap();
        run(&mut c, &mut servers, &mut now, "down-after", |_, got| {
            got.iter().any(|p| p == b"down-after")
        });
    }

    #[test]
    fn mode_change_before_traffic_keeps_session_and_queued_data() {
        let mode = WireMode::udp_txt(1232).with_upstream(NameEncoding::Base64Url);
        let mut c = client(mode);
        let session = c.session;
        c.queue_packet(b"queued-early").unwrap();

        let next = downgrade(&c.mode);
        c.set_mode(next, crate::mode_code_for(next.downstream))
            .unwrap();
        assert_eq!(
            c.session, session,
            "an unused tunnel should keep its session"
        );

        let mut servers = Servers::default();
        let mut now = 0.0;
        run(&mut c, &mut servers, &mut now, "queued-early", |s, _| {
            s.received.iter().any(|p| p == b"queued-early")
        });
    }

    #[test]
    fn mutual_auth_handshake_and_replay_rejection() {
        let key = escape_proto::crypto::derive_key("shared secret");
        let mode = WireMode::udp_txt(1232);
        let mut c = client(mode);
        c.set_key(Some(key.clone()));

        let mut s = Endpoint::server(domain(), c.session, mode).unwrap();
        s.set_key(Some(key.clone()));
        s.auto_mode = false;
        s.next_caps_probe = f64::INFINITY;

        c.queue_packet(b"hello-auth").unwrap();
        let first_queries = c.client_poll(0.0, 4);
        assert!(!first_queries.is_empty());

        let replay_wire = first_queries[0].wire.clone();
        let mut s2 = Endpoint::server(domain(), c.session, mode).unwrap();
        s2.set_key(Some(key));
        s2.auto_mode = false;
        s2.next_caps_probe = f64::INFINITY;
        let _ = s2
            .server_on_query(&replay_wire, 0.0, Transport::Udp)
            .unwrap();
        assert!(!s2.is_authenticated());

        let mut now = 0.0;
        let mut server_received = Vec::new();
        for q in first_queries {
            let reply = s.server_on_query(&q.wire, now, Transport::Udp).unwrap();
            server_received.extend(reply.packets);
            let _ = c.client_on_response(&reply.wire, now).unwrap();
        }
        for _ in 0..50 {
            now += 0.01;
            for q in c.client_poll(now, 4) {
                let reply = s.server_on_query(&q.wire, now, Transport::Udp).unwrap();
                server_received.extend(reply.packets);
                let _ = c.client_on_response(&reply.wire, now).unwrap();
            }
            if c.is_authenticated()
                && s.is_authenticated()
                && server_received.iter().any(|p| p == b"hello-auth")
            {
                return;
            }
        }
        panic!("mutual auth transfer did not complete");
    }
}
