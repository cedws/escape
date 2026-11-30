use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};

use crate::crypto::{self, Key};
use crate::frame::{FRAME_HEADER_LEN, Frame, FrameKind};

pub const MAX_WINDOW: usize = 128;

pub const CHANNEL_TUN: u8 = 0;
pub const CHANNEL_MUX: u8 = 1;
pub const CHANNEL_AUTH: u8 = 2;
pub const RECORD_HEADER_LEN: usize = 3;

fn seq_lt(a: u16, b: u16) -> bool {
    (b.wrapping_sub(a) as i16) > 0
}

fn seq_cmp(a: u16, b: u16) -> Ordering {
    (a.wrapping_sub(b) as i16).cmp(&0)
}

fn seq_diff(a: u16, b: u16) -> u16 {
    b.wrapping_sub(a)
}

#[derive(Clone, Debug)]
struct Inflight {
    data: Vec<u8>,
    sent_at: f64,
    retries: u16,
    hole_reports: u8,
}

#[derive(Clone, Debug)]
pub struct OutSegment {
    pub seq: u16,
    pub data: Vec<u8>,
    pub retransmit: bool,
}

#[derive(Debug)]
pub struct Sender {
    seg_size: usize,
    max_cwnd: usize,
    next_seq: u16,
    queue: VecDeque<(u16, Vec<u8>)>,
    inflight: BTreeMap<u16, Inflight>,
    cwnd: f64,
    ssthresh: f64,
    srtt: Option<f64>,
    rttvar: f64,
    rto: f64,
    peer_window: u16,
    in_recovery: bool,
    recovery_point: u16,
    pub retransmits: u64,
    pub timeouts: u64,
    pub fast_retx: u64,
    pub segments_sent: u64,
}

impl Sender {
    pub fn new(seg_size: usize, max_cwnd: usize) -> Self {
        Self {
            seg_size: seg_size.max(32),
            max_cwnd: max_cwnd.clamp(1, MAX_WINDOW),
            next_seq: 0,
            queue: VecDeque::new(),
            inflight: BTreeMap::new(),
            cwnd: 1.0,
            ssthresh: max_cwnd.clamp(1, MAX_WINDOW) as f64,
            srtt: None,
            rttvar: 0.5,
            rto: 1.0,
            peer_window: MAX_WINDOW as u16,
            in_recovery: false,
            recovery_point: 0,
            retransmits: 0,
            timeouts: 0,
            fast_retx: 0,
            segments_sent: 0,
        }
    }

    pub fn set_seg_size(&mut self, seg_size: usize) {
        self.seg_size = seg_size.max(32);
    }

    pub fn set_max_cwnd(&mut self, max_cwnd: usize) {
        let max = max_cwnd.clamp(1, MAX_WINDOW);
        self.max_cwnd = max;
        self.ssthresh = max as f64;
        self.cwnd = self.cwnd.min(max as f64);
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(self.seg_size) {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.queue.push_back((seq, chunk.to_vec()));
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.queue.is_empty() || !self.inflight.is_empty()
    }

    pub fn has_retransmit_ready(&self, now: f64) -> bool {
        self.inflight
            .values()
            .any(|i| now >= i.sent_at + self.rto || i.hole_reports >= 3)
    }

    pub fn has_work(&self, now: f64) -> bool {
        self.has_retransmit_ready(now)
            || (!self.queue.is_empty()
                && (self.inflight.len() as f64) < self.cwnd
                && self.inflight.len() < self.peer_window as usize)
    }

    pub fn take_unsent(&mut self) -> Option<Vec<u8>> {
        if self.segments_sent > 0 || !self.inflight.is_empty() {
            return None;
        }
        let bytes = self.queue.drain(..).flat_map(|(_, data)| data).collect();
        self.next_seq = 0;
        Some(bytes)
    }

    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    pub fn inflight(&self) -> usize {
        self.inflight.len()
    }

    pub fn cwnd(&self) -> f64 {
        self.cwnd
    }

    pub fn rto(&self) -> f64 {
        self.rto
    }

    pub fn timeout_deadline(&self) -> Option<f64> {
        self.inflight
            .values()
            .map(|i| i.sent_at + self.rto)
            .min_by(f64::total_cmp)
    }

    fn oldest_inflight(&self) -> Option<u16> {
        self.inflight.keys().copied().min_by(|&a, &b| seq_cmp(a, b))
    }

    pub fn poll_transmit(&mut self, now: f64, max: usize) -> Vec<OutSegment> {
        self.poll_transmit_budget(now, max, |_| true)
    }

    pub fn poll_transmit_budget(
        &mut self,
        now: f64,
        max: usize,
        mut allow: impl FnMut(usize) -> bool,
    ) -> Vec<OutSegment> {
        if max == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(max);
        let mut retransmitted = Vec::new();

        let mut timed_out: Vec<u16> = self
            .inflight
            .iter()
            .filter(|(_, i)| now >= i.sent_at + self.rto)
            .map(|(&s, _)| s)
            .collect();
        timed_out.sort_by(|&a, &b| seq_cmp(a, b));
        if !timed_out.is_empty() {
            let mut sent_any = false;
            for s in timed_out {
                if out.len() >= max {
                    break;
                }
                if let Some(inf) = self.inflight.get_mut(&s) {
                    if !allow(inf.data.len()) {
                        break;
                    }
                    if !sent_any {
                        self.ssthresh = (self.cwnd / 2.0).max(1.0);
                        self.cwnd = 1.0;
                        self.in_recovery = true;
                        self.recovery_point = self.next_seq;
                        self.rto = (self.rto * 2.0).min(8.0);
                        self.timeouts += 1;
                        sent_any = true;
                    }
                    inf.sent_at = now;
                    inf.retries += 1;
                    inf.hole_reports = 0;
                    out.push(OutSegment {
                        seq: s,
                        data: inf.data.clone(),
                        retransmit: true,
                    });
                    retransmitted.push(s);
                    self.retransmits += 1;
                }
            }
        }

        if out.len() < max {
            let mut fast: Vec<u16> = self
                .inflight
                .iter()
                .filter(|(s, inf)| inf.hole_reports >= 3 && !retransmitted.contains(s))
                .map(|(&s, _)| s)
                .collect();
            fast.sort_by(|&a, &b| seq_cmp(a, b));
            let mut sent_any = false;
            for s in fast {
                if out.len() >= max {
                    break;
                }
                if let Some(inf) = self.inflight.get_mut(&s) {
                    if !allow(inf.data.len()) {
                        break;
                    }
                    if !sent_any {
                        if !self.in_recovery {
                            self.ssthresh = (self.cwnd / 2.0).max(1.0);
                            self.cwnd = self.ssthresh;
                            self.in_recovery = true;
                            self.recovery_point = self.next_seq;
                        }
                        self.fast_retx += 1;
                        sent_any = true;
                    }
                    inf.sent_at = now;
                    inf.retries += 1;
                    inf.hole_reports = 0;
                    out.push(OutSegment {
                        seq: s,
                        data: inf.data.clone(),
                        retransmit: true,
                    });
                    retransmitted.push(s);
                    self.retransmits += 1;
                }
            }
        }

        while out.len() < max
            && (self.inflight.len() as f64) < self.cwnd
            && self.inflight.len() < self.peer_window as usize
        {
            let Some((_, front)) = self.queue.front() else {
                break;
            };
            if !allow(front.len()) {
                break;
            }
            let Some((seq, data)) = self.queue.pop_front() else {
                break;
            };
            self.inflight.insert(
                seq,
                Inflight {
                    data: data.clone(),
                    sent_at: now,
                    retries: 0,
                    hole_reports: 0,
                },
            );
            self.segments_sent += 1;
            out.push(OutSegment {
                seq,
                data,
                retransmit: false,
            });
        }
        out
    }

    pub fn on_ack(&mut self, ack: u16, sack: u64, peer_window: u16, ack_delay: f64, now: f64) {
        self.peer_window = peer_window.clamp(1, MAX_WINDOW as u16);
        let mut acked = 0usize;
        let mut newest_sent: Option<f64> = None;
        let mut sample = |inf: &Inflight| {
            if inf.retries == 0 {
                newest_sent = Some(newest_sent.map_or(inf.sent_at, |t: f64| t.max(inf.sent_at)));
            }
        };

        let cumulative: Vec<u16> = self
            .inflight
            .keys()
            .copied()
            .filter(|s| seq_lt(*s, ack))
            .collect();
        for s in cumulative {
            if let Some(inf) = self.inflight.remove(&s) {
                acked += 1;
                sample(&inf);
            }
        }

        for i in 0..64u16 {
            if sack & (1u64 << i) == 0 {
                continue;
            }
            let s = ack.wrapping_add(1 + i);
            if let Some(inf) = self.inflight.remove(&s) {
                acked += 1;
                sample(&inf);
            }
        }

        if let Some(sent_at) = newest_sent {
            let rtt = now - sent_at - ack_delay.max(0.0);
            self.update_rtt(rtt.max(0.001));
        }

        if acked > 0 {
            if self.cwnd < self.ssthresh {
                self.cwnd += acked as f64;
            } else {
                self.cwnd += acked as f64 / self.cwnd;
            }
            self.cwnd = self.cwnd.clamp(1.0, self.max_cwnd as f64);
            self.rto = self.base_rto();
            if self.in_recovery && !seq_lt(ack, self.recovery_point) {
                self.in_recovery = false;
            }
        }

        if let Some(low) = self.oldest_inflight() {
            let mut later = false;
            for i in 0..64u16 {
                if sack & (1u64 << i) == 0 {
                    continue;
                }
                let s = ack.wrapping_add(1 + i);
                if seq_lt(low, s) {
                    later = true;
                    break;
                }
            }
            if let Some(inf) = self.inflight.get_mut(&low) {
                let old_enough = match self.srtt {
                    Some(srtt) => now >= inf.sent_at + srtt.max(0.01),
                    None => now >= inf.sent_at + self.rto,
                };
                if later && old_enough {
                    inf.hole_reports = inf.hole_reports.saturating_add(1);
                } else if !later {
                    inf.hole_reports = 0;
                }
            }
        }
    }

    fn update_rtt(&mut self, rtt: f64) {
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2.0;
            }
            Some(srtt) => {
                self.rttvar = 0.75 * self.rttvar + 0.25 * (srtt - rtt).abs();
                self.srtt = Some(0.875 * srtt + 0.125 * rtt);
            }
        }
    }

    fn base_rto(&self) -> f64 {
        match self.srtt {
            Some(srtt) => (srtt + 4.0 * self.rttvar).clamp(0.2, 8.0),
            None => 1.0,
        }
    }
}

#[derive(Debug)]
pub struct Receiver {
    rcv_next: u16,
    out_of_order: BTreeMap<u16, Vec<u8>>,
    capacity: usize,
    pub duplicates: u64,
    pub bytes_received: u64,
}

impl Receiver {
    pub fn new(capacity: usize) -> Self {
        Self {
            rcv_next: 0,
            out_of_order: BTreeMap::new(),
            capacity: capacity.clamp(1, MAX_WINDOW),
            duplicates: 0,
            bytes_received: 0,
        }
    }

    pub fn on_segment(&mut self, seq: u16, data: &[u8]) -> Vec<u8> {
        let mut delivered = Vec::new();
        if seq == self.rcv_next {
            delivered.extend_from_slice(data);
            self.bytes_received += data.len() as u64;
            self.rcv_next = self.rcv_next.wrapping_add(1);
            while let Some(next) = self.out_of_order.remove(&self.rcv_next) {
                self.bytes_received += next.len() as u64;
                delivered.extend_from_slice(&next);
                self.rcv_next = self.rcv_next.wrapping_add(1);
            }
        } else if seq_lt(self.rcv_next, seq) && seq_diff(self.rcv_next, seq) <= self.capacity as u16
        {
            if self.out_of_order.len() < self.capacity && !self.out_of_order.contains_key(&seq) {
                self.out_of_order.insert(seq, data.to_vec());
            } else {
                self.duplicates += 1;
            }
        } else {
            self.duplicates += 1;
        }
        delivered
    }

    pub fn ack_state(&self) -> (u16, u64) {
        let mut sack = 0u64;
        for &seq in self.out_of_order.keys() {
            let diff = seq_diff(self.rcv_next, seq);
            if (1..=64).contains(&diff) {
                sack |= 1u64 << (diff - 1);
            }
        }
        (self.rcv_next, sack)
    }

    pub fn window(&self) -> u16 {
        (self.capacity - self.out_of_order.len()) as u16
    }

    pub fn next_expected(&self) -> u16 {
        self.rcv_next
    }

    pub fn buffered(&self) -> usize {
        self.out_of_order.len()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    #[error("packet too large for tunnel framing")]
    PacketTooLarge,
    #[error("record encryption failed")]
    Encrypt,
}

fn record_aad(channel: u8, seq: u64) -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[0] = channel;
    aad[1..].copy_from_slice(&seq.to_be_bytes());
    aad
}

#[derive(Debug)]
pub struct Tunnel {
    pub tx: Sender,
    pub rx: Receiver,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    ack_pending: bool,
    last_ack_sent: f64,
    last_rx_new_at: f64,
    master_key: Option<Key>,
    tx_key: Option<Key>,
    rx_key: Option<Key>,
    tx_seq: u64,
    rx_seq: u64,
    auth_aad_tx: Vec<u8>,
    auth_aad_rx: Vec<u8>,
    pub packets_delivered: u64,
    pub bytes_delivered: u64,
    pub decrypt_failures: u64,
}

impl Tunnel {
    pub fn new(seg_size: usize, max_cwnd: usize) -> Self {
        Self {
            tx: Sender::new(seg_size, max_cwnd),
            rx: Receiver::new(MAX_WINDOW),
            rx_buf: Vec::new(),
            rx_pos: 0,
            ack_pending: false,
            last_ack_sent: f64::NEG_INFINITY,
            last_rx_new_at: f64::NEG_INFINITY,
            master_key: None,
            tx_key: None,
            rx_key: None,
            tx_seq: 0,
            rx_seq: 0,
            auth_aad_tx: vec![CHANNEL_AUTH],
            auth_aad_rx: vec![CHANNEL_AUTH],
            packets_delivered: 0,
            bytes_delivered: 0,
            decrypt_failures: 0,
        }
    }

    pub fn set_auth_context(&mut self, session: [u8; 4], is_client: bool) {
        self.auth_aad_tx = vec![
            CHANNEL_AUTH,
            u8::from(!is_client),
            session[0],
            session[1],
            session[2],
            session[3],
        ];
        self.auth_aad_rx = vec![
            CHANNEL_AUTH,
            u8::from(is_client),
            session[0],
            session[1],
            session[2],
            session[3],
        ];
    }

    pub fn set_key(&mut self, key: Option<Key>) {
        self.tx_key = key.clone();
        self.rx_key = key.clone();
        self.master_key = key;
        self.tx_seq = 0;
        self.rx_seq = 0;
    }

    pub fn set_master_key(&mut self, key: Option<Key>) {
        self.master_key = key;
        self.tx_key = None;
        self.rx_key = None;
        self.tx_seq = 0;
        self.rx_seq = 0;
    }

    pub fn set_session_keys(&mut self, tx: Key, rx: Key) {
        self.tx_key = Some(tx);
        self.rx_key = Some(rx);
        self.tx_seq = 0;
        self.rx_seq = 0;
    }

    pub fn is_encrypted(&self) -> bool {
        self.master_key.is_some()
    }

    fn rx_remaining(&self) -> &[u8] {
        &self.rx_buf[self.rx_pos..]
    }

    fn advance_rx(&mut self, n: usize) {
        self.rx_pos += n;
        if self.rx_pos >= self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_pos = 0;
        } else if self.rx_pos >= 4096 && self.rx_pos * 2 >= self.rx_buf.len() {
            self.rx_buf.drain(..self.rx_pos);
            self.rx_pos = 0;
        }
    }

    fn push_record(&mut self, channel: u8, body: &[u8]) -> Result<(), TunnelError> {
        let len = u16::try_from(body.len()).map_err(|_| TunnelError::PacketTooLarge)?;
        let mut framed = Vec::with_capacity(RECORD_HEADER_LEN + body.len());
        framed.push(channel);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(body);
        self.tx.push_bytes(&framed);
        Ok(())
    }

    pub fn queue_record(&mut self, channel: u8, payload: &[u8]) -> Result<(), TunnelError> {
        let Some(master) = &self.master_key else {
            return self.push_record(channel, payload);
        };
        if channel == CHANNEL_AUTH {
            let sealed = crypto::seal(master, &self.auth_aad_tx, payload)
                .map_err(|_| TunnelError::Encrypt)?;
            return self.push_record(channel, &sealed);
        }
        let tx_key = self.tx_key.as_ref().ok_or(TunnelError::Encrypt)?;
        let next_seq = self.tx_seq.checked_add(1).ok_or(TunnelError::Encrypt)?;
        let aad = record_aad(channel, self.tx_seq);
        let sealed = crypto::seal_seq(tx_key, self.tx_seq, &aad, payload)
            .map_err(|_| TunnelError::Encrypt)?;
        self.tx_seq = next_seq;
        self.push_record(channel, &sealed)
    }

    pub fn queue_packet(&mut self, packet: &[u8]) -> Result<(), TunnelError> {
        self.queue_record(CHANNEL_TUN, packet)
    }

    pub fn on_frame(&mut self, frame: Frame<'_>, now: f64) {
        let ack_delay = f64::from(frame.ack_delay) / 1000.0;
        self.tx
            .on_ack(frame.ack, frame.sack, frame.window, ack_delay, now);
        if frame.kind == FrameKind::Data && !frame.payload.is_empty() {
            let before = (self.rx.next_expected(), self.rx.buffered());
            let delivered = self.rx.on_segment(frame.seq, frame.payload);
            if (self.rx.next_expected(), self.rx.buffered()) != before {
                self.last_rx_new_at = now;
            }
            if !delivered.is_empty() {
                self.rx_buf.extend_from_slice(&delivered);
            }
            self.ack_pending = true;
        }
    }

    pub fn next_record(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            let rem = self.rx_remaining();
            if rem.len() < RECORD_HEADER_LEN {
                return None;
            }
            let channel = rem[0];
            let len = u16::from_be_bytes([rem[1], rem[2]]) as usize;
            if rem.len() < RECORD_HEADER_LEN + len {
                return None;
            }
            let body = rem[RECORD_HEADER_LEN..RECORD_HEADER_LEN + len].to_vec();
            self.advance_rx(RECORD_HEADER_LEN + len);
            let Some(master) = &self.master_key else {
                return Some((channel, body));
            };
            if channel == CHANNEL_AUTH {
                match crypto::open(master, &self.auth_aad_rx, &body) {
                    Ok(payload) => return Some((channel, payload)),
                    Err(_) => {
                        self.decrypt_failures += 1;
                        continue;
                    }
                }
            }
            let Some(rx_key) = &self.rx_key else {
                self.decrypt_failures += 1;
                continue;
            };
            let aad = record_aad(channel, self.rx_seq);
            match crypto::open_seq(rx_key, self.rx_seq, &aad, &body) {
                Ok(payload) => {
                    self.rx_seq = self.rx_seq.wrapping_add(1);
                    return Some((channel, payload));
                }
                Err(_) => {
                    self.decrypt_failures += 1;
                    continue;
                }
            }
        }
    }

    pub fn next_packet(&mut self) -> Option<Vec<u8>> {
        let rem = self.rx_remaining();
        if rem.len() < RECORD_HEADER_LEN || rem[0] != CHANNEL_TUN {
            return None;
        }
        let (_, packet) = self.next_record()?;
        self.packets_delivered += 1;
        self.bytes_delivered += packet.len() as u64;
        Some(packet)
    }

    fn ack_delay_ms(&self, now: f64) -> u16 {
        if !self.last_rx_new_at.is_finite() {
            return 0;
        }
        ((now - self.last_rx_new_at) * 1000.0)
            .round()
            .clamp(0.0, f64::from(u16::MAX)) as u16
    }

    pub fn poll_frames(&mut self, now: f64, max: usize) -> Vec<Vec<u8>> {
        self.poll_frames_budget(now, max, |_| true)
    }

    pub fn poll_frames_budget(
        &mut self,
        now: f64,
        max: usize,
        allow: impl FnMut(usize) -> bool,
    ) -> Vec<Vec<u8>> {
        let max = max.max(1);
        let (ack, sack) = self.rx.ack_state();
        let window = self.rx.window();
        let ack_delay = self.ack_delay_ms(now);
        let mut frames = Vec::with_capacity(max);

        for seg in self.tx.poll_transmit_budget(now, max, allow) {
            let f = Frame {
                kind: FrameKind::Data,
                flags: 0,
                seq: seg.seq,
                ack,
                sack,
                window,
                ack_delay,
                payload: &seg.data,
            };
            frames.push(f.encode());
        }

        let ack_due = self.ack_pending || now >= self.last_ack_sent + 0.01;
        if frames.is_empty() && ack_due {
            let f = Frame {
                kind: FrameKind::Ack,
                flags: 0,
                seq: 0,
                ack,
                sack,
                window,
                ack_delay,
                payload: &[],
            };
            frames.push(f.encode());
        }

        if frames.is_empty() {
            let f = Frame {
                kind: FrameKind::Ping,
                flags: 0,
                seq: 0,
                ack,
                sack,
                window,
                ack_delay,
                payload: &[],
            };
            frames.push(f.encode());
        }
        self.ack_pending = false;
        self.last_ack_sent = now;
        frames
    }

    pub fn poll_frames_if_needed(&mut self, now: f64, max: usize) -> Vec<Vec<u8>> {
        if max == 0 {
            return Vec::new();
        }
        let (ack, sack) = self.rx.ack_state();
        let window = self.rx.window();
        let ack_delay = self.ack_delay_ms(now);
        let mut frames = Vec::with_capacity(max);

        for seg in self.tx.poll_transmit(now, max) {
            let f = Frame {
                kind: FrameKind::Data,
                flags: 0,
                seq: seg.seq,
                ack,
                sack,
                window,
                ack_delay,
                payload: &seg.data,
            };
            frames.push(f.encode());
        }

        if frames.is_empty() && self.ack_pending {
            let f = Frame {
                kind: FrameKind::Ack,
                flags: 0,
                seq: 0,
                ack,
                sack,
                window,
                ack_delay,
                payload: &[],
            };
            frames.push(f.encode());
        }

        if !frames.is_empty() {
            self.ack_pending = false;
            self.last_ack_sent = now;
        }
        frames
    }

    pub fn has_work(&self, now: f64) -> bool {
        self.tx.has_work(now) || self.ack_pending
    }

    pub fn frame_capacity(&self) -> usize {
        self.tx.seg_size
    }

    pub fn control_frame(&self, now: f64) -> Vec<u8> {
        let (ack, sack) = self.rx.ack_state();
        Frame {
            kind: FrameKind::Ping,
            flags: 0,
            seq: 0,
            ack,
            sack,
            window: self.rx.window(),
            ack_delay: self.ack_delay_ms(now),
            payload: &[],
        }
        .encode()
    }

    pub fn ack_due(&self, now: f64) -> bool {
        self.ack_pending || now >= self.last_ack_sent + 0.01
    }

    pub fn ack_pending(&self) -> bool {
        self.ack_pending
    }

    pub fn timeout_deadline(&self) -> Option<f64> {
        self.tx.timeout_deadline()
    }
}

pub fn max_payload_for_frame(frame_len: usize) -> usize {
    frame_len.saturating_sub(FRAME_HEADER_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_reassembles_out_of_order() {
        let mut r = Receiver::new(32);
        assert_eq!(r.on_segment(0, b"aaa"), b"aaa");
        assert!(r.on_segment(2, b"ccc").is_empty());
        assert_eq!(r.on_segment(1, b"bbb"), b"bbbccc");
        let (ack, sack) = r.ack_state();
        assert_eq!(ack, 3);
        assert_eq!(sack, 0);
    }

    #[test]
    fn sender_retransmits_after_rto() {
        let mut s = Sender::new(100, 8);
        s.push_bytes(&vec![1u8; 300]);
        let out = s.poll_transmit(0.0, 8);
        assert_eq!(out.len(), 1);
        let out = s.poll_transmit(0.5, 8);
        assert_eq!(out.len(), 0);
        let out = s.poll_transmit(2.0, 8);
        assert_eq!(out.len(), 1);
        assert!(out[0].retransmit);
        assert_eq!(s.retransmits, 1);
    }

    #[test]
    fn sender_fast_retransmit_across_u16_wraparound() {
        let mut s = Sender::new(32, 8);
        s.next_seq = u16::MAX - 1;
        s.cwnd = 8.0;
        s.srtt = Some(0.02);
        s.push_bytes(&[0xAB; 32 * 4]);
        let sent = s.poll_transmit(0.0, 4);
        let seqs: Vec<u16> = sent.iter().map(|seg| seg.seq).collect();
        assert_eq!(seqs, vec![u16::MAX - 1, u16::MAX, 0, 1]);

        let ack = u16::MAX - 1;
        let sack = (1u64 << 0) | (1u64 << 1) | (1u64 << 2);
        for t in [0.05, 0.06, 0.07] {
            s.on_ack(ack, sack, 128, 0.0, t);
        }
        let retx = s.poll_transmit(0.08, 4);
        assert_eq!(retx.len(), 1);
        assert_eq!(retx[0].seq, u16::MAX - 1);
        assert!(retx[0].retransmit);
    }

    #[test]
    fn budgeted_poll_does_not_drop_unsent_segments() {
        let mut s = Sender::new(100, 8);
        s.cwnd = 8.0;
        s.push_bytes(&[7u8; 300]);
        let mut remaining = 150usize;
        let out = s.poll_transmit_budget(0.0, 8, |len| {
            if len <= remaining {
                remaining -= len;
                true
            } else {
                false
            }
        });
        assert_eq!(out.len(), 1);
        assert_eq!(s.inflight(), 1);
        assert_eq!(s.queued(), 2);
    }

    #[test]
    fn tunnel_bidirectional_transfer() {
        let mut a = Tunnel::new(200, 8);
        let mut b = Tunnel::new(200, 8);
        let packet: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        a.queue_packet(&packet).unwrap();
        let mut now = 0.0;
        for _ in 0..200 {
            now += 0.01;
            let frames = a.poll_frames(now, 8);
            for f in frames {
                let frame = crate::frame::decode_frame(&f).unwrap();
                b.on_frame(frame, now);
            }
            let frames = b.poll_frames(now, 8);
            for f in frames {
                let frame = crate::frame::decode_frame(&f).unwrap();
                a.on_frame(frame, now);
            }
            if let Some(p) = b.next_packet() {
                assert_eq!(p, packet);
                return;
            }
        }
        panic!("packet not delivered");
    }

    fn transfer(a: &mut Tunnel, b: &mut Tunnel) {
        let mut now = 0.0;
        for _ in 0..200 {
            now += 0.01;
            let frames = a.poll_frames(now, 8);
            for f in frames {
                let frame = crate::frame::decode_frame(&f).unwrap();
                b.on_frame(frame, now);
            }
            let frames = b.poll_frames(now, 8);
            for f in frames {
                let frame = crate::frame::decode_frame(&f).unwrap();
                a.on_frame(frame, now);
            }
        }
    }

    fn deliver(from: &mut Tunnel, to: &mut Tunnel, sent: f64, arrives: f64, max: usize) {
        for f in from.poll_frames(sent, max) {
            to.on_frame(crate::frame::decode_frame(&f).unwrap(), arrives);
        }
    }

    #[test]
    fn ack_delay_keeps_peer_silence_out_of_rtt() {
        let mut a = Tunnel::new(100, 8);
        let mut b = Tunnel::new(100, 8);
        a.queue_packet(b"x").unwrap();
        deliver(&mut a, &mut b, 0.0, 0.05, 1);
        deliver(&mut b, &mut a, 2.05, 2.10, 1);
        assert_eq!(a.tx.inflight(), 0);
        assert!(
            a.tx.rto() < 0.5,
            "rto {} counts b's silence as path delay",
            a.tx.rto()
        );
    }

    #[test]
    fn records_carry_channel() {
        let mut a = Tunnel::new(1000, 8);
        let mut b = Tunnel::new(1000, 8);
        a.queue_record(CHANNEL_MUX, b"mux").unwrap();
        a.queue_packet(b"tun").unwrap();
        transfer(&mut a, &mut b);
        let mut got = Vec::new();
        while let Some((channel, payload)) = b.next_record() {
            got.push((channel, payload));
        }
        assert_eq!(
            got,
            vec![
                (CHANNEL_MUX, b"mux".to_vec()),
                (CHANNEL_TUN, b"tun".to_vec())
            ]
        );
    }

    #[test]
    fn next_packet_does_not_consume_mux() {
        let mut a = Tunnel::new(1000, 8);
        let mut b = Tunnel::new(1000, 8);
        a.queue_record(CHANNEL_MUX, b"mux").unwrap();
        transfer(&mut a, &mut b);
        assert!(b.next_packet().is_none());
        assert_eq!(b.next_record(), Some((CHANNEL_MUX, b"mux".to_vec())));
    }

    #[test]
    fn encrypted_records_roundtrip() {
        let key = crate::crypto::derive_key("shared secret");
        let mut a = Tunnel::new(1000, 8);
        let mut b = Tunnel::new(1000, 8);
        a.set_key(Some(key.clone()));
        b.set_key(Some(key));
        a.queue_record(CHANNEL_MUX, b"secret mux").unwrap();
        a.queue_packet(b"secret tun").unwrap();
        transfer(&mut a, &mut b);
        assert_eq!(b.next_record(), Some((CHANNEL_MUX, b"secret mux".to_vec())));
        assert_eq!(b.next_record(), Some((CHANNEL_TUN, b"secret tun".to_vec())));
        assert_eq!(b.decrypt_failures, 0);
    }

    #[test]
    fn wrong_key_drops_records() {
        let mut a = Tunnel::new(1000, 8);
        let mut b = Tunnel::new(1000, 8);
        a.set_key(Some(crate::crypto::derive_key("client")));
        b.set_key(Some(crate::crypto::derive_key("server")));
        a.queue_record(CHANNEL_MUX, b"secret").unwrap();
        transfer(&mut a, &mut b);
        assert_eq!(b.next_record(), None);
        assert_eq!(b.decrypt_failures, 1);
    }
}
