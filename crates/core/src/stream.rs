use std::collections::{HashMap, VecDeque};

use escape_proto::mux::{
    self, Address, FIN_WRITE, MsgType, MuxError, MuxFrame, Open, OpenErr, REPLY_GENERAL_FAILURE,
};

pub const DEFAULT_WINDOW: u32 = 256 * 1024;
pub const MAX_DATA: usize = 4096;

fn window_frame(stream_id: u32, credit: u32) -> Vec<u8> {
    MuxFrame::new(stream_id, MsgType::Window, 0, &credit.to_be_bytes()).encode()
}

fn decode_u32(payload: &[u8]) -> Result<u32, MuxError> {
    let bytes = payload.first_chunk().ok_or(MuxError::Truncated)?;
    Ok(u32::from_be_bytes(*bytes))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientAction {
    Opened {
        stream_id: u32,
        address: Address,
        port: u16,
        credit: u32,
    },
    OpenFailed {
        stream_id: u32,
        reply: u8,
        reason: String,
    },
    Data {
        stream_id: u32,
        data: Vec<u8>,
    },
    Window {
        stream_id: u32,
        credit: u32,
    },
    Fin {
        stream_id: u32,
        flags: u8,
    },
    Reset {
        stream_id: u32,
        reason: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerAction {
    Open {
        stream_id: u32,
        address: Address,
        port: u16,
        credit: u32,
    },
    Data {
        stream_id: u32,
        data: Vec<u8>,
    },
    Window {
        stream_id: u32,
        credit: u32,
    },
    Fin {
        stream_id: u32,
        flags: u8,
    },
    Reset {
        stream_id: u32,
        reason: u8,
    },
}

#[derive(Debug)]
struct Flow {
    send_credit: u32,
    recv_consumed: u32,
    recv_outstanding: u32,
    pending: VecDeque<Vec<u8>>,
    send_finished: bool,
    recv_finished: bool,
}

impl Flow {
    fn new(send_credit: u32) -> Self {
        Self {
            send_credit,
            recv_consumed: 0,
            recv_outstanding: 0,
            pending: VecDeque::new(),
            send_finished: false,
            recv_finished: false,
        }
    }

    fn queue(&mut self, data: Vec<u8>) {
        if !data.is_empty() {
            self.pending.push_back(data);
        }
    }

    fn flush(&mut self, stream_id: u32, out: &mut Vec<Vec<u8>>) {
        while self.send_credit > 0 {
            let Some(front) = self.pending.front_mut() else {
                break;
            };
            let take = front.len().min(self.send_credit as usize).min(MAX_DATA);
            let chunk = front[..take].to_vec();
            if take == front.len() {
                self.pending.pop_front();
            } else {
                front.drain(..take);
            }
            self.send_credit -= take as u32;
            out.push(MuxFrame::new(stream_id, MsgType::Data, 0, &chunk).encode());
        }
    }

    fn grant_credit(&mut self, credit: u32) {
        self.send_credit = self.send_credit.saturating_add(credit);
    }

    fn try_recv(&mut self, len: usize) -> bool {
        let Ok(len) = u32::try_from(len) else {
            return false;
        };
        let next = self
            .recv_outstanding
            .saturating_add(self.recv_consumed)
            .saturating_add(len);
        if next > DEFAULT_WINDOW {
            return false;
        }
        self.recv_outstanding += len;
        true
    }

    fn consumed(&mut self, stream_id: u32, n: u32) -> Option<Vec<u8>> {
        let n = n.min(self.recv_outstanding);
        self.recv_outstanding -= n;
        self.recv_consumed = self.recv_consumed.saturating_add(n);
        if self.recv_consumed >= DEFAULT_WINDOW / 2 {
            let credit = self.recv_consumed;
            self.recv_consumed = 0;
            Some(window_frame(stream_id, credit))
        } else {
            None
        }
    }
}

#[derive(Debug)]
struct ClientStream {
    flow: Flow,
    opened: bool,
}

#[derive(Debug, Default)]
pub struct ClientMux {
    streams: HashMap<u32, ClientStream>,
}

impl ClientMux {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    pub fn open(
        &mut self,
        stream_id: u32,
        address: Address,
        port: u16,
    ) -> Result<Vec<Vec<u8>>, MuxError> {
        if let Address::Domain(ref d) = address {
            if d.len() > u8::MAX as usize {
                return Err(MuxError::DomainTooLong);
            }
        }
        if self.streams.contains_key(&stream_id) {
            return Err(MuxError::Duplicate(stream_id));
        }
        self.streams.insert(
            stream_id,
            ClientStream {
                flow: Flow::new(0),
                opened: false,
            },
        );
        let open = Open {
            address,
            port,
            credit: DEFAULT_WINDOW,
        };
        Ok(vec![
            MuxFrame::new(stream_id, MsgType::Open, 0, &open.encode()).encode(),
        ])
    }

    pub fn on_frame(
        &mut self,
        bytes: &[u8],
    ) -> Result<(Vec<ClientAction>, Vec<Vec<u8>>), MuxError> {
        let frame = mux::decode_frame(bytes)?;
        let id = frame.stream_id;
        match frame.msg_type {
            MsgType::OpenOk => {
                let open = Open::decode(frame.payload)?;
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok((Vec::new(), Vec::new()));
                };
                stream.opened = true;
                stream.flow.grant_credit(open.credit);
                let mut frames = Vec::new();
                stream.flow.flush(id, &mut frames);
                Ok((
                    vec![ClientAction::Opened {
                        stream_id: id,
                        address: open.address,
                        port: open.port,
                        credit: open.credit,
                    }],
                    frames,
                ))
            }
            MsgType::OpenErr => {
                let err = OpenErr::decode(frame.payload)?;
                self.streams.remove(&id);
                Ok((
                    vec![ClientAction::OpenFailed {
                        stream_id: id,
                        reply: err.reply,
                        reason: err.reason,
                    }],
                    Vec::new(),
                ))
            }
            MsgType::Data => {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok((Vec::new(), Vec::new()));
                };
                if stream.flow.recv_finished {
                    return Ok((Vec::new(), Vec::new()));
                }
                if !stream.flow.try_recv(frame.payload.len()) {
                    self.streams.remove(&id);
                    return Ok((
                        vec![ClientAction::Reset {
                            stream_id: id,
                            reason: 1,
                        }],
                        vec![MuxFrame::new(id, MsgType::Rst, 1, &[]).encode()],
                    ));
                }
                Ok((
                    vec![ClientAction::Data {
                        stream_id: id,
                        data: frame.payload.to_vec(),
                    }],
                    Vec::new(),
                ))
            }
            MsgType::Window => {
                let credit = decode_u32(frame.payload)?;
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok((Vec::new(), Vec::new()));
                };
                stream.flow.grant_credit(credit);
                let mut frames = Vec::new();
                stream.flow.flush(id, &mut frames);
                Ok((
                    vec![ClientAction::Window {
                        stream_id: id,
                        credit,
                    }],
                    frames,
                ))
            }
            MsgType::Fin => {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok((Vec::new(), Vec::new()));
                };
                if frame.flags & FIN_WRITE != 0 {
                    stream.flow.recv_finished = true;
                }
                Ok((
                    vec![ClientAction::Fin {
                        stream_id: id,
                        flags: frame.flags,
                    }],
                    Vec::new(),
                ))
            }
            MsgType::Rst => {
                let reason = frame.flags;
                self.streams.remove(&id);
                Ok((
                    vec![ClientAction::Reset {
                        stream_id: id,
                        reason,
                    }],
                    Vec::new(),
                ))
            }
            MsgType::Open => Ok((Vec::new(), Vec::new())),
        }
    }

    pub fn on_local_data(&mut self, stream_id: u32, data: Vec<u8>) -> Vec<Vec<u8>> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };
        if stream.flow.send_finished {
            return Vec::new();
        }
        stream.flow.queue(data);
        let mut frames = Vec::new();
        stream.flow.flush(stream_id, &mut frames);
        frames
    }

    pub fn on_local_fin(&mut self, stream_id: u32, flags: u8) -> Option<Vec<u8>> {
        let stream = self.streams.get_mut(&stream_id)?;
        if flags & FIN_WRITE != 0 {
            stream.flow.send_finished = true;
        }
        Some(MuxFrame::new(stream_id, MsgType::Fin, flags, &[]).encode())
    }

    pub fn on_local_consumed(&mut self, stream_id: u32, n: u32) -> Option<Vec<u8>> {
        let stream = self.streams.get_mut(&stream_id)?;
        stream.flow.consumed(stream_id, n)
    }

    pub fn on_local_reset(&mut self, stream_id: u32, reason: u8) -> Option<Vec<u8>> {
        self.streams.remove(&stream_id)?;
        Some(MuxFrame::new(stream_id, MsgType::Rst, reason, &[]).encode())
    }

    pub fn remove(&mut self, stream_id: u32) {
        self.streams.remove(&stream_id);
    }

    pub fn has_pending(&self) -> bool {
        self.streams.values().any(|s| !s.flow.pending.is_empty())
    }
}

#[derive(Debug)]
pub struct ServerMux {
    streams: HashMap<u32, Flow>,
    max_streams: usize,
}

impl ServerMux {
    pub fn new(max_streams: usize) -> Self {
        Self {
            streams: HashMap::new(),
            max_streams: max_streams.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    pub fn contains(&self, stream_id: u32) -> bool {
        self.streams.contains_key(&stream_id)
    }

    pub fn on_frame(
        &mut self,
        bytes: &[u8],
    ) -> Result<(Vec<ServerAction>, Vec<Vec<u8>>), MuxError> {
        let frame = mux::decode_frame(bytes)?;
        let id = frame.stream_id;
        match frame.msg_type {
            MsgType::Open => {
                let open = Open::decode(frame.payload)?;
                if self.streams.contains_key(&id) || self.streams.len() >= self.max_streams {
                    let err = OpenErr {
                        reply: REPLY_GENERAL_FAILURE,
                        reason: "stream limit reached".into(),
                    };
                    return Ok((
                        Vec::new(),
                        vec![MuxFrame::new(id, MsgType::OpenErr, 0, &err.encode()).encode()],
                    ));
                }
                self.streams.insert(id, Flow::new(open.credit));
                Ok((
                    vec![ServerAction::Open {
                        stream_id: id,
                        address: open.address,
                        port: open.port,
                        credit: open.credit,
                    }],
                    Vec::new(),
                ))
            }
            MsgType::Data => {
                let Some(flow) = self.streams.get_mut(&id) else {
                    return Ok((Vec::new(), Vec::new()));
                };
                if flow.recv_finished {
                    return Ok((Vec::new(), Vec::new()));
                }
                if !flow.try_recv(frame.payload.len()) {
                    self.streams.remove(&id);
                    return Ok((
                        vec![ServerAction::Reset {
                            stream_id: id,
                            reason: 1,
                        }],
                        vec![MuxFrame::new(id, MsgType::Rst, 1, &[]).encode()],
                    ));
                }
                Ok((
                    vec![ServerAction::Data {
                        stream_id: id,
                        data: frame.payload.to_vec(),
                    }],
                    Vec::new(),
                ))
            }
            MsgType::Window => {
                let credit = decode_u32(frame.payload)?;
                let Some(flow) = self.streams.get_mut(&id) else {
                    return Ok((Vec::new(), Vec::new()));
                };
                flow.grant_credit(credit);
                let mut frames = Vec::new();
                flow.flush(id, &mut frames);
                Ok((
                    vec![ServerAction::Window {
                        stream_id: id,
                        credit,
                    }],
                    frames,
                ))
            }
            MsgType::Fin => {
                let Some(flow) = self.streams.get_mut(&id) else {
                    return Ok((Vec::new(), Vec::new()));
                };
                if frame.flags & FIN_WRITE != 0 {
                    flow.recv_finished = true;
                }
                Ok((
                    vec![ServerAction::Fin {
                        stream_id: id,
                        flags: frame.flags,
                    }],
                    Vec::new(),
                ))
            }
            MsgType::Rst => {
                let reason = frame.flags;
                self.streams.remove(&id);
                Ok((
                    vec![ServerAction::Reset {
                        stream_id: id,
                        reason,
                    }],
                    Vec::new(),
                ))
            }
            MsgType::OpenOk | MsgType::OpenErr => Ok((Vec::new(), Vec::new())),
        }
    }

    pub fn on_open_ok(&mut self, stream_id: u32, address: Address, port: u16) -> Option<Vec<u8>> {
        let flow = self.streams.get_mut(&stream_id)?;
        flow.recv_consumed = 0;
        let open = Open {
            address,
            port,
            credit: DEFAULT_WINDOW,
        };
        Some(MuxFrame::new(stream_id, MsgType::OpenOk, 0, &open.encode()).encode())
    }

    pub fn on_open_err(&mut self, stream_id: u32, reply: u8, reason: &str) -> Option<Vec<u8>> {
        self.streams.remove(&stream_id)?;
        let err = OpenErr {
            reply,
            reason: reason.to_string(),
        };
        Some(MuxFrame::new(stream_id, MsgType::OpenErr, 0, &err.encode()).encode())
    }

    pub fn on_local_data(&mut self, stream_id: u32, data: Vec<u8>) -> Vec<Vec<u8>> {
        let Some(flow) = self.streams.get_mut(&stream_id) else {
            return Vec::new();
        };
        if flow.send_finished {
            return Vec::new();
        }
        flow.queue(data);
        let mut frames = Vec::new();
        flow.flush(stream_id, &mut frames);
        frames
    }

    pub fn on_local_consumed(&mut self, stream_id: u32, n: u32) -> Option<Vec<u8>> {
        let flow = self.streams.get_mut(&stream_id)?;
        flow.consumed(stream_id, n)
    }

    pub fn on_local_fin(&mut self, stream_id: u32, flags: u8) -> Option<Vec<u8>> {
        let flow = self.streams.get_mut(&stream_id)?;
        if flags & FIN_WRITE != 0 {
            flow.send_finished = true;
        }
        Some(MuxFrame::new(stream_id, MsgType::Fin, flags, &[]).encode())
    }

    pub fn on_local_reset(&mut self, stream_id: u32, reason: u8) -> Option<Vec<u8>> {
        self.streams.remove(&stream_id)?;
        Some(MuxFrame::new(stream_id, MsgType::Rst, reason, &[]).encode())
    }

    pub fn remove(&mut self, stream_id: u32) {
        self.streams.remove(&stream_id);
    }

    pub fn send_credit(&self, stream_id: u32) -> Option<u32> {
        self.streams.get(&stream_id).map(|f| f.send_credit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use escape_proto::mux::FIN_READ;
    use std::net::Ipv4Addr;

    fn addr() -> Address {
        Address::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    #[test]
    fn open_ok_grants_credit() {
        let mut m = ClientMux::new();
        m.open(1, addr(), 80).unwrap();
        let open = Open {
            address: addr(),
            port: 80,
            credit: 1024,
        };
        let frame = MuxFrame::new(1, MsgType::OpenOk, 0, &open.encode()).encode();
        let (actions, frames) = m.on_frame(&frame).unwrap();
        assert!(frames.is_empty());
        assert_eq!(
            actions,
            vec![ClientAction::Opened {
                stream_id: 1,
                address: addr(),
                port: 80,
                credit: 1024,
            }]
        );
        let frames = m.on_local_data(1, vec![7u8; 100]);
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn data_respects_credit_and_window() {
        let mut m = ClientMux::new();
        m.open(2, addr(), 80).unwrap();
        let open = Open {
            address: addr(),
            port: 80,
            credit: 10,
        };
        let ok = MuxFrame::new(2, MsgType::OpenOk, 0, &open.encode()).encode();
        m.on_frame(&ok).unwrap();
        let frames = m.on_local_data(2, vec![1u8; 25]);
        assert_eq!(frames.len(), 1);
        assert!(m.has_pending());
        let win = MuxFrame::new(2, MsgType::Window, 0, &100u32.to_be_bytes()).encode();
        let (_, frames) = m.on_frame(&win).unwrap();
        assert_eq!(frames.len(), 1);
        assert!(!m.has_pending());
    }

    #[test]
    fn server_open_and_error() {
        let mut m = ServerMux::new(4);
        let open = Open {
            address: addr(),
            port: 443,
            credit: 2048,
        };
        let frame = MuxFrame::new(9, MsgType::Open, 0, &open.encode()).encode();
        let (actions, _) = m.on_frame(&frame).unwrap();
        assert_eq!(
            actions,
            vec![ServerAction::Open {
                stream_id: 9,
                address: addr(),
                port: 443,
                credit: 2048,
            }]
        );
        assert!(m.on_open_ok(9, addr(), 12345).is_some());
        assert!(m.on_open_err(9, 5, "refused").is_some());
        assert!(m.is_empty());
    }

    #[test]
    fn half_close_flags() {
        let mut m = ClientMux::new();
        m.open(3, addr(), 80).unwrap();
        let fin = m.on_local_fin(3, FIN_READ).unwrap();
        let frame = mux::decode_frame(&fin).unwrap();
        assert_eq!(frame.msg_type, MsgType::Fin);
        assert_eq!(frame.flags, FIN_READ);
    }

    #[test]
    fn stream_limit_enforced() {
        let mut m = ServerMux::new(1);
        let open = Open {
            address: addr(),
            port: 80,
            credit: 1,
        };
        let payload = open.encode();
        m.on_frame(&MuxFrame::new(1, MsgType::Open, 0, &payload).encode())
            .unwrap();
        let (actions, frames) = m
            .on_frame(&MuxFrame::new(2, MsgType::Open, 0, &payload).encode())
            .unwrap();
        assert!(actions.is_empty());
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn receive_window_violation_resets_stream() {
        let mut m = ServerMux::new(4);
        let open = Open {
            address: addr(),
            port: 80,
            credit: DEFAULT_WINDOW,
        };
        m.on_frame(&MuxFrame::new(1, MsgType::Open, 0, &open.encode()).encode())
            .unwrap();
        let chunk = vec![0xAA; 32 * 1024];
        for _ in 0..8 {
            let (actions, frames) = m
                .on_frame(&MuxFrame::new(1, MsgType::Data, 0, &chunk).encode())
                .unwrap();
            assert_eq!(actions.len(), 1);
            assert!(frames.is_empty());
        }
        let (actions, frames) = m
            .on_frame(&MuxFrame::new(1, MsgType::Data, 0, &[1]).encode())
            .unwrap();
        assert_eq!(
            actions,
            vec![ServerAction::Reset {
                stream_id: 1,
                reason: 1,
            }]
        );
        assert_eq!(frames.len(), 1);
        assert!(m.is_empty());
    }
}
