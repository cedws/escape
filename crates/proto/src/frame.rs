pub const FRAME_VERSION: u8 = 3;
pub const FRAME_HEADER_LEN: usize = 18;

pub const FLAG_SYN: u8 = 0x01;
pub const FLAG_FIN: u8 = 0x02;
pub const FLAG_CASE_OK: u8 = 0x04;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Data,
    Ack,
    Ping,
    Caps,
    Close,
}

impl FrameKind {
    pub fn code(self) -> u8 {
        match self {
            FrameKind::Data => 0,
            FrameKind::Ack => 1,
            FrameKind::Ping => 2,
            FrameKind::Caps => 3,
            FrameKind::Close => 4,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => FrameKind::Data,
            1 => FrameKind::Ack,
            2 => FrameKind::Ping,
            3 => FrameKind::Caps,
            4 => FrameKind::Close,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: FrameKind,
    pub flags: u8,
    pub seq: u16,
    pub ack: u16,
    pub sack: u64,
    pub window: u16,
    /// Milliseconds between the sender of this frame receiving the newest
    /// segment it acknowledges and sending this frame. Lets the peer keep
    /// that wait out of its round-trip estimate.
    pub ack_delay: u16,
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn encoded_len(&self) -> usize {
        FRAME_HEADER_LEN + self.payload.len()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push((FRAME_VERSION << 4) | self.kind.code());
        out.push(self.flags);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        out.extend_from_slice(&self.sack.to_be_bytes());
        out.extend_from_slice(&self.window.to_be_bytes());
        out.extend_from_slice(&self.ack_delay.to_be_bytes());
        out.extend_from_slice(self.payload);
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame too short")]
    Short,
    #[error("unsupported frame version {0}")]
    Version(u8),
    #[error("unknown frame kind {0}")]
    Kind(u8),
}

pub fn decode_frame(buf: &[u8]) -> Result<Frame<'_>, FrameError> {
    if buf.len() < FRAME_HEADER_LEN {
        return Err(FrameError::Short);
    }
    let version = buf[0] >> 4;
    if version != FRAME_VERSION {
        return Err(FrameError::Version(version));
    }
    let kind = FrameKind::from_code(buf[0] & 0x0F).ok_or(FrameError::Kind(buf[0] & 0x0F))?;
    let flags = buf[1];
    let seq = u16::from_be_bytes([buf[2], buf[3]]);
    let ack = u16::from_be_bytes([buf[4], buf[5]]);
    let sack = u64::from_be_bytes([
        buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], buf[12], buf[13],
    ]);
    let window = u16::from_be_bytes([buf[14], buf[15]]);
    let ack_delay = u16::from_be_bytes([buf[16], buf[17]]);
    Ok(Frame {
        kind,
        flags,
        seq,
        ack,
        sack,
        window,
        ack_delay,
        payload: &buf[FRAME_HEADER_LEN..],
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub version: u8,
    pub record_mask: u8,
    pub upstream_mask: u8,
    pub downstream_mask: u8,
    pub flags: u8,
    pub multi_question: u8,
    pub observed_record: u8,
    pub edns_payload: u16,
    pub upstream_cap: u16,
    pub downstream_cap: u16,
    pub nonce: u32,
}

pub const CAP_CASE_OK: u8 = 0x01;
pub const CAP_EDNS_SEEN: u8 = 0x02;
pub const CAP_OPT_FORWARDED: u8 = 0x04;
pub const CAP_MULTIQ_SEEN: u8 = 0x08;
pub const CAP_RAW_NAME_OK: u8 = 0x10;
pub const CAP_TCP: u8 = 0x20;

pub const CAPS_LEN: usize = 17;

impl Caps {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CAPS_LEN);
        out.push(self.version);
        out.push(self.record_mask);
        out.push(self.upstream_mask);
        out.push(self.downstream_mask);
        out.push(self.flags);
        out.push(self.multi_question);
        out.push(self.observed_record);
        out.extend_from_slice(&self.edns_payload.to_be_bytes());
        out.extend_from_slice(&self.upstream_cap.to_be_bytes());
        out.extend_from_slice(&self.downstream_cap.to_be_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < CAPS_LEN {
            return None;
        }
        Some(Self {
            version: buf[0],
            record_mask: buf[1],
            upstream_mask: buf[2],
            downstream_mask: buf[3],
            flags: buf[4],
            multi_question: buf[5],
            observed_record: buf[6],
            edns_payload: u16::from_be_bytes([buf[7], buf[8]]),
            upstream_cap: u16::from_be_bytes([buf[9], buf[10]]),
            downstream_cap: u16::from_be_bytes([buf[11], buf[12]]),
            nonce: u32::from_be_bytes([buf[13], buf[14], buf[15], buf[16]]),
        })
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let payload = b"hello world";
        let f = Frame {
            kind: FrameKind::Data,
            flags: 0,
            seq: 1234,
            ack: 5678,
            sack: 0xDEADBEEF_DEADBEEF,
            window: 32,
            ack_delay: 1500,
            payload,
        };
        let wire = f.encode();
        let decoded = decode_frame(&wire).unwrap();
        assert_eq!(decoded.ack_delay, 1500);
        assert_eq!(decoded.kind, FrameKind::Data);
        assert_eq!(decoded.seq, 1234);
        assert_eq!(decoded.ack, 5678);
        assert_eq!(decoded.sack, 0xDEADBEEF_DEADBEEF);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn caps_roundtrip() {
        let c = Caps {
            version: 1,
            record_mask: 0b101,
            upstream_mask: 0b011,
            downstream_mask: 0b111,
            flags: CAP_CASE_OK | CAP_TCP,
            multi_question: 2,
            observed_record: 1,
            edns_payload: 4096,
            upstream_cap: 1500,
            downstream_cap: 65000,
            nonce: 0xCAFEBABE,
        };
        assert_eq!(Caps::decode(&c.encode()), Some(c));
    }
}
