use std::net::{Ipv4Addr, Ipv6Addr};

pub const MUX_HEADER_LEN: usize = 8;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const FIN_READ: u8 = 0x01;
pub const FIN_WRITE: u8 = 0x02;

pub const REPLY_SUCCESS: u8 = 0x00;
pub const REPLY_GENERAL_FAILURE: u8 = 0x01;
pub const REPLY_NOT_ALLOWED: u8 = 0x02;
pub const REPLY_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REPLY_HOST_UNREACHABLE: u8 = 0x04;
pub const REPLY_CONNECTION_REFUSED: u8 = 0x05;
pub const REPLY_TTL_EXPIRED: u8 = 0x06;
pub const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REPLY_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgType {
    Open = 0,
    OpenOk = 1,
    OpenErr = 2,
    Data = 3,
    Window = 4,
    Fin = 5,
    Rst = 6,
}

impl MsgType {
    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => MsgType::Open,
            1 => MsgType::OpenOk,
            2 => MsgType::OpenErr,
            3 => MsgType::Data,
            4 => MsgType::Window,
            5 => MsgType::Fin,
            6 => MsgType::Rst,
            _ => return None,
        })
    }

    pub fn code(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MuxError {
    #[error("mux frame too short")]
    Short,
    #[error("unknown mux message type {0}")]
    Kind(u8),
    #[error("mux frame length mismatch")]
    Length,
    #[error("invalid address type {0}")]
    AddressType(u8),
    #[error("truncated mux payload")]
    Truncated,
    #[error("domain name too long")]
    DomainTooLong,
    #[error("invalid utf-8 reason")]
    Reason,
    #[error("duplicate stream id {0}")]
    Duplicate(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    Domain(String),
}

impl Address {
    pub fn encoded_len(&self) -> usize {
        1 + match self {
            Address::V4(_) => 4,
            Address::V6(_) => 16,
            Address::Domain(d) => 1 + d.len(),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Address::V4(ip) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
            }
            Address::V6(ip) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
            }
            Address::Domain(name) => {
                out.push(ATYP_DOMAIN);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
            }
        }
    }

    pub fn decode(buf: &[u8], pos: &mut usize) -> Result<Self, MuxError> {
        let atyp = *buf.get(*pos).ok_or(MuxError::Truncated)?;
        *pos += 1;
        match atyp {
            ATYP_IPV4 => {
                let bytes = buf.get(*pos..*pos + 4).ok_or(MuxError::Truncated)?;
                *pos += 4;
                Ok(Address::V4(Ipv4Addr::from([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ])))
            }
            ATYP_IPV6 => {
                let bytes = buf.get(*pos..*pos + 16).ok_or(MuxError::Truncated)?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                *pos += 16;
                Ok(Address::V6(Ipv6Addr::from(octets)))
            }
            ATYP_DOMAIN => {
                let len = *buf.get(*pos).ok_or(MuxError::Truncated)? as usize;
                *pos += 1;
                let bytes = buf.get(*pos..*pos + len).ok_or(MuxError::Truncated)?;
                *pos += len;
                let name = std::str::from_utf8(bytes).map_err(|_| MuxError::Reason)?;
                Ok(Address::Domain(name.to_string()))
            }
            other => Err(MuxError::AddressType(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MuxFrame<'a> {
    pub stream_id: u32,
    pub msg_type: MsgType,
    pub flags: u8,
    pub payload: &'a [u8],
}

impl<'a> MuxFrame<'a> {
    pub fn new(stream_id: u32, msg_type: MsgType, flags: u8, payload: &'a [u8]) -> Self {
        Self {
            stream_id,
            msg_type,
            flags,
            payload,
        }
    }

    pub fn encoded_len(&self) -> usize {
        MUX_HEADER_LEN + self.payload.len()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.push(self.msg_type.code());
        out.push(self.flags);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(self.payload);
    }
}

pub fn decode_frame(buf: &[u8]) -> Result<MuxFrame<'_>, MuxError> {
    if buf.len() < MUX_HEADER_LEN {
        return Err(MuxError::Short);
    }
    let stream_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let msg_type = MsgType::from_code(buf[4]).ok_or(MuxError::Kind(buf[4]))?;
    let flags = buf[5];
    let len = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let payload = buf
        .get(MUX_HEADER_LEN..MUX_HEADER_LEN + len)
        .ok_or(MuxError::Length)?;
    Ok(MuxFrame {
        stream_id,
        msg_type,
        flags,
        payload,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub address: Address,
    pub port: u16,
    pub credit: u32,
}

impl Open {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.address.encoded_len() + 6);
        self.address.encode(&mut out);
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.credit.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, MuxError> {
        let mut pos = 0usize;
        let address = Address::decode(buf, &mut pos)?;
        let port = u16::from_be_bytes(
            buf.get(pos..pos + 2)
                .ok_or(MuxError::Truncated)?
                .try_into()
                .unwrap(),
        );
        pos += 2;
        let credit = u32::from_be_bytes(
            buf.get(pos..pos + 4)
                .ok_or(MuxError::Truncated)?
                .try_into()
                .unwrap(),
        );
        pos += 4;
        if pos != buf.len() {
            return Err(MuxError::Length);
        }
        Ok(Self {
            address,
            port,
            credit,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenErr {
    pub reply: u8,
    pub reason: String,
}

impl OpenErr {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.reason.len());
        out.push(self.reply);
        out.extend_from_slice(self.reason.as_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, MuxError> {
        let reply = *buf.first().ok_or(MuxError::Truncated)?;
        let reason = std::str::from_utf8(&buf[1..])
            .map_err(|_| MuxError::Reason)?
            .to_string();
        Ok(Self { reply, reason })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let payload = b"hello mux";
        let f = MuxFrame::new(0xDEADBEEF, MsgType::Data, 0, payload);
        let wire = f.encode();
        let decoded = decode_frame(&wire).unwrap();
        assert_eq!(decoded.stream_id, 0xDEADBEEF);
        assert_eq!(decoded.msg_type, MsgType::Data);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn truncated_frame_rejected() {
        let f = MuxFrame::new(1, MsgType::Data, 0, b"abcdef");
        let wire = f.encode();
        assert_eq!(decode_frame(&wire[..4]), Err(MuxError::Short));
        assert_eq!(decode_frame(&wire[..10]), Err(MuxError::Length));
    }

    #[test]
    fn open_roundtrip_all_addresses() {
        for address in [
            Address::V4(Ipv4Addr::new(127, 0, 0, 1)),
            Address::V6(Ipv6Addr::LOCALHOST),
            Address::Domain("example.com".into()),
        ] {
            let open = Open {
                address: address.clone(),
                port: 443,
                credit: 262144,
            };
            let wire = open.encode();
            assert_eq!(Open::decode(&wire).unwrap(), open);
        }
    }

    #[test]
    fn open_error_roundtrip() {
        let err = OpenErr {
            reply: 0x05,
            reason: "connection refused".into(),
        };
        assert_eq!(OpenErr::decode(&err.encode()).unwrap(), err);
    }

    #[test]
    fn bad_address_type_rejected() {
        let buf = [0x02u8, 0, 0];
        let mut pos = 0;
        assert_eq!(
            Address::decode(&buf, &mut pos),
            Err(MuxError::AddressType(2))
        );
    }
}
