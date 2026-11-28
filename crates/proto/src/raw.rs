pub const MAGIC: [u8; 8] = *b"ESCAPE01";
pub const HEADER_LEN: usize = 12;
pub const SEG_SIZE: usize = 1000;

pub fn encode(session: &[u8; 4], frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + frame.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(session);
    out.extend_from_slice(frame);
    out
}

pub fn decode(buf: &[u8]) -> Option<([u8; 4], &[u8])> {
    if buf.len() < HEADER_LEN || buf[..8] != MAGIC {
        return None;
    }
    let session = [buf[8], buf[9], buf[10], buf[11]];
    Some((session, &buf[HEADER_LEN..]))
}

pub fn is_raw(buf: &[u8]) -> bool {
    buf.len() >= HEADER_LEN && buf[..8] == MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_packet_roundtrip() {
        let session = [1, 2, 3, 4];
        let packet = encode(&session, b"hello");
        let (got, frame) = decode(&packet).unwrap();
        assert_eq!(got, session);
        assert_eq!(frame, b"hello");
        assert!(is_raw(&packet));
        assert!(!is_raw(b"\x00\x01"));
    }
}
