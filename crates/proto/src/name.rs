use crate::dns::Name;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameEncoding {
    Base32,
    Base64Url,
    Base128,
}

impl NameEncoding {
    pub const ALL: [NameEncoding; 3] = [
        NameEncoding::Base32,
        NameEncoding::Base64Url,
        NameEncoding::Base128,
    ];

    pub fn bits_per_char(self) -> u8 {
        match self {
            NameEncoding::Base32 => 5,
            NameEncoding::Base64Url => 6,
            NameEncoding::Base128 => 7,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            NameEncoding::Base32 => "base32",
            NameEncoding::Base64Url => "base64url",
            NameEncoding::Base128 => "base128",
        }
    }

    pub fn encode(self, data: &[u8]) -> Vec<u8> {
        match self {
            NameEncoding::Base32 => encode_chars(data, 5, BASE32_ALPHABET),
            NameEncoding::Base64Url => encode_chars(data, 6, BASE64URL_ALPHABET),
            NameEncoding::Base128 => encode_chars(data, 7, &BASE128_ALPHABET),
        }
    }

    pub fn decode(self, chars: &[u8]) -> Result<Vec<u8>, NameError> {
        match self {
            NameEncoding::Base32 => decode_chars(chars, 5, base32_value),
            NameEncoding::Base64Url => decode_chars(chars, 6, base64url_value),
            NameEncoding::Base128 => decode_chars(chars, 7, base128_value),
        }
    }
}

const BASE32_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const BASE64URL_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const BASE128_ALPHABET: [u8; 128] = [
    b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o', b'p',
    b'q', b'r', b's', b't', b'u', b'v', b'w', b'x', b'y', b'z', b'A', b'B', b'C', b'D', b'E', b'F',
    b'G', b'H', b'I', b'J', b'K', b'L', b'M', b'N', b'O', b'P', b'Q', b'R', b'S', b'T', b'U', b'V',
    b'W', b'X', b'Y', b'Z', b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', 0xBC, 0xBD,
    0xBE, 0xBF, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD,
    0xCE, 0xCF, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD,
    0xDE, 0xDF, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED,
    0xEE, 0xEF, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD,
];

fn encode_chars(data: &[u8], bits: u8, alphabet: &[u8]) -> Vec<u8> {
    debug_assert_eq!(alphabet.len(), 1usize << bits);
    let mask = (1u32 << bits) - 1;
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(bits as usize));
    let mut acc = 0u32;
    let mut nbits = 0u8;
    for &byte in data {
        acc = (acc << 8) | byte as u32;
        nbits += 8;
        while nbits >= bits {
            nbits -= bits;
            out.push(alphabet[((acc >> nbits) & mask) as usize]);
        }
    }
    if nbits > 0 {
        out.push(alphabet[((acc << (bits - nbits)) & mask) as usize]);
    }
    out
}

fn decode_chars(
    chars: &[u8],
    bits: u8,
    value_of: impl Fn(u8) -> Option<u8>,
) -> Result<Vec<u8>, NameError> {
    let mut out = Vec::with_capacity(chars.len() * bits as usize / 8);
    let mut acc = 0u32;
    let mut nbits = 0u8;
    for &c in chars {
        let v = value_of(c).ok_or(NameError::InvalidEncoding)?;
        acc = (acc << bits) | v as u32;
        nbits += bits;
        while nbits >= 8 {
            nbits -= 8;
            out.push(((acc >> nbits) & 0xFF) as u8);
        }
    }
    if nbits >= bits || (nbits > 0 && (acc & ((1u32 << nbits) - 1)) != 0) {
        return Err(NameError::InvalidEncoding);
    }
    Ok(out)
}

fn base32_value(c: u8) -> Option<u8> {
    match c.to_ascii_lowercase() {
        b'a'..=b'z' => Some(c.to_ascii_lowercase() - b'a'),
        b'2'..=b'7' => Some(c - b'2' + 26),
        _ => None,
    }
}

fn base64url_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn base128_value(c: u8) -> Option<u8> {
    static REV: std::sync::OnceLock<[u8; 256]> = std::sync::OnceLock::new();
    let rev = REV.get_or_init(|| {
        let mut t = [0xFFu8; 256];
        for (i, &b) in BASE128_ALPHABET.iter().enumerate() {
            t[b as usize] = i as u8;
        }
        t
    });
    let v = rev[c as usize];
    (v != 0xFF).then_some(v)
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NameError {
    #[error("payload {len} exceeds qname capacity {capacity}")]
    TooLong { len: usize, capacity: usize },
    #[error("invalid encoded name")]
    InvalidEncoding,
    #[error("name is not under the tunnel domain")]
    DomainMismatch,
    #[error("missing session label")]
    NoSession,
}

#[derive(Clone, Debug)]
pub struct QnameCodec {
    pub domain: Name,
    pub encoding: NameEncoding,
    pub max_wire: usize,
}

impl QnameCodec {
    pub fn new(domain: Name, encoding: NameEncoding) -> Self {
        Self {
            domain,
            encoding,
            max_wire: 255,
        }
    }

    pub fn with_max_wire(mut self, max_wire: usize) -> Self {
        self.max_wire = max_wire;
        self
    }

    pub fn capacity(&self, session_label_len: usize) -> usize {
        let suffix = self.domain.wire_len();
        let session = 1 + session_label_len;
        let avail = self.max_wire.saturating_sub(suffix + session);
        if avail < 3 {
            return 0;
        }
        let mut chars = avail - 1;
        while chars + chars.div_ceil(63) > avail {
            chars -= 1;
        }
        chars * self.encoding.bits_per_char() as usize / 8
    }

    pub fn encode(&self, session_label: &[u8], data: &[u8]) -> Result<Name, NameError> {
        if session_label.is_empty() || session_label.len() > 63 {
            return Err(NameError::InvalidEncoding);
        }
        let cap = self.capacity(session_label.len());
        if data.len() > cap {
            return Err(NameError::TooLong {
                len: data.len(),
                capacity: cap,
            });
        }
        let encoded = self.encoding.encode(data);
        let mut labels =
            Vec::with_capacity(1 + encoded.len().div_ceil(63) + self.domain.labels.len());
        labels.push(session_label.to_vec());
        for chunk in encoded.chunks(63) {
            labels.push(chunk.to_vec());
        }
        labels.extend(self.domain.labels.iter().cloned());
        let name = Name::from_labels(labels).map_err(|_| NameError::InvalidEncoding)?;
        if name.wire_len() > self.max_wire {
            return Err(NameError::TooLong {
                len: data.len(),
                capacity: cap,
            });
        }
        Ok(name)
    }

    pub fn decode(&self, name: &Name) -> Result<(Vec<u8>, Vec<u8>), NameError> {
        let prefix = name
            .strip_suffix(&self.domain)
            .ok_or(NameError::DomainMismatch)?;
        if prefix.is_empty() {
            return Err(NameError::NoSession);
        }
        let session = prefix[0].clone();
        let mut chars = Vec::new();
        for label in &prefix[1..] {
            chars.extend_from_slice(label);
        }
        let data = self
            .encoding
            .decode(&chars)
            .map_err(|_| NameError::InvalidEncoding)?;
        Ok((session, data))
    }
}

pub const MODE_CODE_AUTO: u8 = b's';
pub const MODE_CODE_TXT_RAW: u8 = b'r';
pub const MODE_CODE_TXT_BASE32: u8 = b'b';
pub const MODE_CODE_TXT_BASE64: u8 = b'6';
pub const MODE_CODE_PROBE: u8 = b'p';

pub fn session_label_code(session: &[u8; 4], code: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 7);
    out.push(code);
    out.extend(NameEncoding::Base32.encode(session));
    out
}

pub fn session_label(session: &[u8; 4]) -> Vec<u8> {
    session_label_code(session, MODE_CODE_AUTO)
}

pub fn session_label_probe(nonce: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 7);
    out.push(MODE_CODE_PROBE);
    out.extend(NameEncoding::Base32.encode(&nonce.to_be_bytes()));
    out
}

pub fn parse_session_label_code(label: &[u8]) -> Option<(u8, [u8; 4])> {
    if label.len() < 2 {
        return None;
    }
    let decoded = NameEncoding::Base32.decode(&label[1..]).ok()?;
    if decoded.len() != 4 {
        return None;
    }
    Some((label[0], [decoded[0], decoded[1], decoded[2], decoded[3]]))
}

pub fn parse_session_label(label: &[u8]) -> Option<[u8; 4]> {
    parse_session_label_code(label).map(|(_, id)| id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codec() -> QnameCodec {
        QnameCodec::new(
            Name::from_dotted("t.example.com").unwrap(),
            NameEncoding::Base32,
        )
    }

    #[test]
    fn bit_roundtrips() {
        let data: Vec<u8> = (0..=255).cycle().take(700).collect();
        for enc in NameEncoding::ALL {
            let encoded = enc.encode(&data);
            let decoded = enc.decode(&encoded).unwrap();
            assert_eq!(decoded, data, "{}", enc.name());
        }
    }

    #[test]
    fn qname_roundtrip_all_encodings() {
        let domain = Name::from_dotted("t.example.com").unwrap();
        let data: Vec<u8> = (0..=255).cycle().take(120).collect();
        for enc in NameEncoding::ALL {
            let codec = QnameCodec::new(domain.clone(), enc);
            let label = session_label(&[1, 2, 3, 4]);
            let name = codec.encode(&label, &data).unwrap();
            assert!(name.wire_len() <= 255);
            let (session, decoded) = codec.decode(&name).unwrap();
            assert_eq!(session, label);
            assert_eq!(decoded, data, "{}", enc.name());
        }
    }

    #[test]
    fn capacity_matches_encode() {
        let c = codec();
        let label = session_label(&[9, 9, 9, 9]);
        let cap = c.capacity(label.len());
        assert!(c.encode(&label, &vec![0u8; cap]).is_ok());
        assert!(c.encode(&label, &vec![0u8; cap + 1]).is_err());
    }

    #[test]
    fn session_label_roundtrip() {
        let s = [0xDE, 0xAD, 0xBE, 0xEF];
        let label = session_label(&s);
        assert_eq!(parse_session_label(&label), Some(s));
    }

    #[test]
    fn suffix_matching_is_case_insensitive() {
        let codec = QnameCodec::new(
            Name::from_dotted("T.Example.COM").unwrap(),
            NameEncoding::Base32,
        );
        let name = Name::from_dotted("s123.aaaa.t.example.com").unwrap();
        assert!(codec.decode(&name).is_ok());
    }

    #[test]
    fn non_canonical_padding_rejected() {
        assert!(NameEncoding::Base32.decode(b"abc").is_err());
        assert!(NameEncoding::Base64Url.decode(b"A").is_err());
    }
}
