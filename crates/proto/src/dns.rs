use std::fmt;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_NULL: u16 = 10;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_PRIVATE: u16 = 65399;

pub const CLASS_IN: u16 = 1;
pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_AA: u16 = 0x0400;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const FLAG_RA: u16 = 0x0080;
pub const FLAG_AD: u16 = 0x0020;
pub const FLAG_CD: u16 = 0x0010;

pub const RCODE_NOERROR: u16 = 0;
pub const RCODE_FORMERR: u16 = 1;
pub const RCODE_SERVFAIL: u16 = 2;
pub const RCODE_NXDOMAIN: u16 = 3;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DnsError {
    #[error("truncated dns message")]
    Truncated,
    #[error("bad label encoding")]
    BadLabel,
    #[error("bad compression pointer")]
    BadPointer,
    #[error("name too long")]
    NameTooLong,
    #[error("label too long")]
    LabelTooLong,
    #[error("trailing garbage")]
    TrailingGarbage,
    #[error("invalid txt rdata")]
    InvalidTxt,
    #[error("invalid edns option")]
    InvalidOption,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Name {
    pub labels: Vec<Vec<u8>>,
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_dotted())
    }
}

impl Name {
    pub fn root() -> Self {
        Self { labels: Vec::new() }
    }

    pub fn from_dotted(s: &str) -> Result<Self, DnsError> {
        let s = s.trim_end_matches('.');
        if s.is_empty() {
            return Ok(Self::root());
        }
        let mut labels = Vec::new();
        for part in s.split('.') {
            if part.is_empty() {
                return Err(DnsError::BadLabel);
            }
            let bytes = part.as_bytes();
            if bytes.len() > 63 {
                return Err(DnsError::LabelTooLong);
            }
            labels.push(bytes.to_vec());
        }
        let name = Self { labels };
        if name.wire_len() > 255 {
            return Err(DnsError::NameTooLong);
        }
        Ok(name)
    }

    pub fn from_labels(labels: Vec<Vec<u8>>) -> Result<Self, DnsError> {
        if labels.iter().any(|l| l.is_empty() || l.len() > 63) {
            return Err(DnsError::BadLabel);
        }
        let name = Self { labels };
        if name.wire_len() > 255 {
            return Err(DnsError::NameTooLong);
        }
        Ok(name)
    }

    pub fn to_dotted(&self) -> String {
        let mut out = String::new();
        for (i, label) in self.labels.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            out.push_str(&String::from_utf8_lossy(label));
        }
        out
    }

    pub fn wire_len(&self) -> usize {
        1 + self.labels.iter().map(|l| 1 + l.len()).sum::<usize>()
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        for label in &self.labels {
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        }
        out.push(0);
    }

    pub fn decode(buf: &[u8], pos: &mut usize) -> Result<Self, DnsError> {
        let (name, end) = Self::decode_at(buf, *pos)?;
        *pos = end;
        Ok(name)
    }

    fn decode_at(buf: &[u8], start: usize) -> Result<(Self, usize), DnsError> {
        let mut labels = Vec::new();
        let mut p = start;
        let mut end = None;
        let mut jumps = 0usize;
        loop {
            let len = *buf.get(p).ok_or(DnsError::Truncated)?;
            if len & 0xC0 == 0xC0 {
                let lo = *buf.get(p + 1).ok_or(DnsError::Truncated)?;
                let ptr = (((len & 0x3F) as usize) << 8) | lo as usize;
                if end.is_none() {
                    end = Some(p + 2);
                }
                if ptr >= p {
                    return Err(DnsError::BadPointer);
                }
                p = ptr;
                jumps += 1;
                if jumps > 128 {
                    return Err(DnsError::BadPointer);
                }
                continue;
            }
            if len & 0xC0 != 0 {
                return Err(DnsError::BadLabel);
            }
            p += 1;
            if len == 0 {
                if end.is_none() {
                    end = Some(p);
                }
                break;
            }
            let l = len as usize;
            let bytes = buf.get(p..p + l).ok_or(DnsError::Truncated)?;
            labels.push(bytes.to_vec());
            p += l;
            if labels.len() > 127 {
                return Err(DnsError::BadLabel);
            }
        }
        let name = Self { labels };
        if name.wire_len() > 255 {
            return Err(DnsError::NameTooLong);
        }
        Ok((name, end.unwrap_or(p)))
    }

    pub fn ends_with(&self, suffix: &Name) -> bool {
        if suffix.labels.len() > self.labels.len() {
            return false;
        }
        let offset = self.labels.len() - suffix.labels.len();
        self.labels[offset..]
            .iter()
            .zip(&suffix.labels)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn eq_ignore_ascii_case(&self, other: &Name) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(&other.labels)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn strip_suffix(&self, suffix: &Name) -> Option<Vec<Vec<u8>>> {
        if !self.ends_with(suffix) {
            return None;
        }
        let n = self.labels.len() - suffix.labels.len();
        Some(self.labels[..n].to_vec())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

impl Question {
    pub fn new(name: Name, qtype: u16) -> Self {
        Self {
            name,
            qtype,
            qclass: CLASS_IN,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl Record {
    pub fn new(name: Name, rtype: u16, ttl: u32, rdata: Vec<u8>) -> Self {
        Self {
            name,
            rtype,
            class: CLASS_IN,
            ttl,
            rdata,
        }
    }

    pub fn is_opt(&self) -> bool {
        self.rtype == TYPE_OPT
    }

    pub fn opt_udp_payload(&self) -> u16 {
        self.class
    }

    pub fn opt_options(&self) -> Result<Vec<EdnsOption>, DnsError> {
        let mut out = Vec::new();
        let mut p = 0usize;
        while p + 4 <= self.rdata.len() {
            let code = u16::from_be_bytes([self.rdata[p], self.rdata[p + 1]]);
            let len = u16::from_be_bytes([self.rdata[p + 2], self.rdata[p + 3]]) as usize;
            p += 4;
            let data = self
                .rdata
                .get(p..p + len)
                .ok_or(DnsError::InvalidOption)?
                .to_vec();
            p += len;
            out.push(EdnsOption { code, data });
        }
        if p != self.rdata.len() {
            return Err(DnsError::InvalidOption);
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

impl EdnsOption {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.code.to_be_bytes());
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edns {
    pub udp_payload: u16,
    pub options: Vec<EdnsOption>,
}

impl Edns {
    pub fn new(udp_payload: u16) -> Self {
        Self {
            udp_payload,
            options: Vec::new(),
        }
    }

    pub fn with_option(mut self, code: u16, data: Vec<u8>) -> Self {
        self.options.push(EdnsOption { code, data });
        self
    }

    fn to_record(&self) -> Record {
        let mut rdata = Vec::new();
        for opt in &self.options {
            opt.encode(&mut rdata);
        }
        Record {
            name: Name::root(),
            rtype: TYPE_OPT,
            class: self.udp_payload,
            ttl: 0,
            rdata,
        }
    }

    pub fn encoded_len(&self) -> usize {
        11 + self.options.iter().map(|o| 4 + o.data.len()).sum::<usize>()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    pub fn parse(buf: &[u8]) -> Result<Self, DnsError> {
        if buf.len() < 12 {
            return Err(DnsError::Truncated);
        }
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let ns = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        let ar = u16::from_be_bytes([buf[10], buf[11]]) as usize;

        let mut pos = 12usize;
        let max_q = buf.len().saturating_sub(pos) / 5;
        let mut questions = Vec::with_capacity(qd.min(max_q));
        for _ in 0..qd {
            let name = Name::decode(buf, &mut pos)?;
            if pos + 4 > buf.len() {
                return Err(DnsError::Truncated);
            }
            let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let qclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        let answers = parse_records(buf, &mut pos, an)?;
        let authority = parse_records(buf, &mut pos, ns)?;
        let additional = parse_records(buf, &mut pos, ar)?;

        Ok(Self {
            id,
            flags,
            questions,
            answers,
            authority,
            additional,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authority.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.additional.len() as u16).to_be_bytes());

        let mut first_question = None;
        for q in &self.questions {
            if first_question.is_none() {
                first_question = Some((q.name.clone(), out.len()));
            }
            q.name.encode(&mut out);
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }

        for rec in &self.answers {
            encode_record(rec, &mut out, first_question.as_ref());
        }
        for rec in &self.authority {
            encode_record(rec, &mut out, first_question.as_ref());
        }
        for rec in &self.additional {
            encode_record(rec, &mut out, first_question.as_ref());
        }
        out
    }

    pub fn rcode(&self) -> u16 {
        self.flags & 0x000F
    }

    pub fn opt(&self) -> Option<&Record> {
        self.additional.iter().find(|r| r.is_opt())
    }

    pub fn opt_options(&self) -> Result<Vec<EdnsOption>, DnsError> {
        self.opt()
            .map(|r| r.opt_options())
            .unwrap_or(Ok(Vec::new()))
    }

    pub fn opt_udp_payload(&self) -> Option<u16> {
        self.opt().map(|r| r.opt_udp_payload())
    }
}

fn parse_records(buf: &[u8], pos: &mut usize, count: usize) -> Result<Vec<Record>, DnsError> {
    let max_r = buf.len().saturating_sub(*pos) / 11;
    let mut out = Vec::with_capacity(count.min(max_r));
    for _ in 0..count {
        let name = Name::decode(buf, pos)?;
        if *pos + 10 > buf.len() {
            return Err(DnsError::Truncated);
        }
        let rtype = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
        let class = u16::from_be_bytes([buf[*pos + 2], buf[*pos + 3]]);
        let ttl = u32::from_be_bytes([buf[*pos + 4], buf[*pos + 5], buf[*pos + 6], buf[*pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[*pos + 8], buf[*pos + 9]]) as usize;
        *pos += 10;
        let rdata = buf
            .get(*pos..*pos + rdlen)
            .ok_or(DnsError::Truncated)?
            .to_vec();
        *pos += rdlen;
        out.push(Record {
            name,
            rtype,
            class,
            ttl,
            rdata,
        });
    }
    Ok(out)
}

fn encode_record(rec: &Record, out: &mut Vec<u8>, first_question: Option<&(Name, usize)>) {
    if rec.rtype == TYPE_OPT {
        out.push(0);
    } else if let Some((qname, offset)) = first_question {
        if rec.name == *qname && *offset <= 0x3FFF {
            out.push(0xC0 | ((*offset >> 8) as u8));
            out.push((*offset & 0xFF) as u8);
        } else {
            rec.name.encode(out);
        }
    } else {
        rec.name.encode(out);
    }
    out.extend_from_slice(&rec.rtype.to_be_bytes());
    out.extend_from_slice(&rec.class.to_be_bytes());
    out.extend_from_slice(&rec.ttl.to_be_bytes());
    out.extend_from_slice(&(rec.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rec.rdata);
}

pub fn encode_query(
    id: u16,
    questions: &[Question],
    edns: Option<&Edns>,
    recursion_desired: bool,
) -> Vec<u8> {
    let mut additional = Vec::new();
    if let Some(edns) = edns {
        additional.push(edns.to_record());
    }
    let msg = Message {
        id,
        flags: if recursion_desired { FLAG_RD } else { 0 },
        questions: questions.to_vec(),
        answers: Vec::new(),
        authority: Vec::new(),
        additional,
    };
    msg.encode()
}

pub fn encode_response(
    id: u16,
    questions: &[Question],
    answers: Vec<Record>,
    edns: Option<&Edns>,
    authoritative: bool,
    rcode: u16,
) -> Vec<u8> {
    encode_response_full(
        id,
        questions,
        answers,
        Vec::new(),
        edns,
        authoritative,
        rcode,
    )
}

pub fn encode_response_full(
    id: u16,
    questions: &[Question],
    answers: Vec<Record>,
    authority: Vec<Record>,
    edns: Option<&Edns>,
    authoritative: bool,
    rcode: u16,
) -> Vec<u8> {
    let mut additional = Vec::new();
    if let Some(edns) = edns {
        additional.push(edns.to_record());
    }
    let msg = Message {
        id,
        flags: FLAG_QR | if authoritative { FLAG_AA } else { 0 } | FLAG_RD | (rcode & 0x000F),
        questions: questions.to_vec(),
        answers,
        authority,
        additional,
    };
    msg.encode()
}

pub fn txt_rdata(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len().div_ceil(255));
    for chunk in data.chunks(255) {
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }
    out
}

pub fn txt_data(rdata: &[u8]) -> Result<Vec<u8>, DnsError> {
    let mut out = Vec::with_capacity(rdata.len());
    let mut p = 0usize;
    while p < rdata.len() {
        let len = rdata[p] as usize;
        p += 1;
        let chunk = rdata.get(p..p + len).ok_or(DnsError::InvalidTxt)?;
        out.extend_from_slice(chunk);
        p += len;
    }
    Ok(out)
}

pub fn txt_overhead(len: usize) -> usize {
    len.div_ceil(255)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_roundtrip() {
        let name = Name::from_dotted("a.b.example.com").unwrap();
        let mut out = Vec::new();
        name.encode(&mut out);
        let mut pos = 0;
        assert_eq!(Name::decode(&out, &mut pos).unwrap(), name);
        assert_eq!(pos, out.len());
    }

    #[test]
    fn compression_roundtrip() {
        let qname = Name::from_dotted("s123.data.example.com").unwrap();
        let q = Question::new(qname.clone(), TYPE_TXT);
        let answer = Record::new(qname.clone(), TYPE_TXT, 0, txt_rdata(b"hello"));
        let msg = Message {
            id: 7,
            flags: FLAG_QR | FLAG_AA,
            questions: vec![q],
            answers: vec![answer],
            authority: Vec::new(),
            additional: Vec::new(),
        };
        let wire = msg.encode();
        let parsed = Message::parse(&wire).unwrap();
        assert_eq!(parsed.id, 7);
        assert_eq!(parsed.questions[0].name, qname);
        assert_eq!(parsed.answers[0].rdata, txt_rdata(b"hello"));
        assert!(wire.len() < 80);
    }

    #[test]
    fn edns_roundtrip() {
        let qname = Name::from_dotted("x.example.com").unwrap();
        let edns = Edns::new(4096).with_option(65001, vec![1, 2, 3, 4]);
        let wire = encode_query(42, &[Question::new(qname, TYPE_NULL)], Some(&edns), true);
        let msg = Message::parse(&wire).unwrap();
        assert_eq!(msg.opt_udp_payload(), Some(4096));
        let opts = msg.opt_options().unwrap();
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0].code, 65001);
        assert_eq!(opts[0].data, vec![1, 2, 3, 4]);
    }

    #[test]
    fn txt_chunking() {
        let data = vec![0xA5; 600];
        let rdata = txt_rdata(&data);
        assert_eq!(rdata.len(), 600 + 3);
        assert_eq!(txt_data(&rdata).unwrap(), data);
    }

    #[test]
    fn absurd_header_counts_fail_without_large_allocation() {
        let crafted = [
            0x00, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        assert_eq!(Message::parse(&crafted), Err(DnsError::Truncated));
    }
}
