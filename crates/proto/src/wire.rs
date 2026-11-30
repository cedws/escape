use crate::dns::{
    DnsError, Edns, EdnsOption, Message, Question, Record, encode_query, encode_response, txt_data,
    txt_rdata,
};
use crate::frame::{Caps, Frame, FrameKind, decode_frame};
use crate::mode::{RdataEncoding, RecordType, WireMode};
use crate::name::{NameEncoding, NameError, QnameCodec, parse_session_label, session_label};

pub const OPT_FRAME_CODE: u16 = 65001;

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("dns: {0}")]
    Dns(#[from] DnsError),
    #[error("name: {0}")]
    Name(#[from] NameError),
    #[error("frame: {0}")]
    Frame(#[from] crate::frame::FrameError),
    #[error("query has no questions")]
    NoQuestions,
    #[error("too many frames for one query")]
    TooManyFrames,
    #[error("unsupported record type")]
    UnsupportedRecord,
    #[error("response exceeds negotiated size")]
    ResponseTooLong,
    #[error("no decodable frame")]
    NoFrame,
}

#[derive(Clone, Debug)]
pub struct DecodedQuery {
    pub id: u16,
    pub session_label: Vec<u8>,
    pub session: Option<[u8; 4]>,
    pub mode_code: u8,
    pub frames: Vec<Vec<u8>>,
    pub upstream: NameEncoding,
    pub edns_payload: Option<u16>,
    pub opt_options: Vec<EdnsOption>,
    pub qtype: u16,
    pub questions: Vec<Question>,
    pub qname_wire: usize,
    pub caps: Option<Caps>,
}

#[derive(Clone, Debug)]
pub struct DecodedResponse {
    pub frames: Vec<Vec<u8>>,
    pub downstream: Option<RdataEncoding>,
    pub opt_options: Vec<EdnsOption>,
    pub caps: Option<Caps>,
}

#[derive(Clone, Debug)]
pub struct WireCodec {
    pub domain: crate::dns::Name,
    pub mode: WireMode,
    pub session_label: Vec<u8>,
}

impl WireCodec {
    pub fn new(domain: crate::dns::Name, mode: WireMode, session_label: Vec<u8>) -> Self {
        Self {
            domain,
            mode,
            session_label,
        }
    }

    pub fn for_session(domain: crate::dns::Name, mode: WireMode, session: &[u8; 4]) -> Self {
        Self {
            domain,
            mode,
            session_label: session_label(session),
        }
    }

    fn codec(&self, enc: NameEncoding) -> QnameCodec {
        QnameCodec::new(self.domain.clone(), enc).with_max_wire(self.mode.max_wire_name as usize)
    }

    pub fn encode_query(
        &self,
        id: u16,
        frames: &[Vec<u8>],
        recursion_desired: bool,
    ) -> Result<Vec<u8>, WireError> {
        let max_q = self.mode.multi_question.max(1) as usize;
        let max_frames = max_q
            + if self.mode.opt_options {
                self.mode.opt_option_count.max(1) as usize
            } else {
                0
            };
        if frames.len() > max_frames {
            return Err(WireError::TooManyFrames);
        }
        let codec = self.codec(self.mode.upstream);
        let mut questions = Vec::new();
        for frame in frames.iter().take(max_q) {
            let name = codec.encode(&self.session_label, frame)?;
            questions.push(Question::new(name, self.mode.qtype()));
        }
        if questions.is_empty() {
            let name = codec.encode(&self.session_label, &[])?;
            questions.push(Question::new(name, self.mode.qtype()));
        }

        let mut edns = if self.mode.edns || self.mode.opt_options {
            Some(Edns::new(self.mode.udp_payload.max(512)))
        } else {
            None
        };
        if let Some(edns) = edns.as_mut() {
            for frame in frames.iter().skip(max_q) {
                edns.options.push(EdnsOption {
                    code: OPT_FRAME_CODE,
                    data: frame.clone(),
                });
            }
        }
        Ok(encode_query(
            id,
            &questions,
            edns.as_ref(),
            recursion_desired,
        ))
    }

    pub fn decode_query(&self, msg: &Message) -> Result<DecodedQuery, WireError> {
        let first = msg.questions.first().ok_or(WireError::NoQuestions)?;
        let prefix = first
            .name
            .strip_suffix(&self.domain)
            .ok_or(NameError::DomainMismatch)?;
        if prefix.is_empty() {
            return Err(NameError::NoSession.into());
        }
        let session_label = prefix[0].clone();
        let session = parse_session_label(&session_label);
        let mode_code = session_label.first().copied().unwrap_or(b's');

        let mut frames = Vec::new();
        let mut used = None;
        for q in &msg.questions {
            let mut order = Vec::with_capacity(3);
            let q_prefix = q.name.strip_suffix(&self.domain);
            let data_bytes = q_prefix.as_deref().and_then(|p| p.get(1..));
            let has_high = data_bytes
                .into_iter()
                .flatten()
                .flatten()
                .any(|&b| b >= 0x80);
            let has_non_b32 = data_bytes.into_iter().flatten().flatten().any(|&b| {
                let lc = b.to_ascii_lowercase();
                !matches!(lc, b'a'..=b'z' | b'2'..=b'7')
            });
            let mut push_enc = |enc: NameEncoding| {
                if !order.contains(&enc) {
                    order.push(enc);
                }
            };
            if has_high {
                push_enc(NameEncoding::Base128);
            } else if has_non_b32 {
                if self.mode.upstream != NameEncoding::Base32 {
                    push_enc(self.mode.upstream);
                }
                push_enc(NameEncoding::Base64Url);
                push_enc(NameEncoding::Base128);
            } else {
                push_enc(self.mode.upstream);
                for enc in NameEncoding::ALL {
                    push_enc(enc);
                }
            }
            let mut found = false;
            for enc in &order {
                let codec = self.codec(*enc);
                if let Ok((_, data)) = codec.decode(&q.name) {
                    if data.is_empty() || decode_frame(&data).is_ok() {
                        if used.is_none() {
                            used = Some(*enc);
                        }
                        if !data.is_empty() {
                            frames.push(data);
                        }
                        found = true;
                        break;
                    }
                }
            }
            if !found {
                return Err(WireError::NoFrame);
            }
        }

        let opt_options = msg.opt_options()?;
        for opt in &opt_options {
            if opt.code == OPT_FRAME_CODE && decode_frame(&opt.data).is_ok() {
                frames.push(opt.data.clone());
            }
        }

        let caps = frames.iter().find_map(|f| {
            let frame = decode_frame(f).ok()?;
            if frame.kind == FrameKind::Caps {
                Caps::decode(frame.payload)
            } else {
                None
            }
        });

        Ok(DecodedQuery {
            id: msg.id,
            session_label,
            session,
            mode_code,
            frames,
            upstream: used.unwrap_or(self.mode.upstream),
            edns_payload: msg.opt_udp_payload(),
            opt_options,
            qtype: first.qtype,
            questions: msg.questions.clone(),
            qname_wire: first.name.wire_len(),
            caps,
        })
    }

    pub fn encode_response(
        &self,
        query: &DecodedQuery,
        frames: &[Vec<u8>],
    ) -> Result<Vec<u8>, WireError> {
        let owner = query
            .questions
            .first()
            .map(|q| q.name.clone())
            .unwrap_or_else(crate::dns::Name::root);
        let mut answers = Vec::with_capacity(frames.len());
        for frame in frames {
            let (rtype, rdata) = self.encode_rdata(frame)?;
            answers.push(Record::new(owner.clone(), rtype, 0, rdata));
        }

        let payload = query
            .edns_payload
            .unwrap_or(self.mode.udp_payload)
            .min(self.mode.udp_payload)
            .max(512);
        let edns = if self.mode.edns || query.edns_payload.is_some() {
            Some(Edns::new(payload))
        } else {
            None
        };
        let wire = encode_response(
            query.id,
            &query.questions,
            answers,
            edns.as_ref(),
            true,
            crate::dns::RCODE_NOERROR,
        );
        if wire.len() > self.mode.total_response_len() {
            return Err(WireError::ResponseTooLong);
        }
        Ok(wire)
    }

    pub fn encode_error_response(&self, query: &DecodedQuery, rcode: u16) -> Vec<u8> {
        let edns = if self.mode.edns || query.edns_payload.is_some() {
            Some(Edns::new(self.mode.udp_payload.max(512)))
        } else {
            None
        };
        encode_response(
            query.id,
            &query.questions,
            Vec::new(),
            edns.as_ref(),
            true,
            rcode,
        )
    }

    fn encode_rdata(&self, frame: &[u8]) -> Result<(u16, Vec<u8>), WireError> {
        let (rtype, rdata) = match self.mode.record {
            RecordType::Null | RecordType::Private => (self.mode.record.qtype(), frame.to_vec()),
            RecordType::Txt => {
                let rdata = match self.mode.downstream {
                    RdataEncoding::Raw | RdataEncoding::TxtRaw => txt_rdata(frame),
                    RdataEncoding::TxtBase64 => txt_rdata(&NameEncoding::Base64Url.encode(frame)),
                    RdataEncoding::TxtBase32 => txt_rdata(&NameEncoding::Base32.encode(frame)),
                };
                (crate::dns::TYPE_TXT, rdata)
            }
            _ => return Err(WireError::UnsupportedRecord),
        };
        if rdata.len() > u16::MAX as usize {
            return Err(WireError::ResponseTooLong);
        }
        Ok((rtype, rdata))
    }

    pub fn decode_response(&self, msg: &Message) -> Result<DecodedResponse, WireError> {
        let mut frames = Vec::new();
        let mut used = None;
        for rec in &msg.answers {
            let candidates = match rec.rtype {
                crate::dns::TYPE_NULL | crate::dns::TYPE_PRIVATE => {
                    if decode_frame(&rec.rdata).is_ok() {
                        frames.push(rec.rdata.clone());
                    }
                    continue;
                }
                crate::dns::TYPE_TXT => {
                    let mut order = Vec::new();
                    if self.mode.downstream.is_txt() {
                        order.push(self.mode.downstream);
                    }
                    for enc in [
                        RdataEncoding::TxtRaw,
                        RdataEncoding::TxtBase64,
                        RdataEncoding::TxtBase32,
                    ] {
                        if !order.contains(&enc) {
                            order.push(enc);
                        }
                    }
                    order
                }
                _ => continue,
            };
            for enc in candidates {
                let data = match enc {
                    RdataEncoding::TxtRaw => txt_data(&rec.rdata)?,
                    RdataEncoding::TxtBase64 => {
                        match NameEncoding::Base64Url.decode(&txt_data(&rec.rdata)?) {
                            Ok(d) => d,
                            Err(_) => continue,
                        }
                    }
                    RdataEncoding::TxtBase32 => {
                        match NameEncoding::Base32.decode(&txt_data(&rec.rdata)?) {
                            Ok(d) => d,
                            Err(_) => continue,
                        }
                    }
                    RdataEncoding::Raw => continue,
                };
                if decode_frame(&data).is_ok() {
                    frames.push(data);
                    if used.is_none() {
                        used = Some(enc);
                    }
                    break;
                }
            }
        }

        let opt_options = msg.opt_options()?;
        for opt in &opt_options {
            if opt.code == OPT_FRAME_CODE && decode_frame(&opt.data).is_ok() {
                frames.push(opt.data.clone());
            }
        }

        let caps = frames.iter().find_map(|f| {
            let frame = decode_frame(f).ok()?;
            if frame.kind == FrameKind::Caps {
                Caps::decode(frame.payload)
            } else {
                None
            }
        });

        Ok(DecodedResponse {
            frames,
            downstream: used,
            opt_options,
            caps,
        })
    }
}

pub fn caps_frame(caps: &Caps) -> Vec<u8> {
    Frame {
        kind: FrameKind::Caps,
        flags: 0,
        seq: 0,
        ack: 0,
        sack: 0,
        window: 32,
        ack_delay: 0,
        payload: &caps.encode(),
    }
    .encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Name;
    use crate::frame::CAP_CASE_OK;

    fn domain() -> Name {
        Name::from_dotted("t.example.com").unwrap()
    }

    #[test]
    fn query_roundtrip() {
        let mode = WireMode::fallback();
        let codec = WireCodec::for_session(domain(), mode, &[1, 2, 3, 4]);
        let frame = caps_frame(&Caps {
            version: 1,
            record_mask: 0xFF,
            upstream_mask: 0xFF,
            downstream_mask: 0xFF,
            flags: CAP_CASE_OK,
            multi_question: 1,
            observed_record: 1,
            edns_payload: 512,
            upstream_cap: 150,
            downstream_cap: 400,
            nonce: 99,
        });
        let wire = codec
            .encode_query(7, std::slice::from_ref(&frame), true)
            .unwrap();
        let msg = Message::parse(&wire).unwrap();
        let decoded = codec.decode_query(&msg).unwrap();
        assert_eq!(decoded.id, 7);
        assert_eq!(decoded.session, Some([1, 2, 3, 4]));
        assert_eq!(decoded.frames, vec![frame]);
        assert_eq!(decoded.caps.unwrap().nonce, 99);
    }

    #[test]
    fn response_roundtrip_txt() {
        let mode = WireMode::udp_txt(1232);
        let codec = WireCodec::for_session(domain(), mode, &[9, 9, 9, 9]);
        let frames = vec![
            crate::frame::Frame {
                kind: FrameKind::Data,
                flags: 0,
                seq: 1,
                ack: 0,
                sack: 0,
                window: 32,
                ack_delay: 0,
                payload: &[0x11u8; 300],
            }
            .encode(),
            crate::frame::Frame {
                kind: FrameKind::Data,
                flags: 0,
                seq: 2,
                ack: 0,
                sack: 0,
                window: 32,
                ack_delay: 0,
                payload: &[0x22u8; 500],
            }
            .encode(),
        ];
        let qframe = caps_frame(&Caps {
            version: 1,
            record_mask: 0xFF,
            upstream_mask: 0xFF,
            downstream_mask: 0xFF,
            flags: 0,
            multi_question: 1,
            observed_record: 4,
            edns_payload: 1232,
            upstream_cap: 150,
            downstream_cap: 900,
            nonce: 1,
        });
        let qwire = codec.encode_query(1, &[qframe], true).unwrap();
        let qmsg = Message::parse(&qwire).unwrap();
        let dq = codec.decode_query(&qmsg).unwrap();
        let rwire = codec.encode_response(&dq, &frames).unwrap();
        let rmsg = Message::parse(&rwire).unwrap();
        let dr = codec.decode_response(&rmsg).unwrap();
        assert_eq!(dr.frames, frames);
    }

    #[test]
    fn multi_question_query() {
        let mode = WireMode::fallback().with_multi_question(2);
        let codec = WireCodec::for_session(domain(), mode, &[5, 5, 5, 5]);
        let f1 = crate::frame::Frame {
            kind: FrameKind::Data,
            flags: 0,
            seq: 1,
            ack: 0,
            sack: 0,
            window: 32,
            ack_delay: 0,
            payload: &[0xAAu8; 40],
        }
        .encode();
        let f2 = crate::frame::Frame {
            kind: FrameKind::Data,
            flags: 0,
            seq: 2,
            ack: 0,
            sack: 0,
            window: 32,
            ack_delay: 0,
            payload: &[0xBBu8; 40],
        }
        .encode();
        let wire = codec
            .encode_query(2, &[f1.clone(), f2.clone()], true)
            .unwrap();
        let msg = Message::parse(&wire).unwrap();
        assert_eq!(msg.questions.len(), 2);
        let dq = codec.decode_query(&msg).unwrap();
        assert_eq!(dq.frames, vec![f1, f2]);
    }
}
