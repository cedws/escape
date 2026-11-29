use crate::dns::{Name, TYPE_CNAME, TYPE_MX, TYPE_NULL, TYPE_PRIVATE, TYPE_SRV, TYPE_TXT};
use crate::name::{NameEncoding, QnameCodec};

pub const MAX_UDP_PAYLOAD: u16 = 1232;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordType {
    Null,
    Private,
    Txt,
    Srv,
    Mx,
    Cname,
}

impl RecordType {
    pub const ALL: [RecordType; 6] = [
        RecordType::Null,
        RecordType::Private,
        RecordType::Txt,
        RecordType::Srv,
        RecordType::Mx,
        RecordType::Cname,
    ];

    pub fn qtype(self) -> u16 {
        match self {
            RecordType::Null => TYPE_NULL,
            RecordType::Private => TYPE_PRIVATE,
            RecordType::Txt => TYPE_TXT,
            RecordType::Srv => TYPE_SRV,
            RecordType::Mx => TYPE_MX,
            RecordType::Cname => TYPE_CNAME,
        }
    }

    pub fn bit(self) -> u8 {
        match self {
            RecordType::Null => 0x01,
            RecordType::Private => 0x02,
            RecordType::Txt => 0x04,
            RecordType::Srv => 0x08,
            RecordType::Mx => 0x10,
            RecordType::Cname => 0x20,
        }
    }

    pub fn from_bit(b: u8) -> Option<Self> {
        RecordType::ALL.iter().copied().find(|r| r.bit() == b)
    }

    pub fn name(self) -> &'static str {
        match self {
            RecordType::Null => "null",
            RecordType::Private => "private",
            RecordType::Txt => "txt",
            RecordType::Srv => "srv",
            RecordType::Mx => "mx",
            RecordType::Cname => "cname",
        }
    }

    pub fn is_raw(self) -> bool {
        matches!(self, RecordType::Null | RecordType::Private)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RdataEncoding {
    Raw,
    TxtRaw,
    TxtBase64,
    TxtBase32,
}

impl RdataEncoding {
    pub fn name(self) -> &'static str {
        match self {
            RdataEncoding::Raw => "raw",
            RdataEncoding::TxtRaw => "txt-raw",
            RdataEncoding::TxtBase64 => "txt-base64",
            RdataEncoding::TxtBase32 => "txt-base32",
        }
    }

    pub fn encoded_len(self, data_len: usize) -> usize {
        match self {
            RdataEncoding::Raw | RdataEncoding::TxtRaw => data_len,
            RdataEncoding::TxtBase64 => (data_len * 8).div_ceil(6),
            RdataEncoding::TxtBase32 => (data_len * 8).div_ceil(5),
        }
    }

    pub fn rdata_len(self, data_len: usize) -> usize {
        match self {
            RdataEncoding::Raw => data_len,
            RdataEncoding::TxtRaw | RdataEncoding::TxtBase64 | RdataEncoding::TxtBase32 => {
                let encoded = self.encoded_len(data_len);
                encoded + encoded.div_ceil(255)
            }
        }
    }

    pub fn is_txt(self) -> bool {
        !matches!(self, RdataEncoding::Raw)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireMode {
    pub transport: Transport,
    pub record: RecordType,
    pub downstream: RdataEncoding,
    pub upstream: NameEncoding,
    pub edns: bool,
    pub udp_payload: u16,
    pub multi_question: u8,
    pub opt_options: bool,
    pub opt_up_bytes: u16,
    pub opt_down_bytes: u16,
    pub opt_option_count: u8,
    pub max_segment: u16,
    pub max_wire_name: u16,
}

impl Default for WireMode {
    fn default() -> Self {
        Self::fallback()
    }
}

impl WireMode {
    pub fn fallback() -> Self {
        Self {
            transport: Transport::Udp,
            record: RecordType::Txt,
            downstream: RdataEncoding::TxtBase32,
            upstream: NameEncoding::Base32,
            edns: false,
            udp_payload: 512,
            multi_question: 1,
            opt_options: false,
            opt_up_bytes: 0,
            opt_down_bytes: 0,
            opt_option_count: 0,
            max_segment: 256,
            max_wire_name: 255,
        }
    }

    pub fn udp_txt(udp_payload: u16) -> Self {
        Self {
            transport: Transport::Udp,
            record: RecordType::Txt,
            downstream: RdataEncoding::TxtRaw,
            upstream: NameEncoding::Base32,
            edns: true,
            udp_payload,
            multi_question: 1,
            opt_options: false,
            opt_up_bytes: 0,
            opt_down_bytes: 0,
            opt_option_count: 0,
            max_segment: 8192,
            max_wire_name: 255,
        }
    }

    pub fn udp_null(udp_payload: u16) -> Self {
        Self {
            transport: Transport::Udp,
            record: RecordType::Null,
            downstream: RdataEncoding::Raw,
            upstream: NameEncoding::Base32,
            edns: true,
            udp_payload,
            multi_question: 1,
            opt_options: false,
            opt_up_bytes: 0,
            opt_down_bytes: 0,
            opt_option_count: 0,
            max_segment: 8192,
            max_wire_name: 255,
        }
    }

    pub fn tcp() -> Self {
        Self {
            transport: Transport::Tcp,
            record: RecordType::Txt,
            downstream: RdataEncoding::TxtRaw,
            upstream: NameEncoding::Base32,
            edns: true,
            udp_payload: 65535,
            multi_question: 1,
            opt_options: false,
            opt_up_bytes: 0,
            opt_down_bytes: 0,
            opt_option_count: 0,
            max_segment: 16384,
            max_wire_name: 255,
        }
    }

    pub fn direct_tcp() -> Self {
        Self {
            transport: Transport::Tcp,
            record: RecordType::Null,
            downstream: RdataEncoding::Raw,
            upstream: NameEncoding::Base128,
            edns: true,
            udp_payload: 65535,
            multi_question: 1,
            opt_options: false,
            opt_up_bytes: 0,
            opt_down_bytes: 0,
            opt_option_count: 0,
            max_segment: 16384,
            max_wire_name: 255,
        }
    }

    pub fn qtype(&self) -> u16 {
        self.record.qtype()
    }

    pub fn record_mask(&self) -> u8 {
        self.record.bit()
    }

    pub fn with_record(mut self, record: RecordType) -> Self {
        self.record = record;
        self.downstream = if record.is_raw() {
            RdataEncoding::Raw
        } else {
            match self.downstream {
                RdataEncoding::Raw => RdataEncoding::TxtRaw,
                other => other,
            }
        };
        self
    }

    pub fn with_upstream(mut self, enc: NameEncoding) -> Self {
        self.upstream = enc;
        self
    }

    pub fn with_downstream(mut self, enc: RdataEncoding) -> Self {
        self.downstream = enc;
        self
    }

    pub fn with_edns(mut self, udp_payload: u16) -> Self {
        self.edns = true;
        self.udp_payload = udp_payload;
        self
    }

    pub fn with_multi_question(mut self, n: u8) -> Self {
        self.multi_question = n.max(1);
        self
    }

    pub fn with_opt_options(mut self, up_bytes: u16, down_bytes: u16) -> Self {
        self.opt_options = true;
        self.opt_up_bytes = up_bytes;
        self.opt_down_bytes = down_bytes;
        self.opt_option_count = 1;
        self
    }

    pub fn with_opt_option_count(mut self, count: u8) -> Self {
        self.opt_option_count = count;
        self
    }

    pub fn frames_per_query(&self) -> usize {
        self.multi_question.max(1) as usize + self.opt_option_count as usize
    }

    pub fn upstream_capacity(&self, domain: &Name, session_label_len: usize) -> usize {
        let codec = QnameCodec::new(domain.clone(), self.upstream)
            .with_max_wire(self.max_wire_name as usize);
        let per_question = codec.capacity(session_label_len);
        let mut total = per_question.saturating_mul(self.multi_question.max(1) as usize);
        if self.opt_options {
            total =
                total.saturating_add(self.opt_up_bytes as usize * self.opt_option_count as usize);
        }
        total
    }

    pub fn upstream_frame_capacity(&self, domain: &Name, session_label_len: usize) -> usize {
        let codec = QnameCodec::new(domain.clone(), self.upstream)
            .with_max_wire(self.max_wire_name as usize);
        let per_question = codec.capacity(session_label_len);
        let per_slot = if self.opt_options && self.opt_option_count > 0 {
            per_question.min(self.opt_up_bytes as usize)
        } else {
            per_question
        };
        per_slot.min(self.max_segment as usize)
    }

    pub fn total_response_len(&self) -> usize {
        match self.transport {
            Transport::Tcp => 65535,
            Transport::Udp => {
                if self.edns {
                    self.udp_payload.max(512) as usize
                } else {
                    512
                }
            }
        }
    }

    pub fn answer_budget(
        &self,
        qname_wire: usize,
        questions: usize,
        opt_down_bytes: usize,
    ) -> usize {
        let total = self.total_response_len();
        let q = qname_wire.saturating_mul(questions) + 4 * questions;
        let opt = if self.edns {
            11 + if self.opt_options { opt_down_bytes } else { 0 }
        } else {
            0
        };
        total.saturating_sub(12 + q + opt)
    }

    pub fn max_frame_size(&self, answer_budget: usize) -> usize {
        if answer_budget <= 12 {
            return 0;
        }
        let rdata_budget = (answer_budget - 12).min(u16::MAX as usize);
        if matches!(self.downstream, RdataEncoding::Raw) {
            return rdata_budget;
        }
        let mut lo = 0usize;
        let mut hi = rdata_budget;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if self.downstream.rdata_len(mid) <= rdata_budget {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        lo
    }

    pub fn frames_per_response(&self, answer_budget: usize, frame_len: usize) -> usize {
        if frame_len == 0 {
            return 0;
        }
        let cost = 12 + self.downstream.rdata_len(frame_len);
        answer_budget.checked_div(cost).unwrap_or(0)
    }

    pub fn downstream_frame_capacity(
        &self,
        qname_wire: usize,
        questions: usize,
        opt_down_bytes: usize,
    ) -> usize {
        let budget = self.answer_budget(qname_wire, questions, opt_down_bytes);
        self.max_frame_size(budget).min(self.max_segment as usize)
    }

    pub fn describe(&self) -> String {
        let mut s = format!(
            "{}/{} {}/{}",
            self.transport.name(),
            self.record.name(),
            self.upstream.name(),
            self.downstream.name()
        );
        if self.edns {
            s.push_str(&format!(" edns{}", self.udp_payload));
        }
        if self.multi_question > 1 {
            s.push_str(&format!(" qd{}", self.multi_question));
        }
        if self.opt_options {
            s.push_str(&format!(" opt+{}", self.opt_up_bytes));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> Name {
        Name::from_dotted("t.example.com").unwrap()
    }

    #[test]
    fn upstream_capacity_grows_with_encoding() {
        let d = domain();
        let b32 = WireMode::fallback().with_upstream(NameEncoding::Base32);
        let b64 = b32.with_upstream(NameEncoding::Base64Url);
        let b128 = b32.with_upstream(NameEncoding::Base128);
        assert!(b32.upstream_capacity(&d, 8) < b64.upstream_capacity(&d, 8));
        assert!(b64.upstream_capacity(&d, 8) < b128.upstream_capacity(&d, 8));
    }

    #[test]
    fn edns_increases_downstream_capacity() {
        let small = WireMode::fallback();
        let big = WireMode::udp_null(4096);
        let qname = 40;
        assert!(
            big.downstream_frame_capacity(qname, 1, 0)
                > small.downstream_frame_capacity(qname, 1, 0) * 5
        );
    }

    #[test]
    fn txt_capacity_accounts_for_string_prefixes() {
        let m = WireMode::udp_txt(1232);
        let budget = m.answer_budget(40, 1, 0);
        let n = m.max_frame_size(budget);
        assert!(n + n.div_ceil(255) + 12 <= budget);
        assert!(n + 1 + (n + 1).div_ceil(255) + 12 > budget);
    }

    #[test]
    fn multi_question_multiplies_upstream() {
        let d = domain();
        let one = WireMode::fallback();
        let two = one.with_multi_question(2);
        assert_eq!(
            two.upstream_capacity(&d, 8),
            one.upstream_capacity(&d, 8) * 2
        );
    }
}
