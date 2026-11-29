use escape_proto::frame::{
    CAP_CASE_OK, CAP_EDNS_SEEN, CAP_MULTIQ_SEEN, CAP_OPT_FORWARDED, CAP_RAW_NAME_OK, Caps,
};
use escape_proto::mode::{MAX_UDP_PAYLOAD, RdataEncoding, RecordType, WireMode};
use escape_proto::name::{
    MODE_CODE_TXT_BASE32, MODE_CODE_TXT_BASE64, MODE_CODE_TXT_RAW, NameEncoding,
};

pub fn choose_mode(caps: &Caps, direct_tcp: bool) -> WireMode {
    if direct_tcp {
        let mut mode = WireMode::direct_tcp();
        mode.upstream = best_upstream(caps);
        if caps.has(CAP_MULTIQ_SEEN) {
            mode.multi_question = 2;
        }
        if caps.has(CAP_OPT_FORWARDED) {
            mode = mode.with_opt_options(512, 512);
        }
        return mode;
    }

    let observed = RecordType::from_bit(caps.observed_record);
    let record = match observed {
        Some(r) if caps.record_mask & r.bit() != 0 => r,
        _ if caps.record_mask & RecordType::Null.bit() != 0 => RecordType::Null,
        _ if caps.record_mask & RecordType::Private.bit() != 0 => RecordType::Private,
        _ => RecordType::Txt,
    };

    let use_edns = caps.has(CAP_EDNS_SEEN) && caps.edns_payload >= 512;
    let payload = if use_edns {
        caps.edns_payload.clamp(512, MAX_UDP_PAYLOAD)
    } else {
        512
    };

    let mut mode = if record.is_raw() {
        WireMode::udp_null(payload)
    } else {
        WireMode::udp_txt(payload)
    };
    mode.edns = use_edns;
    mode.upstream = best_upstream(caps);
    mode.max_segment = 8192;
    if caps.has(CAP_MULTIQ_SEEN) {
        mode.multi_question = 2;
    }
    if caps.has(CAP_OPT_FORWARDED) {
        mode = mode.with_opt_options(512, 512);
    }
    mode
}

pub fn tcp_mode_from_caps(caps: &Caps) -> WireMode {
    let mut mode = WireMode::tcp();
    mode.upstream = best_upstream(caps);
    if caps.has(CAP_MULTIQ_SEEN) {
        mode.multi_question = 2;
    }
    if caps.has(CAP_OPT_FORWARDED) {
        mode = mode.with_opt_options(512, 512);
    }
    mode
}

pub fn best_upstream(caps: &Caps) -> NameEncoding {
    if caps.has(CAP_RAW_NAME_OK) {
        NameEncoding::Base128
    } else if caps.has(CAP_CASE_OK) {
        NameEncoding::Base64Url
    } else {
        NameEncoding::Base32
    }
}

pub fn mode_code_for(downstream: RdataEncoding) -> u8 {
    match downstream {
        RdataEncoding::TxtBase32 => MODE_CODE_TXT_BASE32,
        RdataEncoding::TxtBase64 => MODE_CODE_TXT_BASE64,
        RdataEncoding::TxtRaw | RdataEncoding::Raw => MODE_CODE_TXT_RAW,
    }
}

pub fn downgrade(mode: &WireMode) -> WireMode {
    let mut m = *mode;
    if m.upstream == NameEncoding::Base128 {
        m.upstream = NameEncoding::Base64Url;
        return m;
    }
    if m.upstream == NameEncoding::Base64Url {
        m.upstream = NameEncoding::Base32;
        return m;
    }
    if m.opt_options {
        m.opt_options = false;
        m.opt_up_bytes = 0;
        m.opt_down_bytes = 0;
        m.opt_option_count = 0;
        return m;
    }
    if m.multi_question > 1 {
        m.multi_question = 1;
        return m;
    }
    if matches!(m.downstream, RdataEncoding::TxtRaw) {
        m.downstream = RdataEncoding::TxtBase64;
        return m;
    }
    if matches!(m.downstream, RdataEncoding::TxtBase64) {
        m.downstream = RdataEncoding::TxtBase32;
        return m;
    }
    if m.record.is_raw() {
        m.record = RecordType::Txt;
        m.downstream = RdataEncoding::TxtBase32;
        return m;
    }
    if m.edns && m.udp_payload > 1232 {
        m.udp_payload = 1232;
        return m;
    }
    if m.edns {
        m.edns = false;
        m.udp_payload = 512;
        return m;
    }
    m.max_segment = (m.max_segment / 2).max(64);
    m
}

pub fn encoding_bit(enc: NameEncoding) -> u8 {
    match enc {
        NameEncoding::Base32 => 0x01,
        NameEncoding::Base64Url => 0x02,
        NameEncoding::Base128 => 0x04,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use escape_proto::frame::{CAP_EDNS_SEEN, CAP_TCP};

    fn caps() -> Caps {
        Caps {
            version: 1,
            record_mask: 0xFF,
            upstream_mask: 0x07,
            downstream_mask: 0x0F,
            flags: CAP_CASE_OK | CAP_EDNS_SEEN | CAP_MULTIQ_SEEN | CAP_OPT_FORWARDED,
            multi_question: 2,
            observed_record: 1,
            edns_payload: 4096,
            upstream_cap: 200,
            downstream_cap: 4000,
            nonce: 1,
        }
    }

    #[test]
    fn chooses_null_with_edns() {
        let m = choose_mode(&caps(), false);
        assert_eq!(m.record, RecordType::Null);
        assert_eq!(m.udp_payload, MAX_UDP_PAYLOAD);
        assert_eq!(m.upstream, NameEncoding::Base64Url);
        assert_eq!(m.multi_question, 2);
        assert!(m.opt_options);
    }

    #[test]
    fn direct_tcp_uses_large_messages() {
        let mut c = caps();
        c.flags |= CAP_TCP;
        let m = choose_mode(&c, true);
        assert_eq!(m.transport, escape_proto::mode::Transport::Tcp);
        assert_eq!(m.record, RecordType::Null);
    }

    fn downgrade_to_floor(mut m: WireMode) -> WireMode {
        for _ in 0..64 {
            let next = downgrade(&m);
            if next == m {
                return m;
            }
            m = next;
        }
        panic!("downgrade did not converge: {}", m.describe());
    }

    #[test]
    fn downgrade_reaches_most_conservative_mode() {
        for start in [choose_mode(&caps(), false), WireMode::udp_txt(4096)] {
            let m = downgrade_to_floor(start);
            assert_eq!(m.upstream, NameEncoding::Base32);
            assert_eq!(m.record, RecordType::Txt);
            assert_eq!(m.downstream, RdataEncoding::TxtBase32);
            assert_eq!(m.multi_question, 1);
            assert!(!m.opt_options);
            assert!(!m.edns, "edns should be dropped: {}", m.describe());
            assert_eq!(m.udp_payload, 512);
            assert_eq!(m.max_segment, 64);
        }
    }

    #[test]
    fn txt_mode_downgrade_shrinks_edns() {
        let mut m = WireMode::udp_txt(4096);
        m.upstream = NameEncoding::Base32;
        m.downstream = RdataEncoding::TxtBase32;
        let next = downgrade(&m);
        assert_ne!(
            next,
            m,
            "downgrade must make progress from {}",
            m.describe()
        );
        assert_eq!(next.udp_payload, 1232);
    }
}
