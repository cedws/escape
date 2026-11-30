use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use escape_proto::dns::{
    Message, Name, Question, TYPE_A, TYPE_AAAA, TYPE_TXT, encode_query, txt_data,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const TIMEOUT: Duration = Duration::from_secs(3);

struct Provider {
    resolver: &'static str,
    qname: &'static str,
    qtype: u16,
}

static IPV4_PROVIDERS: [Provider; 3] = [
    Provider {
        resolver: "208.67.222.222:53",
        qname: "myip.opendns.com",
        qtype: TYPE_A,
    },
    Provider {
        resolver: "8.8.8.8:53",
        qname: "o-o.myaddr.l.google.com",
        qtype: TYPE_TXT,
    },
    Provider {
        resolver: "1.1.1.1:53",
        qname: "whoami.cloudflare",
        qtype: TYPE_TXT,
    },
];

static IPV6_PROVIDERS: [Provider; 2] = [
    Provider {
        resolver: "[2620:0:ccc::2]:53",
        qname: "myip.opendns.com",
        qtype: TYPE_AAAA,
    },
    Provider {
        resolver: "[2606:4700:4700::1111]:53",
        qname: "whoami.cloudflare",
        qtype: TYPE_TXT,
    },
];

/// Finds the addresses a public DNS service sees this host connecting from.
pub async fn detect() -> Vec<IpAddr> {
    let (v4, v6) = tokio::join!(
        detect_family(&IPV4_PROVIDERS),
        detect_family(&IPV6_PROVIDERS)
    );
    let mut out = Vec::new();
    if let Some(ip) = v4 {
        out.push(ip);
    }
    if let Some(ip) = v6 {
        out.push(ip);
    }
    out.sort();
    out.dedup();
    out
}

async fn detect_family(providers: &'static [Provider]) -> Option<IpAddr> {
    let mut set = tokio::task::JoinSet::new();
    for provider in providers {
        set.spawn(async move { query_provider(provider).await });
    }
    while let Some(result) = set.join_next().await {
        match result {
            Ok(Some(ip)) if is_public(ip) => {
                set.abort_all();
                return Some(ip);
            }
            _ => {}
        }
    }
    None
}

async fn query_provider(provider: &Provider) -> Option<IpAddr> {
    let target: SocketAddr = provider.resolver.parse().ok()?;
    let name = Name::from_dotted(provider.qname).ok()?;
    let id = rand::random::<u16>();
    let wire = encode_query(id, &[Question::new(name, provider.qtype)], None, true);
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(target).await.ok()?;
    sock.send(&wire).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = timeout(TIMEOUT, sock.recv(&mut buf)).await.ok()?.ok()?;
    let msg = Message::parse(&buf[..n]).ok()?;
    if msg.id != id || msg.rcode() != 0 {
        return None;
    }
    parse_answer(&msg)
}

fn parse_answer(msg: &Message) -> Option<IpAddr> {
    for rec in msg.answers.iter().chain(&msg.additional) {
        match rec.rtype {
            TYPE_A if rec.rdata.len() == 4 => {
                return Some(IpAddr::V4(Ipv4Addr::new(
                    rec.rdata[0],
                    rec.rdata[1],
                    rec.rdata[2],
                    rec.rdata[3],
                )));
            }
            TYPE_AAAA if rec.rdata.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&rec.rdata);
                return Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            TYPE_TXT => {
                let Ok(text) = txt_data(&rec.rdata) else {
                    continue;
                };
                if let Ok(text) = std::str::from_utf8(&text) {
                    if let Ok(ip) = text.trim().parse::<IpAddr>() {
                        return Some(ip);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || oct[0] == 0
                || (oct[0] == 100 && (oct[1] & 0xC0) == 64)
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
                || (oct[0] == 198 && (oct[1] & 0xFE) == 18)
                || oct[0] >= 240)
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use escape_proto::dns::{FLAG_QR, Record, encode_response};

    fn response(record: Record) -> Message {
        Message {
            id: 7,
            flags: FLAG_QR,
            questions: Vec::new(),
            answers: vec![record],
            authority: Vec::new(),
            additional: Vec::new(),
        }
    }

    #[test]
    fn parses_a_and_txt_answers() {
        let a = response(Record::new(
            Name::from_dotted("myip.opendns.com").unwrap(),
            TYPE_A,
            0,
            vec![203, 0, 113, 9],
        ));
        assert_eq!(parse_answer(&a), Some("203.0.113.9".parse().unwrap()));

        let txt = response(Record::new(
            Name::from_dotted("o-o.myaddr.l.google.com").unwrap(),
            TYPE_TXT,
            0,
            escape_proto::dns::txt_rdata(b"203.0.113.10"),
        ));
        assert_eq!(parse_answer(&txt), Some("203.0.113.10".parse().unwrap()));
    }

    #[test]
    fn rejects_non_public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_public("203.0.113.9".parse().unwrap()));
        assert!(is_public("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn response_encoding_roundtrip() {
        let msg = response(Record::new(
            Name::from_dotted("myip.opendns.com").unwrap(),
            TYPE_A,
            0,
            vec![203, 0, 113, 11],
        ));
        let wire = encode_response(
            msg.id,
            &[],
            msg.answers.clone(),
            None,
            false,
            escape_proto::dns::RCODE_NOERROR,
        );
        let parsed = Message::parse(&wire).unwrap();
        assert_eq!(parse_answer(&parsed), Some("203.0.113.11".parse().unwrap()));
    }
}
