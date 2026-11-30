use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cidr {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl Cidr {
    fn parse(s: &str) -> Result<Self, String> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| format!("invalid CIDR address: {s}"))?;
        match ip {
            IpAddr::V4(v4) => {
                let bits = prefix
                    .map(|p| p.parse::<u8>())
                    .transpose()
                    .map_err(|_| format!("invalid CIDR prefix: {s}"))?;
                let bits = bits.unwrap_or(32);
                if bits > 32 {
                    return Err(format!("invalid IPv4 prefix length: {s}"));
                }
                Ok(Cidr::V4(v4, bits))
            }
            IpAddr::V6(v6) => {
                let bits = prefix
                    .map(|p| p.parse::<u8>())
                    .transpose()
                    .map_err(|_| format!("invalid CIDR prefix: {s}"))?;
                let bits = bits.unwrap_or(128);
                if bits > 128 {
                    return Err(format!("invalid IPv6 prefix length: {s}"));
                }
                Ok(Cidr::V6(v6, bits))
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Cidr::V4(net, bits), IpAddr::V4(ip)) => {
                let mask = if *bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - *bits)
                };
                (u32::from(*net) & mask) == (u32::from(ip) & mask)
            }
            (Cidr::V6(net, bits), IpAddr::V6(ip)) => {
                let mask = if *bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - *bits)
                };
                (u128::from(*net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Acl {
    allow: Vec<Cidr>,
    deny: Vec<Cidr>,
    allow_private: bool,
}

impl Acl {
    pub fn new(allow: &[String], deny: &[String], allow_private: bool) -> Result<Self, String> {
        let allow = allow
            .iter()
            .map(|s| Cidr::parse(s))
            .collect::<Result<Vec<_>, _>>()?;
        let deny = deny
            .iter()
            .map(|s| Cidr::parse(s))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            allow,
            deny,
            allow_private,
        })
    }

    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        if self.deny.iter().any(|c| c.contains(ip)) {
            return false;
        }
        if self.allow.iter().any(|c| c.contains(ip)) {
            return true;
        }
        if is_metadata(ip) {
            return false;
        }
        if self.allow_private {
            return true;
        }
        !is_blocked_by_default(ip)
    }
}

/// Reduce an address to the form the kernel will actually connect to, so that
/// IPv4 targets written as IPv6 (`::ffff:127.0.0.1`, or the NAT64 well-known
/// prefix `64:ff9b::/96`) are checked against the IPv4 rules.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            if bits >> 32 == NAT64_PREFIX >> 32 {
                IpAddr::V4(Ipv4Addr::from(bits as u32))
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

const NAT64_PREFIX: u128 = 0x0064_ff9b_0000_0000_0000_0000_0000_0000;

fn in_v4(ip: Ipv4Addr, net: [u8; 4], bits: u32) -> bool {
    let mask = u32::MAX << (32 - bits);
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn in_v6(ip: Ipv6Addr, net: u128, bits: u32) -> bool {
    let mask = u128::MAX << (128 - bits);
    u128::from(ip) & mask == net & mask
}

fn is_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == METADATA_V4,
        IpAddr::V6(v6) => v6 == METADATA_V6,
    }
}

fn is_blocked_by_default(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || in_v4(v4, [0, 0, 0, 0], 8)
                || in_v4(v4, [100, 64, 0, 0], 10)
                || in_v4(v4, [192, 0, 0, 0], 24)
                || in_v4(v4, [198, 18, 0, 0], 15)
                || in_v4(v4, [240, 0, 0, 0], 4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || in_v6(v6, 0x0000_0000_0000_0000_0000_0000_0000_0000, 96)
                || in_v6(v6, 0x0000_0000_0000_0000_ffff_0000_0000_0000, 96)
                || in_v6(v6, 0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48)
                || in_v6(v6, 0x0100_0000_0000_0000_0000_0000_0000_0000, 64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_matching_v4() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(ip("10.1.2.3")));
        assert!(!c.contains(ip("11.1.2.3")));
        let all = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all.contains(ip("8.8.8.8")));
    }

    #[test]
    fn cidr_matching_v6() {
        let c = Cidr::parse("2001:db8::/32").unwrap();
        assert!(c.contains(ip("2001:db8::1")));
        assert!(!c.contains(ip("2001:db9::1")));
    }

    #[test]
    fn default_policy_blocks_private() {
        let acl = Acl::new(&[], &[], false).unwrap();
        assert!(!acl.is_allowed(ip("127.0.0.1")));
        assert!(!acl.is_allowed(ip("10.0.0.1")));
        assert!(!acl.is_allowed(ip("169.254.169.254")));
        assert!(!acl.is_allowed(ip("fd00:ec2::254")));
        assert!(acl.is_allowed(ip("8.8.8.8")));
        assert!(acl.is_allowed(ip("2001:4860:4860::8888")));
    }

    #[test]
    fn allow_private_permits_loopback() {
        let acl = Acl::new(&[], &[], true).unwrap();
        assert!(acl.is_allowed(ip("127.0.0.1")));
        assert!(acl.is_allowed(ip("::1")));
        assert!(!acl.is_allowed(ip("169.254.169.254")));
    }

    #[test]
    fn ipv4_written_as_ipv6_is_checked_as_ipv4() {
        let acl = Acl::new(&[], &[], false).unwrap();
        for blocked in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
        ] {
            assert!(!acl.is_allowed(ip(blocked)), "{blocked} should be blocked");
        }
        assert!(acl.is_allowed(ip("::ffff:8.8.8.8")));
        assert!(acl.is_allowed(ip("64:ff9b::808:808")));
    }

    #[test]
    fn mapped_metadata_blocked_even_with_allow_private() {
        let acl = Acl::new(&[], &[], true).unwrap();
        assert!(!acl.is_allowed(ip("::ffff:169.254.169.254")));
        assert!(!acl.is_allowed(ip("64:ff9b::a9fe:a9fe")));
        assert!(acl.is_allowed(ip("::ffff:127.0.0.1")));
    }

    #[test]
    fn deny_list_matches_mapped_form() {
        let acl = Acl::new(&[], &["8.8.8.0/24".to_string()], false).unwrap();
        assert!(!acl.is_allowed(ip("::ffff:8.8.8.8")));
    }

    #[test]
    fn special_purpose_v4_ranges_blocked() {
        let acl = Acl::new(&[], &[], false).unwrap();
        for blocked in [
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.8",
            "198.18.0.1",
            "240.0.0.1",
        ] {
            assert!(!acl.is_allowed(ip(blocked)), "{blocked} should be blocked");
        }
        assert!(acl.is_allowed(ip("100.128.0.1")));
    }

    #[test]
    fn explicit_allow_and_deny() {
        let acl = Acl::new(
            &["10.0.0.0/8".to_string()],
            &["10.9.0.0/16".to_string()],
            false,
        )
        .unwrap();
        assert!(acl.is_allowed(ip("10.1.0.1")));
        assert!(!acl.is_allowed(ip("10.9.0.1")));
    }
}
