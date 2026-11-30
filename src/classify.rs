use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClassification {
    Public,
    PrivateRfc1918,
    Loopback,
    LinkLocal,
    Cgnat,
    UniqueLocalV6,
    Multicast,
    Documentation,
    Benchmarking,
    Unspecified,
    Reserved,
}

impl IpClassification {
    pub fn is_public(self) -> bool {
        self == Self::Public
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::PrivateRfc1918 => "private_rfc1918",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link_local",
            Self::Cgnat => "cgnat_rfc6598",
            Self::UniqueLocalV6 => "unique_local_ipv6",
            Self::Multicast => "multicast",
            Self::Documentation => "documentation",
            Self::Benchmarking => "benchmarking",
            Self::Unspecified => "unspecified",
            Self::Reserved => "reserved",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Public => "PUBLIC",
            Self::PrivateRfc1918 => "PRIVATE(RFC1918)",
            Self::Loopback => "LOOPBACK",
            Self::LinkLocal => "LINK-LOCAL",
            Self::Cgnat => "CGNAT(RFC6598)",
            Self::UniqueLocalV6 => "ULA(fc00::/7)",
            Self::Multicast => "MULTICAST",
            Self::Documentation => "DOCUMENTATION",
            Self::Benchmarking => "BENCHMARK",
            Self::Unspecified => "UNSPECIFIED",
            Self::Reserved => "RESERVED",
        }
    }

    pub fn explanation(self) -> Option<&'static str> {
        match self {
            Self::Public => None,
            Self::PrivateRfc1918 => Some(
                "Private (RFC 1918) LAN address — it has no public geolocation. Run 'iploc' without arguments to check your public exit IP.",
            ),
            Self::Loopback => Some("Loopback address — local host only, no public geolocation."),
            Self::LinkLocal => {
                Some("Link-local address — valid only on the local network segment.")
            }
            Self::Cgnat => Some(
                "Carrier-Grade NAT (RFC 6598, 100.64.0.0/10) shared address — it has no unique public geolocation.",
            ),
            Self::UniqueLocalV6 => Some(
                "IPv6 Unique Local Address (fc00::/7) — private network only, no public geolocation.",
            ),
            Self::Multicast => {
                Some("Multicast address — not a unicast host with a physical location.")
            }
            Self::Documentation => {
                Some("Reserved documentation/example prefix — not routed on the public internet.")
            }
            Self::Benchmarking => {
                Some("Reserved benchmarking prefix — not routed on the public internet.")
            }
            Self::Unspecified => Some("Unspecified address (0.0.0.0 / ::) — not a routable host."),
            Self::Reserved => {
                Some("Reserved/special-purpose IP range — not routed on the public internet.")
            }
        }
    }
}

pub fn classify_ip(ip: IpAddr) -> IpClassification {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClassification {
    let o = ip.octets();
    if ip.is_unspecified() || o[0] == 0 {
        return IpClassification::Unspecified;
    }
    if ip.is_loopback() {
        return IpClassification::Loopback;
    }
    if ip.is_private() {
        return IpClassification::PrivateRfc1918;
    }
    if ip.is_link_local() {
        return IpClassification::LinkLocal;
    }
    // RFC 6598 Shared Address Space (CGNAT): 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return IpClassification::Cgnat;
    }
    if ip.is_multicast() {
        return IpClassification::Multicast;
    }
    if ip.is_broadcast() || o[0] >= 240 {
        return IpClassification::Reserved;
    }
    // Documentation prefixes: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return IpClassification::Documentation;
    }
    // Benchmarking: 198.18.0.0/15
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return IpClassification::Benchmarking;
    }
    // IETF protocol assignments: 192.0.0.0/24
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return IpClassification::Reserved;
    }
    IpClassification::Public
}

fn classify_v6(ip: Ipv6Addr) -> IpClassification {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let seg = ip.segments();
    if ip.is_unspecified() {
        return IpClassification::Unspecified;
    }
    if ip.is_loopback() {
        return IpClassification::Loopback;
    }
    // fc00::/7 Unique Local Address
    if (seg[0] & 0xfe00) == 0xfc00 {
        return IpClassification::UniqueLocalV6;
    }
    // fe80::/10 Link-Local Unicast
    if (seg[0] & 0xffc0) == 0xfe80 {
        return IpClassification::LinkLocal;
    }
    if ip.is_multicast() {
        return IpClassification::Multicast;
    }
    // 2001:db8::/32 Documentation
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return IpClassification::Documentation;
    }
    // 2001:2::/48 Benchmarking
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0 {
        return IpClassification::Benchmarking;
    }
    // Only 2000::/3 is Global Unicast (plus 6to4/Teredo subsets; all global unicast starts with 2xxx or 3xxx)
    if (seg[0] & 0xe000) != 0x2000 {
        return IpClassification::Reserved;
    }
    IpClassification::Public
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ipv4_ranges() {
        assert_eq!(
            classify_ip("108.165.201.139".parse().unwrap()),
            IpClassification::Public
        );
        assert_eq!(
            classify_ip("1.1.1.1".parse().unwrap()),
            IpClassification::Public
        );
        assert_eq!(
            classify_ip("192.168.1.10".parse().unwrap()),
            IpClassification::PrivateRfc1918
        );
        assert_eq!(
            classify_ip("10.0.0.1".parse().unwrap()),
            IpClassification::PrivateRfc1918
        );
        assert_eq!(
            classify_ip("172.16.5.4".parse().unwrap()),
            IpClassification::PrivateRfc1918
        );
        assert_eq!(
            classify_ip("100.64.0.1".parse().unwrap()),
            IpClassification::Cgnat
        );
        assert_eq!(
            classify_ip("100.127.255.254".parse().unwrap()),
            IpClassification::Cgnat
        );
        assert_eq!(
            classify_ip("100.128.0.1".parse().unwrap()),
            IpClassification::Public
        );
        assert_eq!(
            classify_ip("127.0.0.1".parse().unwrap()),
            IpClassification::Loopback
        );
        assert_eq!(
            classify_ip("169.254.1.1".parse().unwrap()),
            IpClassification::LinkLocal
        );
        assert_eq!(
            classify_ip("198.51.100.42".parse().unwrap()),
            IpClassification::Documentation
        );
        assert_eq!(
            classify_ip("198.18.0.1".parse().unwrap()),
            IpClassification::Benchmarking
        );
        assert_eq!(
            classify_ip("224.0.0.1".parse().unwrap()),
            IpClassification::Multicast
        );
        assert_eq!(
            classify_ip("240.0.0.1".parse().unwrap()),
            IpClassification::Reserved
        );
        assert_eq!(
            classify_ip("0.0.0.0".parse().unwrap()),
            IpClassification::Unspecified
        );
    }

    #[test]
    fn classifies_ipv6_ranges() {
        assert_eq!(
            classify_ip("2606:4700:4700::1111".parse().unwrap()),
            IpClassification::Public
        );
        assert_eq!(
            classify_ip("::1".parse().unwrap()),
            IpClassification::Loopback
        );
        assert_eq!(
            classify_ip("::".parse().unwrap()),
            IpClassification::Unspecified
        );
        assert_eq!(
            classify_ip("fe80::1".parse().unwrap()),
            IpClassification::LinkLocal
        );
        assert_eq!(
            classify_ip("fd12:3456:789a::1".parse().unwrap()),
            IpClassification::UniqueLocalV6
        );
        assert_eq!(
            classify_ip("fc00::1".parse().unwrap()),
            IpClassification::UniqueLocalV6
        );
        assert_eq!(
            classify_ip("2001:db8::1".parse().unwrap()),
            IpClassification::Documentation
        );
        assert_eq!(
            classify_ip("ff02::1".parse().unwrap()),
            IpClassification::Multicast
        );
        assert_eq!(
            classify_ip("::ffff:192.168.1.1".parse().unwrap()),
            IpClassification::PrivateRfc1918
        );
    }
}
