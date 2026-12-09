//! Address classification: which IP addresses are not public.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Cloud metadata and credential services, refused before any range is
/// consulted and even for a test destination: AWS, GCP, Azure, DigitalOcean
/// and others (`169.254.169.254`), Azure's wire server (`168.63.129.16`, a
/// public address), Alibaba (`100.100.100.200`), Oracle (`192.0.0.192`), and
/// over IPv6 AWS (`fd00:ec2::254`), EKS Pod Identity (`fd00:ec2::23`), GCP
/// (`fd20:ce::254`) and Akamai/Linode (`fd00:a9fe:a9fe::1`). The IPv6 ones sit
/// in unique-local space, which a test destination may otherwise use.
///
/// Credential endpoints in link-local space (`169.254.170.2`,
/// `169.254.170.23`) are refused as [`NonPublic::LinkLocal`], which is never
/// reachable either.
pub const METADATA: [IpAddr; 8] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V4(Ipv4Addr::new(192, 0, 0, 192)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 1)),
];

/// Why an address is not public: a coarse class, safe to log and to return
/// to the user who supplied the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NonPublic {
    /// A cloud metadata address ([`METADATA`]).
    Metadata,
    /// `0.0.0.0/8` ("this network") or `::`.
    Unspecified,
    /// `127.0.0.0/8` or `::1`.
    Loopback,
    /// RFC 1918.
    Private,
    /// `100.64.0.0/10`, carrier-grade NAT (RFC 6598).
    Shared,
    /// `169.254.0.0/16` or `fe80::/10`.
    LinkLocal,
    /// TEST-NET-1/2/3, `2001:db8::/32` and `3fff::/20`.
    Documentation,
    /// `198.18.0.0/15` or `2001:2::/48`.
    Benchmarking,
    /// `224.0.0.0/4` or `ff00::/8`.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// `240.0.0.0/4`, SRv6 `5f00::/16`, and IPv6 outside `2000::/3` not
    /// named otherwise.
    Reserved,
    /// IETF protocol assignments: `192.0.0.0/24`, AS112, AMT, `2001::/23`.
    ProtocolAssignment,
    /// An address that embeds or translates to IPv4: IPv4-mapped,
    /// IPv4-compatible and SIIT (`::ffff:0:0:0/96`) IPv6, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4
    /// (`2002::/16`, `192.88.99.0/24`) and Teredo (`2001::/32`).
    Translated,
    /// `fc00::/7`.
    UniqueLocal,
    /// `fec0::/10` (deprecated, still routed by some stacks).
    SiteLocal,
    /// `100::/64`.
    Discard,
}

impl NonPublic {
    /// A short, stable name for logs and problem documents.
    pub fn as_str(self) -> &'static str {
        match self {
            NonPublic::Metadata => "metadata",
            NonPublic::Unspecified => "unspecified",
            NonPublic::Loopback => "loopback",
            NonPublic::Private => "private",
            NonPublic::Shared => "shared",
            NonPublic::LinkLocal => "link-local",
            NonPublic::Documentation => "documentation",
            NonPublic::Benchmarking => "benchmarking",
            NonPublic::Multicast => "multicast",
            NonPublic::Broadcast => "broadcast",
            NonPublic::Reserved => "reserved",
            NonPublic::ProtocolAssignment => "protocol-assignment",
            NonPublic::Translated => "translated",
            NonPublic::UniqueLocal => "unique-local",
            NonPublic::SiteLocal => "site-local",
            NonPublic::Discard => "discard",
        }
    }

    /// Whether even a test destination may not use it: metadata, the
    /// unspecified address, multicast and broadcast; link-local, where cloud
    /// credential endpoints such as `169.254.170.2` live outside
    /// [`METADATA`]; and translated addresses, which reach an IPv4 address
    /// (`::ffff:169.254.169.254`) without the IPv4 checks seeing it.
    pub fn never(self) -> bool {
        matches!(
            self,
            NonPublic::Metadata
                | NonPublic::Unspecified
                | NonPublic::Multicast
                | NonPublic::Broadcast
                | NonPublic::LinkLocal
                | NonPublic::Translated
        )
    }
}

impl std::fmt::Display for NonPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why `ip` may not be reached on someone else's behalf, or `None` when it
/// is a public address.
///
/// The policy is deliberately conservative: a few IETF assignments that
/// IANA marks globally reachable (inside `192.0.0.0/24` and `2001::/23`) are
/// still refused, and every translated form is refused rather than
/// unwrapped.
pub fn non_public(ip: IpAddr) -> Option<NonPublic> {
    if METADATA.contains(&ip) {
        return Some(NonPublic::Metadata);
    }
    match ip {
        IpAddr::V4(a) => non_public_v4(a),
        IpAddr::V6(a) => non_public_v6(a),
    }
}

/// Whether `ip` is a public address: `non_public(ip).is_none()`.
pub fn is_public(ip: IpAddr) -> bool {
    non_public(ip).is_none()
}

fn non_public_v4(a: Ipv4Addr) -> Option<NonPublic> {
    let n = u32::from(a);
    let within = |net: [u8; 4], bits: u32| {
        let net = u32::from(Ipv4Addr::from(net));
        let mask = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        n & mask == net & mask
    };
    const TABLE: [([u8; 4], u32, NonPublic); 19] = [
        ([0, 0, 0, 0], 8, NonPublic::Unspecified),
        ([10, 0, 0, 0], 8, NonPublic::Private),
        ([100, 64, 0, 0], 10, NonPublic::Shared),
        ([127, 0, 0, 0], 8, NonPublic::Loopback),
        ([169, 254, 0, 0], 16, NonPublic::LinkLocal),
        ([172, 16, 0, 0], 12, NonPublic::Private),
        ([192, 0, 0, 0], 24, NonPublic::ProtocolAssignment),
        ([192, 0, 2, 0], 24, NonPublic::Documentation),
        ([192, 31, 196, 0], 24, NonPublic::ProtocolAssignment),
        ([192, 52, 193, 0], 24, NonPublic::ProtocolAssignment),
        ([192, 88, 99, 0], 24, NonPublic::Translated),
        ([192, 168, 0, 0], 16, NonPublic::Private),
        ([192, 175, 48, 0], 24, NonPublic::ProtocolAssignment),
        ([198, 18, 0, 0], 15, NonPublic::Benchmarking),
        ([198, 51, 100, 0], 24, NonPublic::Documentation),
        ([203, 0, 113, 0], 24, NonPublic::Documentation),
        ([224, 0, 0, 0], 4, NonPublic::Multicast),
        ([255, 255, 255, 255], 32, NonPublic::Broadcast),
        ([240, 0, 0, 0], 4, NonPublic::Reserved),
    ];
    TABLE
        .iter()
        .find(|(net, bits, _)| within(*net, *bits))
        .map(|(_, _, class)| *class)
}

fn non_public_v6(a: Ipv6Addr) -> Option<NonPublic> {
    let n = u128::from(a);
    let within = |net: Ipv6Addr, bits: u32| {
        let mask = if bits == 0 {
            0
        } else {
            u128::MAX << (128 - bits)
        };
        n & mask == u128::from(net) & mask
    };
    if a.is_unspecified() {
        return Some(NonPublic::Unspecified);
    }
    if a.is_loopback() {
        return Some(NonPublic::Loopback);
    }
    // Order matters: Teredo (2001::/32) and benchmarking (2001:2::/48)
    // before the wider 2001::/23.
    const TABLE: [(Ipv6Addr, u32, NonPublic); 17] = [
        // IPv4-mapped, then IPv4-compatible (deprecated).
        (
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),
            96,
            NonPublic::Translated,
        ),
        (Ipv6Addr::UNSPECIFIED, 96, NonPublic::Translated),
        // SIIT IPv4-translated (RFC 2765).
        (
            Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0),
            96,
            NonPublic::Translated,
        ),
        // NAT64: the well-known prefix and the local-use one.
        (
            Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
            96,
            NonPublic::Translated,
        ),
        (
            Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0),
            48,
            NonPublic::Translated,
        ),
        (
            Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0),
            64,
            NonPublic::Discard,
        ),
        (
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            32,
            NonPublic::Documentation,
        ),
        (
            Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
            16,
            NonPublic::Translated,
        ),
        (
            Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
            32,
            NonPublic::Translated,
        ),
        (
            Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0),
            48,
            NonPublic::Benchmarking,
        ),
        (
            Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
            23,
            NonPublic::ProtocolAssignment,
        ),
        (
            Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
            20,
            NonPublic::Documentation,
        ),
        // SRv6 segment identifiers.
        (
            Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0),
            16,
            NonPublic::Reserved,
        ),
        (
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
            7,
            NonPublic::UniqueLocal,
        ),
        (
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            10,
            NonPublic::LinkLocal,
        ),
        (
            Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0),
            10,
            NonPublic::SiteLocal,
        ),
        (
            Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
            8,
            NonPublic::Multicast,
        ),
    ];
    if let Some((_, _, class)) = TABLE.iter().find(|(net, bits, _)| within(*net, *bits)) {
        return Some(*class);
    }
    // Global unicast is 2000::/3; everything else is unallocated or reserved.
    if !within(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3) {
        return Some(NonPublic::Reserved);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_classified() {
        let class = |s: &str| non_public(s.parse().expect("ip"));
        for (ip, expected) in [
            ("169.254.169.254", Some(NonPublic::Metadata)),
            ("168.63.129.16", Some(NonPublic::Metadata)),
            ("100.100.100.200", Some(NonPublic::Metadata)),
            ("192.0.0.192", Some(NonPublic::Metadata)),
            ("fd00:ec2::254", Some(NonPublic::Metadata)),
            ("0.1.2.3", Some(NonPublic::Unspecified)),
            ("127.0.0.1", Some(NonPublic::Loopback)),
            ("10.1.2.3", Some(NonPublic::Private)),
            ("172.31.0.1", Some(NonPublic::Private)),
            ("192.168.1.1", Some(NonPublic::Private)),
            ("100.64.0.1", Some(NonPublic::Shared)),
            ("100.127.255.255", Some(NonPublic::Shared)),
            ("169.254.1.1", Some(NonPublic::LinkLocal)),
            ("192.0.2.1", Some(NonPublic::Documentation)),
            ("198.18.0.1", Some(NonPublic::Benchmarking)),
            ("224.0.0.1", Some(NonPublic::Multicast)),
            ("255.255.255.255", Some(NonPublic::Broadcast)),
            ("250.1.1.1", Some(NonPublic::Reserved)),
            ("::", Some(NonPublic::Unspecified)),
            ("::1", Some(NonPublic::Loopback)),
            ("::ffff:93.184.216.34", Some(NonPublic::Translated)),
            ("::7f00:1", Some(NonPublic::Translated)),
            ("64:ff9b::7f00:1", Some(NonPublic::Translated)),
            ("2002:7f00:1::", Some(NonPublic::Translated)),
            ("2001::1", Some(NonPublic::Translated)),
            ("2001:db8::1", Some(NonPublic::Documentation)),
            ("fd12::1", Some(NonPublic::UniqueLocal)),
            ("fe80::1", Some(NonPublic::LinkLocal)),
            ("fec0::1", Some(NonPublic::SiteLocal)),
            ("ff02::1", Some(NonPublic::Multicast)),
            ("93.184.216.34", None),
            ("8.8.8.8", None),
            ("172.32.0.1", None),
            ("100.128.0.1", None),
            ("2606:4700::1111", None),
        ] {
            assert_eq!(class(ip), expected, "{ip}");
        }
    }

    #[test]
    fn link_local_and_translated_addresses_are_never_reachable() {
        // Credential and metadata endpoints live in link-local space, and a
        // translated address reaches an IPv4 address the IPv4 table never
        // sees, so neither may become a test destination.
        for ip in [
            "169.254.170.2",
            "169.254.170.23",
            "169.254.1.1",
            "fe80::a9fe:a9fe",
            "::ffff:169.254.169.254",
            "::ffff:169.254.170.2",
            "64:ff9b::a9fe:aa02",
            "2002:a9fe:aa02::",
        ] {
            let class = non_public(ip.parse().expect("ip")).expect("non-public");
            assert!(class.never(), "{ip} is {class}");
        }
        for ip in ["10.0.0.5", "127.0.0.1", "fd00::5", "100.64.0.1"] {
            let class = non_public(ip.parse().expect("ip")).expect("non-public");
            assert!(!class.never(), "{ip}");
        }
    }
}
