//! Operator lists: exact test destinations and denied addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::ListError;
use crate::host::{parse_authority, Host};
use crate::ip::non_public;

#[cfg(feature = "serde")]
use serde::{
    de::{Error as _, SeqAccess, Visitor},
    Deserialize, Deserializer,
};

#[cfg(feature = "serde")]
struct StringOrListVisitor;

#[cfg(feature = "serde")]
impl<'de> Visitor<'de> for StringOrListVisitor {
    type Value = String;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a comma-separated string or an array of strings")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(value.to_owned())
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(value)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::<String>::new();
        while let Some(value) = sequence.next_element::<String>()? {
            if value.contains(',') {
                return Err(A::Error::custom("expected one entry per array element"));
            }
            values.push(value);
        }
        Ok(values.join(","))
    }
}

#[cfg(feature = "serde")]
pub(crate) struct ListText(pub(crate) String);

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for ListText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(StringOrListVisitor)
            .map(Self)
            .map_err(|_| D::Error::custom("expected a string or an array of single entries"))
    }
}

/// Most test destinations.
pub const MAX_TEST_DESTINATIONS: usize = 16;
/// Most denied addresses or prefixes.
pub const MAX_DENIED_ADDRESSES: usize = 64;
/// Most allowed networks.
pub const MAX_ALLOWED_NETWORKS: usize = 64;

/// Exact non-production destinations, such as a local webhook sink in a
/// test stack: empty by default.
///
/// Each entry is non-public by construction (a non-public IP literal, a
/// single-label name or a name under a special-use suffix such as `.test`
/// or `.internal`, never a metadata service's name), so no entry can make a public destination reachable
/// over plain `http` or exempt it from the address checks. For exactly
/// these `host:port` pairs the policy accepts `http`, any port and a
/// non-public address, except the classes [`NonPublic::never`] names.
///
/// [`NonPublic::never`]: crate::NonPublic::never
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestDestinations(Vec<(Host, u16)>);

impl TestDestinations {
    /// None.
    pub fn none() -> Self {
        Self::default()
    }

    /// Parses a comma-separated list of `host:port` in canonical form
    /// (lower case, IPv6 bracketed, the port required).
    pub fn parse(text: &str) -> Result<Self, ListError> {
        let mut out = Vec::new();
        for (i, entry) in text
            .split(',')
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .enumerate()
        {
            let bad = |reason| ListError {
                entry: i + 1,
                reason,
            };
            let (host, port) =
                parse_authority(entry).map_err(|_| bad("is not a canonical host:port"))?;
            if host.is_metadata_name() {
                return Err(bad("is a cloud metadata service, which is never reachable"));
            }
            match host.ip().map(non_public) {
                Some(None) => return Err(bad("is a public address; test destinations must be non-public")),
                Some(Some(class)) if class.never() => {
                    return Err(bad("is an address class that is never reachable"))
                }
                Some(Some(_)) => {}
                None if !host.is_special_name() => {
                    return Err(bad(
                        "is a public DNS name; use a single label or a special-use suffix (.test, .internal, …)",
                    ))
                }
                None => {}
            }
            out.push((host, port));
        }
        if out.len() > MAX_TEST_DESTINATIONS {
            return Err(ListError {
                entry: 0,
                reason: "too many test destinations",
            });
        }
        Ok(Self(out))
    }

    /// Whether exactly `host:port` is listed.
    pub fn contains(&self, host: &Host, port: u16) -> bool {
        self.0.iter().any(|(h, p)| h == host && *p == port)
    }

    /// Whether `host` is listed with any port. For checks that do not see
    /// the port, such as a DNS resolver hook.
    pub fn contains_host(&self, host: &Host) -> bool {
        self.0.iter().any(|(h, _)| h == host)
    }

    /// How many entries there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none (the default).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromStr for TestDestinations {
    type Err = ListError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for TestDestinations {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(&ListText::deserialize(deserializer)?.0).map_err(D::Error::custom)
    }
}

/// Public addresses to refuse anyway: typically the server's own public
/// addresses, which the address policy alone lets through. A user's name
/// resolving to the server itself would otherwise reach whatever it serves
/// publicly, from its own address.
///
/// IPv4-mapped and other translated IPv6 forms are refused as non-public
/// already, so an entry matches addresses of its own family only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeniedAddresses(Vec<(IpAddr, u8)>);

impl DeniedAddresses {
    /// None.
    pub fn none() -> Self {
        Self::default()
    }

    /// Parses a comma-separated list of `address` or `address/bits`. An IPv4
    /// prefix has 1 to 32 bits and an IPv6 prefix 1 to 128 (a `/0` would
    /// refuse everything, so it is a mistake); host bits beyond the prefix
    /// must be zero; IPv4-mapped IPv6 entries are refused (write the IPv4
    /// address).
    pub fn parse(text: &str) -> Result<Self, ListError> {
        let out = parse_networks(text, |_| None)?;
        if out.len() > MAX_DENIED_ADDRESSES {
            return Err(ListError {
                entry: 0,
                reason: "too many denied addresses",
            });
        }
        Ok(Self(out))
    }

    /// Whether `ip` is within an entry of its own family.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0
            .iter()
            .any(|(net, bits)| net.is_ipv4() == ip.is_ipv4() && masked(ip, *bits) == *net)
    }

    /// How many entries there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none (the default).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromStr for DeniedAddresses {
    type Err = ListError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for DeniedAddresses {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(&ListText::deserialize(deserializer)?.0).map_err(D::Error::custom)
    }
}

/// Private, shared, unique-local and other non-public ranges to reach anyway,
/// such as a LAN where a self-hosted service runs: empty by default.
///
/// An address inside an entry is admitted unless its class is one
/// [`NonPublic::never`] names, so cloud metadata, link-local, unspecified,
/// multicast, broadcast and translated addresses stay refused even inside an
/// entry (`fc00::/7` opens an internal IPv6 network but not
/// `fd00:ec2::254`). Each entry must start in non-public space, outside
/// those classes. Unlike [`TestDestinations`], entries are ranges and admit
/// any port the policy allows.
///
/// [`NonPublic::never`]: crate::NonPublic::never
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedNetworks(Vec<(IpAddr, u8)>);

impl AllowedNetworks {
    /// None.
    pub fn none() -> Self {
        Self::default()
    }

    /// Parses a comma-separated list of `address` or `address/bits`, like
    /// [`DeniedAddresses::parse`], refusing entries that start in public
    /// space or in a class that is never reachable.
    pub fn parse(text: &str) -> Result<Self, ListError> {
        let out = parse_networks(text, |net| match non_public(net) {
            None => Some("is public; public addresses are allowed already"),
            Some(class) if class.never() => Some("is an address class that is never reachable"),
            Some(_) => None,
        })?;
        if out.len() > MAX_ALLOWED_NETWORKS {
            return Err(ListError {
                entry: 0,
                reason: "too many allowed networks",
            });
        }
        Ok(Self(out))
    }

    /// Whether `ip` is within an entry of its own family. Whether it is then
    /// admitted also depends on its class: see the type's documentation.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0
            .iter()
            .any(|(net, bits)| net.is_ipv4() == ip.is_ipv4() && masked(ip, *bits) == *net)
    }

    /// How many entries there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none (the default).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromStr for AllowedNetworks {
    type Err = ListError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for AllowedNetworks {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(&ListText::deserialize(deserializer)?.0).map_err(D::Error::custom)
    }
}

/// Parses a comma-separated list of `address` or `address/bits`, with
/// `refuse` naming why a network address may not be listed.
fn parse_networks(
    text: &str,
    refuse: impl Fn(IpAddr) -> Option<&'static str>,
) -> Result<Vec<(IpAddr, u8)>, ListError> {
    let mut out = Vec::new();
    for (i, entry) in text
        .split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .enumerate()
    {
        let bad = |reason| ListError {
            entry: i + 1,
            reason,
        };
        let (addr, bits) = match entry.split_once('/') {
            Some((a, b)) => {
                if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) || b.len() > 3 {
                    return Err(bad("has a malformed prefix length"));
                }
                let bits = b
                    .parse::<u8>()
                    .map_err(|_| bad("has a malformed prefix length"))?;
                (a, Some(bits))
            }
            None => (entry, None),
        };
        let ip: IpAddr = addr.parse().map_err(|_| bad("is not an IP address"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(max);
        if bits == 0 || bits > max {
            return Err(bad("has a prefix length out of range"));
        }
        if let IpAddr::V6(v6) = ip {
            if v6.to_ipv4_mapped().is_some() {
                return Err(bad(
                    "is an IPv4-mapped IPv6 address; write the IPv4 address",
                ));
            }
        }
        if masked(ip, bits) != ip {
            return Err(bad("has host bits set beyond its prefix"));
        }
        if let Some(reason) = refuse(ip) {
            return Err(bad(reason));
        }
        out.push((ip, bits));
    }
    Ok(out)
}

/// `ip` with every bit beyond the first `bits` cleared.
fn masked(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_destinations_must_be_non_public() {
        let t: TestDestinations = "webhook-sink:8443, sink.test:80,10.0.0.5:9000,[fd00::5]:443"
            .parse()
            .expect("valid");
        assert_eq!(t.len(), 4);
        assert!(t.contains(&Host::Name("webhook-sink".into()), 8443));
        assert!(!t.contains(&Host::Name("webhook-sink".into()), 443));
        assert!(t.contains_host(&Host::Name("webhook-sink".into())));
        for bad in [
            "hooks.example.com:443",
            "93.184.216.34:443",
            "169.254.169.254:80",
            "169.254.170.2:80",
            "[fe80::1]:80",
            "[::ffff:169.254.169.254]:80",
            "[::ffff:10.0.0.5]:80",
            "[64:ff9b::a9fe:a9fe]:80",
            "0.0.0.0:80",
            "sink.test",
            "sink.test:0",
            "SINK.test:80",
            "sink.test:080",
        ] {
            assert!(TestDestinations::parse(bad).is_err(), "{bad}");
        }
        let err = TestDestinations::parse("sink.test:80, hooks.example.com:443").unwrap_err();
        assert_eq!(err.entry(), 2);
        assert!(!err.to_string().contains("example"), "{err}");
    }

    #[test]
    fn allowed_networks_must_be_non_public_and_reachable() {
        let a: AllowedNetworks = "10.0.0.0/8, 127.0.0.0/8, fc00::/7, 100.64.0.0/10, 192.168.1.20"
            .parse()
            .expect("allowed networks");
        assert_eq!(a.len(), 5);
        for hit in [
            "10.1.2.3",
            "127.0.0.1",
            "fd12::1",
            "100.64.0.1",
            "192.168.1.20",
        ] {
            assert!(a.contains(hit.parse().expect("ip")), "{hit}");
        }
        for miss in ["11.0.0.1", "192.168.1.21", "::ffff:10.1.2.3"] {
            assert!(!a.contains(miss.parse().expect("ip")), "{miss}");
        }
        for (bad, why) in [
            ("93.184.216.0/24", "public"),
            ("8.0.0.0/6", "public"),
            ("169.254.0.0/16", "never"),
            ("169.254.169.254", "never"),
            ("fe80::/10", "never"),
            ("::ffff:0:0/96", "mapped"),
            ("64:ff9b::/96", "never"),
            ("224.0.0.0/4", "never"),
            ("0.0.0.0/8", "never"),
            ("10.0.0.1/8", "host bits"),
            ("10.0.0.0/0", "range"),
            ("example.internal", "address"),
        ] {
            assert!(AllowedNetworks::parse(bad).is_err(), "{bad} ({why})");
        }
    }

    #[test]
    fn denied_addresses_parse_strictly_and_match_their_own_family() {
        let d = DeniedAddresses::parse(" 93.184.216.34 , 151.101.0.0/16,2606:4700::/32 ")
            .expect("denied addresses");
        assert_eq!(d.len(), 3);
        for hit in ["93.184.216.34", "151.101.255.1", "2606:4700:1::5"] {
            assert!(d.contains(hit.parse().expect("ip")), "{hit}");
        }
        for miss in [
            "93.184.216.35",
            "151.102.0.1",
            "2606:4701::1",
            "::ffff:93.184.216.34",
        ] {
            assert!(!d.contains(miss.parse().expect("ip")), "{miss}");
        }
        assert!(DeniedAddresses::parse("").expect("empty").is_empty());
        assert!(DeniedAddresses::none().is_empty());
        for bad in [
            "example.com",
            "93.184.216.34/33",
            "2606:4700::/129",
            "93.184.216.0/0",
            "93.184.216.34/",
            "93.184.216.34/+8",
            "93.184.216.1/24",
            "[2606:4700::1]",
            "::ffff:93.184.216.34",
            "93.184.216.34:443",
        ] {
            assert!(DeniedAddresses::parse(bad).is_err(), "{bad}");
        }
        let many = (0..=MAX_DENIED_ADDRESSES)
            .map(|i| format!("198.51.{}.{}", i / 256, i % 256))
            .collect::<Vec<_>>()
            .join(",");
        assert!(DeniedAddresses::parse(&many).is_err());
    }
}
