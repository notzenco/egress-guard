//! Hosts in one canonical ASCII form.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{Error, HostError};
use crate::punycode;

/// Longest host name, in ASCII form.
pub const MAX_HOST_LEN: usize = 253;
/// Longest label.
pub const MAX_LABEL_LEN: usize = 63;

/// A destination host in its one canonical ASCII form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// A DNS name: lower-case labels of letters, digits and hyphens, no
    /// trailing dot, non-ASCII labels as `xn--` A-labels.
    Name(String),
    /// An IPv4 literal (a canonical dotted quad).
    V4(Ipv4Addr),
    /// An IPv6 literal (bracketed in a URL), without a zone.
    V6(Ipv6Addr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(n) => f.write_str(n),
            Host::V4(a) => write!(f, "{a}"),
            Host::V6(a) => write!(f, "[{a}]"),
        }
    }
}

/// Special-use suffixes (RFC 6761, RFC 6762, RFC 8375, RFC 9476 and the
/// common private ones): never a public endpoint.
const SPECIAL_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "test",
    "invalid",
    "example",
    "home.arpa",
    "arpa",
    "onion",
    "alt",
    "lan",
    "intranet",
    "corp",
    "home",
    "private",
    "localdomain",
    // Kubernetes service names before search-domain completion.
    "svc",
];

/// Names of cloud metadata services. Those under public suffixes are caught
/// by no suffix rule, and some answer with a public address and trust the
/// caller's source address (Equinix Metal).
const METADATA_NAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.tencentyun.com",
    "metadata.platformequinix.com",
    "metadata.packet.net",
];

/// Characters refused in a host even though they are not ASCII punctuation:
/// invisible, bidirectional and joining characters, dot look-alikes outside
/// the mapped set, private-use characters and noncharacters.
fn refused_char(c: char) -> bool {
    let u = u32::from(c);
    c.is_control()
        || c.is_whitespace()
        || matches!(
            u,
            0x00AD
                | 0x034F
                | 0x061C
                | 0x0701
                | 0x0702
                | 0x115F
                | 0x1160
                | 0x17B4
                | 0x17B5
                | 0x180B..=0x180F
                | 0x200B..=0x200F
                | 0x2024..=0x2026
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0x2E2E
                | 0x2E3C
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFE52
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFFF
                | 0xFDD0..=0xFDEF
                | 0xE000..=0xF8FF
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE0FFF
                | 0xF0000..=0x10FFFF
        )
        || (u & 0xFFFE) == 0xFFFE
}

/// The UTS 46 mappings applied: full-width ASCII to ASCII, the ideographic,
/// full-width and half-width full stops to `.`.
fn fold(c: char) -> char {
    let u = u32::from(c);
    match u {
        0x3002 | 0xFF0E | 0xFF61 => '.',
        0xFF01..=0xFF5E => char::from_u32(u - 0xFEE0).unwrap_or(c),
        _ => c,
    }
}

/// Whether a host "ends in a number" as the WHATWG URL standard says: its
/// last label is all digits, or `0x` and hexadecimal digits. Such a host is
/// parsed as IPv4 by browsers and by `inet_aton`, so it must be a canonical
/// dotted quad or nothing.
fn ends_in_number(labels: &[&str]) -> bool {
    let Some(last) = labels.last() else {
        return false;
    };
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let lower = last.to_ascii_lowercase();
    lower
        .strip_prefix("0x")
        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A canonical dotted quad: four decimal labels of 0 to 255 without leading
/// zeros.
fn canonical_v4(text: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (o, p) in octets.iter_mut().zip(&parts) {
        if p.is_empty()
            || p.len() > 3
            || !p.bytes().all(|b| b.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
        {
            return None;
        }
        *o = p.parse().ok()?;
    }
    Some(Ipv4Addr::from(octets))
}

fn is_ldh(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
}

/// Checks an ASCII label: letters, digits and hyphens, no hyphen at either
/// end, hyphens in the third and fourth places only for an `xn--` A-label,
/// which must decode to a non-ASCII label that encodes back to it.
fn check_ascii_label(label: &str) -> Result<(), HostError> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err(HostError::Label);
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(HostError::Label);
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(HostError::Label);
    }
    if label.get(2..4) == Some("--") {
        let Some(encoded) = label.strip_prefix("xn--") else {
            return Err(HostError::Label);
        };
        let decoded = punycode::decode(encoded).ok_or(HostError::Idn)?;
        if decoded.is_ascii()
            || decoded.chars().any(|c| refused_char(c) || fold(c) != c)
            || decoded.to_lowercase() != decoded
            || decoded.chars().any(|c| c.is_ascii() && !is_ldh(c))
            || punycode::encode(&decoded).as_deref() != Some(encoded)
        {
            return Err(HostError::Idn);
        }
    }
    Ok(())
}

fn parse_v6(inner: &str) -> Result<Host, Error> {
    if inner.contains('%') {
        return Err(HostError::ZoneId.into());
    }
    inner
        .parse::<Ipv6Addr>()
        .map(Host::V6)
        .map_err(|_| HostError::Ipv6.into())
}

impl Host {
    /// Parses a host in the canonical form [`Host`]'s `Display` writes
    /// (brackets around IPv6): lower case, ASCII, no alternative spelling.
    /// Use it for hosts a program produced, such as `url::Url::host_str`, a
    /// `CONNECT` target or an operator's configuration.
    pub fn parse_canonical(text: &str) -> Result<Self, Error> {
        if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            return parse_v6(inner);
        }
        if text.is_empty() {
            return Err(Error::MissingHost);
        }
        if !text.is_ascii() {
            return Err(HostError::Idn.into());
        }
        Self::from_ascii(text)
    }

    /// Normalises a host a person typed: a documented subset of UTS 46
    /// (full-width ASCII and dot look-alikes fold, letters lower-case,
    /// invisible and bidirectional characters are refused, each non-ASCII
    /// label becomes its `xn--` A-label), then the checks of
    /// [`Host::parse_canonical`].
    ///
    /// A spelling outside the subset yields an A-label that does not
    /// resolve, so the gap fails closed.
    pub fn normalise(text: &str) -> Result<Self, Error> {
        if text.is_empty() {
            return Err(Error::MissingHost);
        }
        if let Some(inner) = text.strip_prefix('[') {
            let inner = inner.strip_suffix(']').ok_or(HostError::Ipv6)?;
            return parse_v6(inner);
        }
        let mut mapped = String::with_capacity(text.len());
        for c in text.chars() {
            if refused_char(c) {
                return Err(HostError::Idn.into());
            }
            for l in fold(c).to_lowercase() {
                mapped.push(l);
            }
        }
        if mapped.contains('%') {
            return Err(HostError::Percent.into());
        }
        let mut out: Vec<String> = Vec::new();
        for label in mapped.split('.') {
            if label.is_ascii() {
                out.push(label.to_owned());
            } else {
                if label.chars().any(|c| c.is_ascii() && !is_ldh(c)) {
                    return Err(HostError::Label.into());
                }
                let encoded = punycode::encode(label).ok_or(HostError::Idn)?;
                out.push(format!("xn--{encoded}"));
            }
        }
        Self::from_ascii(&out.join("."))
    }

    /// The checks shared by both parsers, on an ASCII host.
    fn from_ascii(text: &str) -> Result<Self, Error> {
        if text.contains('%') {
            return Err(HostError::Percent.into());
        }
        if text.contains(':') || text.contains('[') || text.contains(']') {
            return Err(HostError::Ipv6.into());
        }
        if text.ends_with('.') {
            return Err(HostError::TrailingDot.into());
        }
        if text.len() > MAX_HOST_LEN {
            return Err(HostError::Length.into());
        }
        let labels: Vec<&str> = text.split('.').collect();
        if ends_in_number(&labels) {
            return canonical_v4(text)
                .map(Host::V4)
                .ok_or(HostError::IpEncoding.into());
        }
        for label in &labels {
            check_ascii_label(label)?;
        }
        Ok(Host::Name(text.to_owned()))
    }

    /// The address of an IP literal.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Host::Name(_) => None,
            Host::V4(a) => Some(IpAddr::V4(*a)),
            Host::V6(a) => Some(IpAddr::V6(*a)),
        }
    }

    /// The name to put in TLS's server name and to resolve: the DNS name, or
    /// the address without brackets.
    pub fn server_name(&self) -> String {
        match self {
            Host::Name(n) => n.clone(),
            Host::V4(a) => a.to_string(),
            Host::V6(a) => a.to_string(),
        }
    }

    /// `host:port` as an HTTP `CONNECT` names it (IPv6 bracketed).
    pub fn authority(&self, port: u16) -> String {
        format!("{self}:{port}")
    }

    /// Whether this is the name of a cloud metadata service, such as
    /// `metadata.google.internal` or `metadata.platformequinix.com`.
    pub fn is_metadata_name(&self) -> bool {
        matches!(self, Host::Name(n) if METADATA_NAMES.contains(&n.as_str()))
    }

    /// Whether this is a DNS name that cannot be a public endpoint: one
    /// label, a name under a special-use suffix, or a cloud metadata
    /// service's name.
    pub fn is_special_name(&self) -> bool {
        let Host::Name(n) = self else {
            return false;
        };
        !n.contains('.')
            || self.is_metadata_name()
            || SPECIAL_SUFFIXES
                .iter()
                .any(|s| n == s || n.strip_suffix(s).is_some_and(|rest| rest.ends_with('.')))
    }
}

/// Parses `host:port` in canonical form (a `CONNECT` target, a test
/// destination): the port is required, 1 to 65535, without leading zeros.
pub fn parse_authority(text: &str) -> Result<(Host, u16), Error> {
    let (host, port) = if text.starts_with('[') {
        let end = text.find(']').ok_or(HostError::Ipv6)?;
        let rest = &text[end + 1..];
        (&text[..=end], rest.strip_prefix(':').ok_or(Error::Port)?)
    } else {
        text.rsplit_once(':').ok_or(Error::Port)?
    };
    let port = parse_port(port)?;
    Ok((Host::parse_canonical(host)?, port))
}

pub(crate) fn parse_port(text: &str) -> Result<u16, Error> {
    if text.is_empty()
        || text.len() > 5
        || !text.bytes().all(|b| b.is_ascii_digit())
        || text.starts_with('0')
    {
        return Err(Error::Port);
    }
    match text.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(Error::Port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_normalise_to_one_ascii_form() {
        for (given, expected) in [
            ("Hooks.Example.COM", "hooks.example.com"),
            ("bücher.example", "xn--bcher-kva.example"),
            ("ＨＯＯＫＳ．example。com", "hooks.example.com"),
            ("xn--bcher-kva.example.com", "xn--bcher-kva.example.com"),
        ] {
            assert_eq!(
                Host::normalise(given),
                Ok(Host::Name(expected.into())),
                "{given}"
            );
        }
        for (given, kind) in [
            ("0x7f.0.0.1", "ip-encoding"),
            ("2130706433", "ip-encoding"),
            ("0177.0.0.1", "ip-encoding"),
            ("127.1", "ip-encoding"),
            ("example.com.", "trailing-dot"),
            ("exa%6dple.com", "percent"),
            ("a..b", "label"),
            ("-a.com", "label"),
            ("ab--c.com", "label"),
            ("xn--zz.com", "idn"),
            ("xn--abc-.com", "label"),
            ("ex\u{200b}ample.com", "idn"),
            ("[fe80::1%25eth0]", "zone-id"),
        ] {
            assert_eq!(
                Host::normalise(given).map_err(Error::kind),
                Err(kind),
                "{given}"
            );
        }
        assert_eq!(
            Host::normalise("１２７．０．０．１"),
            Ok(Host::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn special_names_match_whole_labels_only() {
        for name in [
            "localhost",
            "intranet",
            "app.localhost",
            "metadata.google.internal",
            "host.docker.internal",
            "printer.local",
            "sink.test",
            "x.home.arpa",
        ] {
            assert!(
                Host::Name(name.into()).is_special_name(),
                "{name} should be special"
            );
        }
        for name in [
            "example.com",
            "notlocalhost.com",
            "mytest.dev",
            "contest.io",
        ] {
            assert!(
                !Host::Name(name.into()).is_special_name(),
                "{name} should be public"
            );
        }
    }

    #[test]
    fn authorities_parse_strictly() {
        assert_eq!(
            parse_authority("sink.test:8443"),
            Ok((Host::Name("sink.test".into()), 8443))
        );
        assert_eq!(
            parse_authority("[::1]:80"),
            Ok((Host::V6(Ipv6Addr::LOCALHOST), 80))
        );
        for bad in [
            "sink.test",
            "sink.test:0",
            "sink.test:080",
            "SINK.test:80",
            "[::1]80",
        ] {
            assert!(parse_authority(bad).is_err(), "{bad}");
        }
    }
}
