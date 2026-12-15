//! The policy: which destinations a request on someone else's behalf may
//! reach.

use std::fmt;
use std::net::IpAddr;

use crate::error::Error;
use crate::host::{parse_port, Host};
use crate::ip::non_public;
use crate::lists::{AllowedNetworks, DeniedAddresses, TestDestinations};

#[cfg(feature = "serde")]
use serde::{
    de::{Error as _, MapAccess, Visitor},
    Deserialize, Deserializer,
};

/// Longest URL [`Policy::check_url`] accepts, in bytes.
pub const MAX_URL_LEN: usize = 2048;

/// The ports a strict policy allows: HTTPS on its standard port and on
/// 8443, the common alternative.
pub const DEFAULT_PORTS: [u16; 2] = [443, 8443];

/// A URL's scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// TLS.
    Https,
    /// Plain HTTP.
    Http,
}

impl Scheme {
    /// The scheme's name.
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Https => "https",
            Scheme::Http => "http",
        }
    }

    /// Its default port.
    pub fn default_port(self) -> u16 {
        match self {
            Scheme::Https => 443,
            Scheme::Http => 80,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ports {
    Any,
    Only(Vec<u16>),
}

/// Which destinations may be reached on someone else's behalf.
///
/// [`Policy::new`] is strict: `https` only, ports 443 and 8443, public
/// addresses and public DNS names only. Loosen it with the builder methods.
///
/// A destination is checked twice:
///
/// 1. when a URL is accepted, with [`Policy::check_url`] (or
///    [`Policy::check_destination`] for a URL another parser produced);
/// 2. when connecting, with [`Policy::check_connect`] on **every** address
///    the name resolved to. Then connect to one of those addresses, never
///    to the name again: DNS can answer differently the second time.
///
/// The first check alone is not protection: a public name can resolve to a
/// private address, today or after the URL was accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    http: bool,
    ports: Ports,
    tests: TestDestinations,
    denied: DeniedAddresses,
    allowed: AllowedNetworks,
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for Policy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(PolicyVisitor)
    }
}

#[cfg(feature = "serde")]
struct PolicyVisitor;

#[cfg(feature = "serde")]
impl<'de> Visitor<'de> for PolicyVisitor {
    type Value = Policy;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an egress policy object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Policy, A::Error> {
        // Type errors from the format can include the original input. Only
        // report the known field name, never a key or value from the file.
        fn field<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
            map: &mut A,
            slot: &mut Option<T>,
            key: &'static str,
        ) -> Result<(), A::Error> {
            if slot.is_some() {
                return Err(A::Error::duplicate_field(key));
            }
            *slot = Some(
                map.next_value()
                    .map_err(|_| A::Error::custom(format_args!("invalid value for {key}")))?,
            );
            Ok(())
        }

        // Preserve the parser's input-free reason, while keeping raw format
        // errors (which may include the original value) out of diagnostics.
        fn list_field<'de, A: MapAccess<'de>, T: std::str::FromStr<Err = crate::ListError>>(
            map: &mut A,
            slot: &mut Option<T>,
            key: &'static str,
        ) -> Result<(), A::Error> {
            if slot.is_some() {
                return Err(A::Error::duplicate_field(key));
            }
            let crate::lists::ListText(text) = map.next_value()?;
            *slot = Some(
                text.parse()
                    .map_err(|reason| A::Error::custom(format_args!("{key}: {reason}")))?,
            );
            Ok(())
        }

        let mut http = None;
        let mut ports: Option<Vec<u16>> = None;
        let mut any_port = None;
        let mut tests = None;
        let mut denied = None;
        let mut allowed = None;
        while let Some(key) = map
            .next_key::<String>()
            .map_err(|_| A::Error::custom("invalid policy key"))?
        {
            match key.as_str() {
                "allow_http" => field(&mut map, &mut http, "allow_http")?,
                "ports" => field(&mut map, &mut ports, "ports")?,
                "any_port" => field(&mut map, &mut any_port, "any_port")?,
                "test_destinations" => list_field(&mut map, &mut tests, "test_destinations")?,
                "denied_addresses" => list_field(&mut map, &mut denied, "denied_addresses")?,
                "allowed_networks" => list_field(&mut map, &mut allowed, "allowed_networks")?,
                _ => return Err(A::Error::custom("unknown field in policy")),
            }
        }

        let mut policy = Policy::new();
        if let Some(enabled) = http {
            policy = policy.allow_http(enabled);
        }
        if any_port.unwrap_or(false) {
            if ports.is_some() {
                return Err(A::Error::custom(
                    "ports and any_port are mutually exclusive",
                ));
            }
            policy = policy.any_port();
        } else if let Some(ports) = ports {
            policy = policy.ports(ports);
        }
        Ok(policy
            .test_destinations(tests.unwrap_or_default())
            .denied_addresses(denied.unwrap_or_default())
            .allow_networks(allowed.unwrap_or_default()))
    }
}

impl Policy {
    /// The strict policy: `https` only, ports [`DEFAULT_PORTS`], no test
    /// destinations, no denied addresses.
    pub fn new() -> Self {
        Self {
            http: false,
            ports: Ports::Only(DEFAULT_PORTS.to_vec()),
            tests: TestDestinations::none(),
            denied: DeniedAddresses::none(),
            allowed: AllowedNetworks::none(),
        }
    }

    /// Allows plain `http` to public destinations, and port 80 when the
    /// policy lists its ports. Test destinations allow `http` already.
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.http = allow;
        if let Ports::Only(ports) = &mut self.ports {
            if allow && !ports.contains(&80) {
                ports.push(80);
            } else if !allow {
                ports.retain(|&p| p != 80);
            }
        }
        self
    }

    /// Allows exactly these ports (replacing the list).
    pub fn ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.ports = Ports::Only(ports.into_iter().collect());
        self
    }

    /// Allows every port.
    pub fn any_port(mut self) -> Self {
        self.ports = Ports::Any;
        self
    }

    /// Sets the exact test destinations ([`TestDestinations`]).
    pub fn test_destinations(mut self, tests: TestDestinations) -> Self {
        self.tests = tests;
        self
    }

    /// Sets the public addresses to refuse anyway ([`DeniedAddresses`]).
    pub fn denied_addresses(mut self, denied: DeniedAddresses) -> Self {
        self.denied = denied;
        self
    }

    /// Sets the non-public ranges to reach anyway ([`AllowedNetworks`]),
    /// such as a LAN where a self-hosted service runs. With any set,
    /// special-use names (`localhost`, `*.internal`, single labels) are no
    /// longer refused up front: they are judged by the addresses they
    /// resolve to. Cloud metadata names and addresses stay refused.
    pub fn allow_networks(mut self, allowed: AllowedNetworks) -> Self {
        self.allowed = allowed;
        self
    }

    /// Whether a non-public `ip` of `class` is inside an allowed network and
    /// may be reached.
    fn admitted(&self, ip: IpAddr, class: crate::NonPublic) -> bool {
        !class.never() && self.allowed.contains(ip)
    }

    /// Whether `host` is refused before any lookup for its name alone.
    fn refused_name(&self, host: &Host) -> bool {
        host.is_special_name() && (host.is_metadata_name() || self.allowed.is_empty())
    }

    /// Whether `port` is allowed without a test destination.
    pub fn port_allowed(&self, port: u16) -> bool {
        match &self.ports {
            Ports::Any => true,
            Ports::Only(ports) => ports.contains(&port),
        }
    }

    /// Whether the operator listed exactly `host:port` as a test
    /// destination.
    pub fn is_test(&self, host: &Host, port: u16) -> bool {
        self.tests.contains(host, port)
    }

    /// Checks a destination before any lookup: the scheme, the port, an IP
    /// literal's class, a special-use name and a denied literal. Use it on
    /// a URL another parser produced (see [`Host::parse_canonical`]).
    pub fn check_destination(&self, scheme: Scheme, host: &Host, port: u16) -> Result<(), Error> {
        if scheme == Scheme::Http && !self.http && !self.is_test(host, port) {
            return Err(Error::PlainHttp);
        }
        self.check_host_port(host, port)
    }

    /// Checks a host and port before any lookup, for protocols without a
    /// URL scheme. Check every answer with [`Policy::check_connect`] too.
    pub fn check_host_port(&self, host: &Host, port: u16) -> Result<(), Error> {
        if self.tests.contains(host, port) {
            return Ok(());
        }
        if let Some(ip) = host.ip() {
            if let Some(class) = non_public(ip) {
                if !self.admitted(ip, class) {
                    return Err(Error::Address(class));
                }
            }
            if self.denied.contains(ip) {
                return Err(Error::Denied);
            }
        }
        if self.refused_name(host) {
            return Err(Error::SpecialName);
        }
        if !self.port_allowed(port) {
            return Err(Error::PortNotAllowed);
        }
        Ok(())
    }

    /// The checks of [`Policy::check_destination`] on the parts of a URI an
    /// HTTP client parsed: scheme, host (any case; IPv6 bracketed) and
    /// optional port. Returns the canonical host and the port.
    #[cfg_attr(not(any(feature = "hyper", feature = "ureq")), allow(dead_code))]
    pub(crate) fn check_uri_parts(
        &self,
        scheme: Option<&str>,
        host: Option<&str>,
        port: Option<u16>,
    ) -> Result<(Host, u16), Error> {
        let scheme = match scheme {
            Some("https") => Scheme::Https,
            Some("http") => Scheme::Http,
            _ => return Err(Error::Scheme),
        };
        // Clients keep the host's case; DNS names are case-insensitive.
        let host = Host::parse_canonical(&host.ok_or(Error::MissingHost)?.to_ascii_lowercase())?;
        let port = port.unwrap_or_else(|| scheme.default_port());
        self.check_destination(scheme, &host, port)?;
        Ok((host, port))
    }

    /// Checks the addresses `host` resolved to, at connect time. Every
    /// address must pass, so a name answering one public and one private
    /// address is refused whichever would be used.
    ///
    /// `port` is `None` when the caller cannot see it (a DNS resolver
    /// hook); a test destination then matches its host with any port, and
    /// the port is left to [`Policy::check_destination`].
    pub fn check_connect(
        &self,
        host: &Host,
        port: Option<u16>,
        addresses: &[IpAddr],
    ) -> Result<(), Error> {
        let test = match port {
            Some(p) => self.tests.contains(host, p),
            None => self.tests.contains_host(host),
        };
        if !test {
            if self.refused_name(host) {
                return Err(Error::SpecialName);
            }
            if let Some(p) = port {
                if !self.port_allowed(p) {
                    return Err(Error::PortNotAllowed);
                }
            }
        }
        if addresses.is_empty() {
            return Err(Error::NoAddresses);
        }
        for ip in addresses {
            if let Some(class) = non_public(*ip) {
                let reachable = !class.never() && (test || self.allowed.contains(*ip));
                if !reachable {
                    return Err(Error::Address(class));
                }
            }
        }
        if addresses.iter().any(|ip| self.denied.contains(*ip)) {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Checks and normalises a URL a person supplied, such as a webhook
    /// endpoint. Stricter than a general URL parser on purpose: it refuses
    /// the spellings parsers disagree about (backslashes, userinfo, numeric
    /// hosts other than a canonical dotted quad, percent-encoded hosts,
    /// trailing dots) instead of guessing which one the HTTP client will
    /// pick, and it refuses fragments, which are never sent.
    pub fn check_url(&self, input: &str) -> Result<CheckedUrl, Error> {
        if input.len() > MAX_URL_LEN {
            return Err(Error::TooLong);
        }
        if input.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Error::Whitespace);
        }
        if input.contains('\\') {
            return Err(Error::Backslash);
        }
        let (scheme, rest) = input.split_once("://").ok_or(Error::Scheme)?;
        let scheme = match scheme.to_ascii_lowercase().as_str() {
            "https" => Scheme::Https,
            "http" => Scheme::Http,
            _ => return Err(Error::Scheme),
        };
        if rest.contains('#') {
            return Err(Error::Fragment);
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(end);
        if authority.contains('@') {
            return Err(Error::Userinfo);
        }
        if authority.is_empty() {
            return Err(Error::MissingHost);
        }
        let (host_text, port_text) = if authority.starts_with('[') {
            let close = authority
                .find(']')
                .ok_or(Error::Host(crate::HostError::Ipv6))?;
            let after = &authority[close + 1..];
            let port = match after {
                "" => None,
                p => Some(
                    p.strip_prefix(':')
                        .ok_or(Error::Host(crate::HostError::Ipv6))?,
                ),
            };
            (&authority[..=close], port)
        } else {
            match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        let host = Host::normalise(host_text)?;
        let port = match port_text {
            None => scheme.default_port(),
            Some(p) => parse_port(p)?,
        };
        let target = if target.is_empty() {
            "/".to_owned()
        } else if target.starts_with('?') {
            format!("/{target}")
        } else {
            target.to_owned()
        };
        check_target(&target)?;
        self.check_destination(scheme, &host, port)?;
        let test = self.tests.contains(&host, port);
        Ok(CheckedUrl {
            scheme,
            host,
            port,
            target,
            test,
        })
    }
}

/// A URL that passed [`Policy::check_url`], in normal form.
///
/// Its path and query may hold credentials, so `Debug` shows the scheme,
/// host and port only.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckedUrl {
    scheme: Scheme,
    host: Host,
    port: u16,
    target: String,
    test: bool,
}

impl fmt::Debug for CheckedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CheckedUrl({}, {})",
            self.scheme.as_str(),
            self.host.authority(self.port)
        )
    }
}

impl CheckedUrl {
    /// The scheme.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The host.
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The port (the scheme's default when the URL named none).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The request target: the path and query, never empty.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Whether this is one of the policy's test destinations.
    pub fn is_test(&self) -> bool {
        self.test
    }

    /// The HTTP `Host` header: the host, and the port when it is not the
    /// scheme's default.
    pub fn host_header(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.to_string()
        } else {
            self.host.authority(self.port)
        }
    }

    /// The normalised URL. It may hold credentials: store and show it as
    /// carefully as the input.
    pub fn as_text(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme.as_str(),
            self.host_header(),
            self.target
        )
    }
}

/// Whether `b` may appear in a path or query as given: RFC 3986's
/// unreserved and sub-delimiter characters, `:`, `@`, `/`, `?` and `%`
/// (checked as an escape separately).
fn target_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'/'
                | b'?'
                | b'%'
        )
}

/// A path and query: the characters [`target_byte`] admits, and `%` only
/// before two hexadecimal digits.
fn check_target(target: &str) -> Result<(), Error> {
    let bytes = target.as_bytes();
    if bytes.first() != Some(&b'/') {
        return Err(Error::Target);
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii() || !target_byte(b) {
            return Err(Error::Target);
        }
        if b == b'%' {
            let ok = bytes
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
            if !ok {
                return Err(Error::Target);
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NonPublic;

    #[test]
    fn urls_normalise_and_keep_the_target() {
        let p = Policy::new();
        let u = p
            .check_url("HTTPS://Hooks.Example.com/in?token=a%20b")
            .expect("ok");
        assert_eq!(u.as_text(), "https://hooks.example.com/in?token=a%20b");
        assert_eq!((u.port(), u.target()), (443, "/in?token=a%20b"));
        assert!(!format!("{u:?}").contains("token"));
        let u = p.check_url("https://hooks.example.com:8443").expect("ok");
        assert_eq!(
            (u.port(), u.target(), u.host_header().as_str()),
            (8443, "/", "hooks.example.com:8443")
        );
    }

    #[test]
    fn strict_policy_refuses_what_parsers_disagree_about() {
        let p = Policy::new();
        for (url, kind) in [
            ("http://example.com/", "plain-http"),
            ("ftp://example.com/", "scheme"),
            ("https://user@example.com/", "userinfo"),
            ("https://example.com@evil.com/", "userinfo"),
            ("https://example.com/#frag", "fragment"),
            ("https://example.com\\@evil.com/", "backslash"),
            ("https://exa mple.com/", "whitespace"),
            ("https://127.0.0.1/", "address"),
            ("https://[::1]/", "address"),
            ("https://[::ffff:127.0.0.1]/", "address"),
            ("https://169.254.169.254/latest/meta-data/", "address"),
            ("https://2130706433/", "ip-encoding"),
            ("https://0x7f000001/", "ip-encoding"),
            ("https://localhost/", "special-name"),
            ("https://metadata.google.internal/", "special-name"),
            ("https://intranet/", "special-name"),
            ("https://example.com:22/", "port-not-allowed"),
            ("https://example.com:0443/", "port"),
            ("https://example.com/a b", "whitespace"),
            ("https://example.com/<script>", "target"),
            ("https://example.com/%zz", "target"),
            ("https:///path", "missing-host"),
        ] {
            assert_eq!(
                p.check_url(url).map(|_| ()).map_err(Error::kind),
                Err(kind),
                "{url}"
            );
        }
    }

    #[test]
    fn loosening_the_policy() {
        let p = Policy::new().allow_http(true);
        assert_eq!(p.check_url("http://example.com/").map(|u| u.port()), Ok(80));
        let p = Policy::new().any_port();
        assert!(p.check_url("https://example.com:9999/").is_ok());
        let p = Policy::new().ports([443]);
        assert_eq!(
            p.check_url("https://example.com:8443/").map(|_| ()),
            Err(Error::PortNotAllowed)
        );
    }

    #[test]
    fn test_destinations_allow_http_and_private_addresses_exactly() {
        let p =
            Policy::new().test_destinations("sink.test:8080,10.0.0.5:9000".parse().expect("tests"));
        let u = p.check_url("http://sink.test:8080/hook").expect("test");
        assert!(u.is_test());
        assert!(p.check_url("http://10.0.0.5:9000/").is_ok());
        assert_eq!(
            p.check_url("http://10.0.0.5:9001/").map(|_| ()),
            Err(Error::PlainHttp)
        );
        assert_eq!(
            p.check_url("https://10.0.0.6:9000/").map(|_| ()),
            Err(Error::Address(NonPublic::Private))
        );
    }

    #[test]
    fn connect_checks_every_address() {
        let p = Policy::new();
        let name = Host::Name("hooks.example.com".into());
        let public: IpAddr = "93.184.216.34".parse().expect("ip");
        let private: IpAddr = "10.0.0.1".parse().expect("ip");
        assert_eq!(p.check_connect(&name, Some(443), &[public]), Ok(()));
        assert_eq!(
            p.check_connect(&name, Some(443), &[public, private]),
            Err(Error::Address(NonPublic::Private))
        );
        assert_eq!(
            p.check_connect(&name, Some(443), &[]),
            Err(Error::NoAddresses)
        );
        assert_eq!(
            p.check_connect(&name, Some(22), &[public]),
            Err(Error::PortNotAllowed)
        );
        let p = Policy::new().denied_addresses("93.184.216.0/24".parse().expect("denied"));
        assert_eq!(p.check_connect(&name, None, &[public]), Err(Error::Denied));
    }

    #[test]
    fn allowed_networks_reopen_private_ranges_but_never_metadata() {
        let p = Policy::new()
            .allow_http(true)
            .any_port()
            .allow_networks("127.0.0.0/8,10.0.0.0/8,fc00::/7".parse().expect("allowed"));
        let ip = |s: &str| -> IpAddr { s.parse().expect("ip") };

        // Literals inside an allowed network pass; others are still refused.
        assert!(p.check_url("http://10.0.0.5:11434/api").is_ok());
        assert!(p.check_url("http://[fd00::5]/").is_ok());
        assert_eq!(
            p.check_url("http://192.168.0.5/").map(|_| ()),
            Err(Error::Address(NonPublic::Private))
        );
        assert_eq!(
            p.check_url("http://[fd00:ec2::254]/").map(|_| ()),
            Err(Error::Address(NonPublic::Metadata))
        );

        // Special-use names are judged by what they resolve to...
        let localhost = Host::Name("localhost".into());
        assert!(p.check_url("http://localhost:11434/").is_ok());
        assert_eq!(
            p.check_connect(&localhost, Some(11434), &[ip("127.0.0.1")]),
            Ok(())
        );
        let embedder = Host::Name("embedder".into());
        assert_eq!(
            p.check_connect(&embedder, Some(80), &[ip("192.168.0.9")]),
            Err(Error::Address(NonPublic::Private))
        );
        // ...except metadata services' names, which stay refused.
        assert_eq!(
            p.check_url("http://metadata.google.internal/").map(|_| ()),
            Err(Error::SpecialName)
        );
        assert_eq!(
            p.check_connect(
                &Host::Name("metadata.goog".into()),
                Some(80),
                &[ip("10.0.0.1")]
            ),
            Err(Error::SpecialName)
        );

        // A name resolving to a metadata address inside an allowed network,
        // or to link-local, is refused.
        let internal = Host::Name("svc.internal".into());
        for (addr, class) in [
            ("fd00:ec2::254", NonPublic::Metadata),
            ("fd20:ce::254", NonPublic::Metadata),
            ("169.254.169.254", NonPublic::Metadata),
            ("169.254.170.2", NonPublic::LinkLocal),
        ] {
            assert_eq!(
                p.check_connect(&internal, Some(80), &[ip(addr)]),
                Err(Error::Address(class)),
                "{addr}"
            );
        }

        // Without allowed networks nothing changes.
        let strict = Policy::new().allow_http(true);
        assert_eq!(
            strict.check_url("http://localhost/").map(|_| ()),
            Err(Error::SpecialName)
        );
        assert_eq!(
            strict.check_url("http://10.0.0.5/").map(|_| ()),
            Err(Error::Address(NonPublic::Private))
        );
    }

    #[test]
    fn denied_addresses_win_over_allowed_networks() {
        let p = Policy::new()
            .allow_http(true)
            .allow_networks("10.0.0.0/8".parse().expect("allowed"))
            .denied_addresses("10.0.0.7".parse().expect("denied"));
        assert_eq!(
            p.check_url("http://10.0.0.7/").map(|_| ()),
            Err(Error::Denied)
        );
        let name = Host::Name("svc.internal".into());
        assert_eq!(
            p.check_connect(&name, Some(80), &["10.0.0.7".parse().expect("ip")]),
            Err(Error::Denied)
        );
    }

    #[test]
    fn connect_for_a_test_destination_still_refuses_never_classes() {
        let p = Policy::new().test_destinations("sink.test:8080".parse().expect("tests"));
        let sink = Host::Name("sink.test".into());
        let loopback: IpAddr = "127.0.0.1".parse().expect("ip");
        let metadata: IpAddr = "169.254.169.254".parse().expect("ip");
        assert_eq!(p.check_connect(&sink, Some(8080), &[loopback]), Ok(()));
        assert_eq!(p.check_connect(&sink, None, &[loopback]), Ok(()));
        assert_eq!(
            p.check_connect(&sink, Some(8080), &[metadata]),
            Err(Error::Address(NonPublic::Metadata))
        );
        assert_eq!(
            p.check_connect(&sink, Some(8081), &[loopback]),
            Err(Error::SpecialName)
        );
    }
}
