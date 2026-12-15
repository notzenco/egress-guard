//! Refusals. Messages never repeat the input: a URL's path and query may
//! hold credentials, and an error is often logged or returned to a user.

use std::fmt;

use crate::NonPublic;

/// Why a host was refused before any address was looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostError {
    /// A numeric host other than a canonical dotted quad: decimal
    /// (`2130706433`), octal (`0177.0.0.1`), hexadecimal (`0x7f.0.0.1`) or
    /// short (`127.1`) forms, which `inet_aton` and browsers still accept.
    IpEncoding,
    /// An unparsable IPv6 literal, or one without brackets.
    Ipv6,
    /// An IPv6 zone identifier (`%eth0`).
    ZoneId,
    /// A percent sign in the host.
    Percent,
    /// A trailing dot (`example.com.`).
    TrailingDot,
    /// An empty or overlong label, a hyphen in the wrong place, or a
    /// character outside letters, digits and hyphens.
    Label,
    /// A character the normalisation refuses, or an `xn--` label that does
    /// not round-trip.
    Idn,
    /// Longer than 253 bytes in ASCII form.
    Length,
}

impl HostError {
    /// A short, stable name.
    pub fn as_str(self) -> &'static str {
        match self {
            HostError::IpEncoding => "ip-encoding",
            HostError::Ipv6 => "ipv6",
            HostError::ZoneId => "zone-id",
            HostError::Percent => "percent",
            HostError::TrailingDot => "trailing-dot",
            HostError::Label => "label",
            HostError::Idn => "idn",
            HostError::Length => "length",
        }
    }
}

/// Why a URL or a destination was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Longer than [`MAX_URL_LEN`](crate::MAX_URL_LEN).
    TooLong,
    /// The URL could not be parsed at all.
    Malformed,
    /// A control character, a space or other white space.
    Whitespace,
    /// A backslash anywhere: URL parsers disagree about it.
    Backslash,
    /// Neither `https` nor `http`.
    Scheme,
    /// A user name or password before the host.
    Userinfo,
    /// A fragment.
    Fragment,
    /// No host.
    MissingHost,
    /// The host is in a refused form.
    Host(HostError),
    /// A DNS name that cannot be a public endpoint: a single label or a
    /// special-use suffix (`.localhost`, `.internal`, `.test`, …).
    SpecialName,
    /// An address (a literal, or one the name resolved to) that is not
    /// public.
    Address(NonPublic),
    /// An address the policy denies explicitly
    /// ([`DeniedAddresses`](crate::DeniedAddresses)).
    Denied,
    /// The name resolved to no address.
    NoAddresses,
    /// A malformed port.
    Port,
    /// A well-formed port the policy does not allow.
    PortNotAllowed,
    /// A character the path or query may not hold, or a broken percent
    /// escape.
    Target,
    /// Plain `http` when the policy allows only `https`.
    PlainHttp,
    /// The client is configured with a proxy, which would resolve and reach
    /// the destination outside the policy.
    Proxy,
    /// The resolver failed to look up the name.
    #[cfg(feature = "dial")]
    Resolve,
    /// Every checked address failed to connect.
    #[cfg(feature = "dial")]
    Connect,
}

impl Error {
    /// A short, stable name, for logs, metrics and problem documents.
    pub fn kind(self) -> &'static str {
        match self {
            Error::TooLong => "too-long",
            Error::Malformed => "malformed",
            Error::Whitespace => "whitespace",
            Error::Backslash => "backslash",
            Error::Scheme => "scheme",
            Error::Userinfo => "userinfo",
            Error::Fragment => "fragment",
            Error::MissingHost => "missing-host",
            Error::Host(e) => e.as_str(),
            Error::SpecialName => "special-name",
            Error::Address(_) => "address",
            Error::Denied => "denied",
            Error::NoAddresses => "no-addresses",
            Error::Port => "port",
            Error::PortNotAllowed => "port-not-allowed",
            Error::Target => "target",
            Error::PlainHttp => "plain-http",
            Error::Proxy => "proxy",
            #[cfg(feature = "dial")]
            Error::Resolve => "resolve",
            #[cfg(feature = "dial")]
            Error::Connect => "connect",
        }
    }
}

impl From<HostError> for Error {
    fn from(e: HostError) -> Self {
        Error::Host(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLong => write!(f, "the URL is longer than {} bytes", crate::MAX_URL_LEN),
            Error::Malformed => f.write_str("the URL could not be parsed"),
            Error::Whitespace => f.write_str("the URL holds white space or a control character"),
            Error::Backslash => f.write_str("the URL holds a backslash"),
            Error::Scheme => f.write_str("the URL must use https or http"),
            Error::Userinfo => f.write_str("the URL may not hold a user name or password"),
            Error::Fragment => f.write_str("the URL may not hold a fragment"),
            Error::MissingHost => f.write_str("the URL has no host"),
            Error::Host(k) => write!(f, "the host is refused ({})", k.as_str()),
            Error::SpecialName => f.write_str(
                "the host must be a public DNS name: not a single label or a special-use name",
            ),
            Error::Address(c) => write!(f, "the destination address is not public ({c})"),
            Error::Denied => f.write_str("the destination address is denied"),
            Error::NoAddresses => f.write_str("the host resolved to no address"),
            Error::Port => f.write_str("the port is malformed"),
            Error::PortNotAllowed => f.write_str("the port is not allowed"),
            Error::Target => f.write_str("the URL's path or query holds a refused character"),
            Error::PlainHttp => f.write_str("the URL must use https"),
            Error::Proxy => f.write_str("a proxy is configured, which would bypass the policy"),
            #[cfg(feature = "dial")]
            Error::Resolve => f.write_str("the name lookup failed"),
            #[cfg(feature = "dial")]
            Error::Connect => f.write_str("the TCP connection failed"),
        }
    }
}

impl std::error::Error for Error {}

/// Why a list of test destinations or denied addresses did not parse. It
/// names the entry by position, never by content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListError {
    pub(crate) entry: usize,
    pub(crate) reason: &'static str,
}

impl ListError {
    /// The entry's position, from 1; 0 when the list as a whole is refused.
    pub fn entry(&self) -> usize {
        self.entry
    }

    /// Why it was refused.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.entry == 0 {
            f.write_str(self.reason)
        } else {
            write!(f, "entry {}: {}", self.entry, self.reason)
        }
    }
}

impl std::error::Error for ListError {}
