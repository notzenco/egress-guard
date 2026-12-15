//! Server-side request forgery (SSRF) protection: decide whether a request
//! made on someone else's behalf may reach the destination they named, and
//! enforce it where the connection is made.
//!
//! AI agents with a fetch tool, webhooks, link previews, image proxies, feed
//! readers and OAuth discovery all send requests to URLs someone else chose.
//! Without a policy, `https://169.254.169.254/latest/meta-data/` or a name
//! that resolves to `10.0.0.5` reaches your cloud credentials or your
//! internal network.
//!
//! # Two checks
//!
//! ```
//! use egress_guard::{Error, NonPublic, Policy};
//!
//! let policy = Policy::new(); // https only, ports 443 and 8443
//!
//! // 1. When you accept a URL: refuse it early, with a reason you can show.
//! let url = policy.check_url("https://Hooks.Example.com/in?token=x")?;
//! assert_eq!(url.host().to_string(), "hooks.example.com");
//! assert_eq!(
//!     policy.check_url("https://[::ffff:169.254.169.254]/").unwrap_err(),
//!     Error::Address(NonPublic::Translated),
//! );
//!
//! // 2. When you connect: check every address the name resolved to, then
//! //    connect to one of those addresses, never to the name again.
//! let resolved = ["93.184.216.34".parse()?, "10.0.0.5".parse()?];
//! assert_eq!(
//!     policy.check_connect(url.host(), Some(url.port()), &resolved),
//!     Err(Error::Address(NonPublic::Private)),
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The first check alone is not protection: DNS can answer differently at
//! connect time (DNS rebinding). With the `reqwest` feature,
//! [`reqwest::Guarded`] does both, including on every redirect; with the
//! `hyper` feature, [`hyper::GuardedConnector`] does both for every
//! connection a hyper-util client opens; with the `ureq` feature,
//! [`ureq::agent`] does both for a ureq agent. For plain TCP, the `dial`
//! feature gives you [`dial::Dialer`], which checks a host and port and
//! opens a stream to a checked address.
//!
//! # What is refused
//!
//! - Every non-public address class ([`NonPublic`]), including cloud
//!   metadata addresses and IPv6 forms that embed IPv4 (IPv4-mapped, NAT64,
//!   6to4, Teredo), which address checks often miss.
//! - Host spellings URL parsers disagree about: decimal, octal, hexadecimal
//!   and short IPv4 forms, percent-encoding, zone identifiers, trailing
//!   dots, invisible and bidirectional characters, `xn--` labels that do
//!   not round-trip.
//! - Single-label names and special-use suffixes (`.localhost`,
//!   `.internal`, `.local`, `.test`, …).
//! - Ports outside the policy's list, and plain `http` unless allowed.
//!
//! The core crate does no I/O and has no dependencies.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod error;
mod host;
mod ip;
mod lists;
mod policy;
pub mod punycode;

#[cfg(feature = "dial")]
#[cfg_attr(docsrs, doc(cfg(feature = "dial")))]
pub mod dial;

#[cfg(feature = "reqwest")]
#[cfg_attr(docsrs, doc(cfg(feature = "reqwest")))]
pub mod reqwest;

#[cfg(feature = "hyper")]
#[cfg_attr(docsrs, doc(cfg(feature = "hyper")))]
pub mod hyper;

#[cfg(feature = "ureq")]
#[cfg_attr(docsrs, doc(cfg(feature = "ureq")))]
pub mod ureq;

pub use error::{Error, HostError, ListError};
pub use host::{parse_authority, Host, MAX_HOST_LEN, MAX_LABEL_LEN};
pub use ip::{is_public, non_public, NonPublic, METADATA};
pub use lists::{
    AllowedNetworks, DeniedAddresses, TestDestinations, MAX_ALLOWED_NETWORKS, MAX_DENIED_ADDRESSES,
    MAX_TEST_DESTINATIONS,
};
pub use policy::{CheckedUrl, Policy, Scheme, DEFAULT_PORTS, MAX_URL_LEN};
