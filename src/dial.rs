//! A TCP dialer that enforces a [`Policy`] on every connection it opens.
//!
//! ```no_run
//! # async fn run() -> Result<(), egress_guard::Error> {
//! use egress_guard::{dial::Dialer, Policy};
//!
//! let dialer = Dialer::new(Policy::new().ports([587]));
//! let stream = dialer.connect("mail.example.com", 587).await?;
//! # Ok(()) }
//! ```
//!
//! The dialer checks the host and port before any lookup
//! ([`Policy::check_host_port`]), then checks **every** address with that
//! port ([`Policy::check_connect`]). It opens TCP to one of those addresses,
//! never to the name. IP literals need no lookup.
//!
//! The stream is plain TCP. If you wrap it in TLS, verify the certificate
//! against the original hostname. The dialer does not use proxies.
//!
//! An IPv6 literal may be written with or without brackets (`::1` or
//! `[::1]`). The port is a separate argument, so the two spellings are the
//! same address. Name lookup runs on Tokio's blocking pool, off the async
//! worker. Wrap [`Dialer::connect`] in a timeout: addresses are tried one
//! at a time, and a destination that drops packets otherwise waits for the
//! operating system's connect timeout.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::net::{lookup_host, TcpStream};

use crate::{Error, Host, HostError, Policy};

/// A name resolver for [`Dialer::with_resolver`].
pub trait Resolver {
    /// Resolves a normalised DNS name to all its addresses, in dial order.
    ///
    /// Return every address. The dialer refuses the name if any of them is
    /// not allowed.
    fn resolve(&self, name: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;
}

/// The system resolver, through [`tokio::net::lookup_host`].
///
/// Lookup of a name runs on Tokio's blocking pool.
#[derive(Debug, Clone, Copy)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    async fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        Ok(lookup_host((name, 0)).await?.map(|a| a.ip()).collect())
    }
}

/// Opens TCP connections to destinations a [`Policy`] allows.
#[derive(Debug, Clone)]
pub struct Dialer<R = SystemResolver> {
    policy: Policy,
    resolver: R,
}

impl Dialer {
    /// A dialer enforcing `policy`, with the system resolver.
    pub fn new(policy: Policy) -> Self {
        Self::with_resolver(policy, SystemResolver)
    }
}

impl<R: Resolver> Dialer<R> {
    /// A dialer enforcing `policy` on the answers of `resolver`.
    pub fn with_resolver(policy: Policy, resolver: R) -> Self {
        Self { policy, resolver }
    }

    /// Checks `host` and `port`, resolves a name once, and tries the checked
    /// addresses in order until one connects.
    ///
    /// An IPv6 literal may be bracketed (`[2001:db8::1]`) or not
    /// (`2001:db8::1`). If no address connects, the error is
    /// [`Error::Connect`] with the kind of the last failure.
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, Error> {
        let host = destination_host(host)?;
        self.policy.check_host_port(&host, port)?;
        let addresses = match &host {
            Host::Name(name) => self
                .resolver
                .resolve(name)
                .await
                .map_err(|_| Error::Resolve)?,
            Host::V4(ip) => vec![IpAddr::V4(*ip)],
            Host::V6(ip) => vec![IpAddr::V6(*ip)],
        };
        self.policy.check_connect(&host, Some(port), &addresses)?;
        // check_connect refuses an empty answer, so an attempt replaces this.
        let mut last = io::ErrorKind::Other;
        for ip in addresses {
            match TcpStream::connect(SocketAddr::new(ip, port)).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error.kind(),
            }
        }
        Err(Error::Connect(last))
    }
}

/// The host a dialer was asked for. [`Host::normalise`] refuses an
/// unbracketed IPv6 literal, because a URL cannot tell it from a port.
/// The port here is separate, so that spelling is the address it names.
/// Bracketing it keeps a single IPv6 parser for URLs and the dialer.
fn destination_host(text: &str) -> Result<Host, Error> {
    match Host::normalise(text) {
        Err(Error::Host(HostError::Ipv6)) if !text.starts_with('[') => {
            Host::normalise(&format!("[{text}]"))
        }
        result => result,
    }
}
