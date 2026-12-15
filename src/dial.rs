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

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::net::{lookup_host, TcpStream};

use crate::{Error, Host, Policy};

/// A name resolver for [`Dialer::with_resolver`].
pub trait Resolver {
    /// Resolves a normalised DNS name to all its addresses, in dial order.
    fn resolve(&self, name: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;
}

/// The system resolver, through [`tokio::net::lookup_host`].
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

    /// Checks `host` (IPv6 bracketed) and `port`, resolves once and tries
    /// the checked addresses in order until one connects.
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, Error> {
        let host = Host::normalise(host)?;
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
        for ip in addresses {
            if let Ok(stream) = TcpStream::connect(SocketAddr::new(ip, port)).await {
                return Ok(stream);
            }
        }
        Err(Error::Connect)
    }
}
