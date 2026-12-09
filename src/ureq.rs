//! A [ureq](https://docs.rs/ureq) resolver that enforces a [`Policy`] on
//! every connection a ureq agent opens.
//!
//! ```no_run
//! # fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use egress_guard::{ureq::agent, Policy};
//!
//! let agent = agent(Policy::new());
//! let body = agent.get("https://hooks.example.com/status").call()?.body_mut().read_to_string()?;
//! # Ok(()) }
//! ```
//!
//! ureq hands its resolver the whole URI for every connection, the first
//! request and each redirect alike, IP literals included. [`GuardedResolver`]
//! checks the scheme, host and port ([`Policy::check_destination`]),
//! resolves, checks **every** address with the real port
//! ([`Policy::check_connect`]), and returns only those addresses, which are
//! the ones ureq connects to.
//!
//! **Proxies.** ureq reads `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` by
//! default, and with a proxy it lets the proxy resolve the destination,
//! out of the policy's reach. [`agent`] turns proxies off; with a config of
//! your own that has a proxy, [`GuardedResolver`] refuses to resolve the
//! proxy itself ([`Error::Proxy`]), so requests fail rather than go around
//! the policy.

use std::net::IpAddr;
use std::sync::Arc;

use ::ureq as uq;
use uq::config::Config;
use uq::http::Uri;
use uq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use uq::unversioned::transport::{DefaultConnector, NextTimeout};

use crate::{Error, Policy};

fn refused(e: Error) -> uq::Error {
    uq::Error::Other(Box::new(e))
}

/// A ureq resolver that enforces a [`Policy`]. See the module
/// documentation.
#[derive(Debug)]
pub struct GuardedResolver<R = DefaultResolver> {
    policy: Arc<Policy>,
    inner: R,
}

impl GuardedResolver {
    /// A resolver enforcing `policy`, with ureq's default resolver.
    pub fn new(policy: Policy) -> Self {
        Self::with_resolver(policy, DefaultResolver::default())
    }
}

impl<R> GuardedResolver<R> {
    /// A resolver enforcing `policy` on the answers of `inner`.
    pub fn with_resolver(policy: Policy, inner: R) -> Self {
        Self {
            policy: Arc::new(policy),
            inner,
        }
    }

    /// The policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

impl<R: Resolver> Resolver for GuardedResolver<R> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, uq::Error> {
        // With a proxy, ureq asks this resolver only for the proxy's
        // address and lets the proxy resolve the destination.
        if config.proxy().is_some() {
            return Err(refused(Error::Proxy));
        }
        let (host, port) = self
            .policy
            .check_uri_parts(uri.scheme_str(), uri.host(), uri.port_u16())
            .map_err(refused)?;
        let addrs = self.inner.resolve(uri, config, timeout)?;
        let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
        self.policy
            .check_connect(&host, Some(port), &ips)
            .map_err(refused)?;
        Ok(addrs)
    }
}

/// An agent with ureq's defaults, proxies off, and `policy` enforced.
pub fn agent(policy: Policy) -> uq::Agent {
    let config = uq::Agent::config_builder().proxy(None).build();
    agent_with_config(config, policy)
}

/// An agent with your own config (timeouts, TLS, redirects) and `policy`
/// enforced. A config with a proxy makes every request fail with
/// [`Error::Proxy`].
pub fn agent_with_config(config: Config, policy: Policy) -> uq::Agent {
    uq::Agent::with_parts(
        config,
        DefaultConnector::new(),
        GuardedResolver::new(policy),
    )
}

/// The policy refusal inside a ureq error, if that is what failed.
pub fn refusal(error: &uq::Error) -> Option<Error> {
    match error {
        uq::Error::Other(inner) => inner.downcast_ref::<Error>().copied(),
        _ => None,
    }
}
