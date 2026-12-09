//! A [reqwest](https://docs.rs/reqwest) client that enforces a [`Policy`] on the first
//! URL, on every redirect and on every address a name resolves to.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use egress_guard::{reqwest::Guarded, Policy};
//!
//! let client = Guarded::new(Policy::new())?;
//! let response = client.post("https://hooks.example.com/in")?.body("{}").send().await?;
//! # Ok(()) }
//! ```
//!
//! What [`Guarded`] does, and why each part is needed:
//!
//! - It checks the URL before the request is built
//!   ([`Policy::check_destination`]). reqwest does not call the resolver for
//!   an IP literal, so a literal is checked here or not at all.
//! - It installs [`GuardedResolver`], which resolves each name, checks
//!   **every** address ([`Policy::check_connect`]) and hands reqwest only
//!   those addresses, so the connection goes to an address that was checked
//!   (no second lookup for DNS rebinding to answer).
//! - It installs a redirect policy that checks each `Location` the same way
//!   as the first URL.
//! - It turns proxies off: a proxy resolves the name itself, out of the
//!   policy's reach.
//! - It turns off the `Referer` header, which on a redirect would carry the
//!   previous URL (and any token in it) to the next host. reqwest already
//!   drops `Authorization`, `Cookie` and `Proxy-Authorization` when a
//!   redirect changes host.
//!
//! Two reqwest settings bypass the resolver, so do not use them on a
//! builder passed to [`Guarded::from_builder`]: `ClientBuilder::resolve`
//! and `ClientBuilder::resolve_to_addrs`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ::reqwest as rq;

use crate::{Error, Host, Policy, Scheme};

/// Redirects followed before giving up, as reqwest's default policy does.
pub const MAX_REDIRECTS: usize = 10;

/// Checks a URL reqwest parsed: its scheme, host, port and, for an IP
/// literal, its address.
pub fn check_url(policy: &Policy, url: &rq::Url) -> Result<(), Error> {
    let scheme = match url.scheme() {
        "https" => Scheme::Https,
        "http" => Scheme::Http,
        _ => return Err(Error::Scheme),
    };
    let host = Host::parse_canonical(url.host_str().ok_or(Error::MissingHost)?)?;
    let port = url.port_or_known_default().ok_or(Error::Port)?;
    policy.check_destination(scheme, &host, port)
}

/// A reqwest DNS resolver that refuses a name when any address it resolves
/// to fails [`Policy::check_connect`], and otherwise returns exactly the
/// addresses it checked, which are the ones reqwest connects to.
#[derive(Clone)]
pub struct GuardedResolver {
    policy: Arc<Policy>,
    inner: Option<Arc<dyn rq::dns::Resolve>>,
}

impl std::fmt::Debug for GuardedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedResolver")
            .field("policy", &self.policy)
            .field("inner", &self.inner.as_ref().map(|_| "custom"))
            .finish()
    }
}

impl GuardedResolver {
    /// A resolver enforcing `policy`, using the system resolver
    /// (`getaddrinfo`, through `tokio::net::lookup_host`).
    pub fn new(policy: Arc<Policy>) -> Self {
        Self {
            policy,
            inner: None,
        }
    }

    /// A resolver enforcing `policy` on the answers of `inner`, such as a
    /// Hickory resolver or a test double.
    pub fn with_resolver(policy: Arc<Policy>, inner: Arc<dyn rq::dns::Resolve>) -> Self {
        Self {
            policy,
            inner: Some(inner),
        }
    }
}

impl rq::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: rq::dns::Name) -> rq::dns::Resolving {
        let policy = Arc::clone(&self.policy);
        let inner = self.inner.clone();
        Box::pin(async move {
            let host = Host::parse_canonical(name.as_str())?;
            let addrs: Vec<SocketAddr> = match inner {
                Some(inner) => inner.resolve(name).await?.collect(),
                None => tokio::net::lookup_host((host.server_name().as_str(), 0))
                    .await?
                    .collect(),
            };
            let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
            policy.check_connect(&host, None, &ips)?;
            let addrs: rq::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// A redirect policy that checks every redirect target with [`check_url`]
/// and stops after `max` redirects.
pub fn redirect_policy(policy: Arc<Policy>, max: usize) -> rq::redirect::Policy {
    rq::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() > max {
            return attempt.error("too many redirects");
        }
        match check_url(&policy, attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(e) => attempt.error(e),
        }
    })
}

/// A reqwest client that enforces a [`Policy`]. See the module
/// documentation.
#[derive(Debug, Clone)]
pub struct Guarded {
    client: rq::Client,
    policy: Arc<Policy>,
}

impl Guarded {
    /// A client with reqwest's defaults and `policy`.
    pub fn new(policy: Policy) -> Result<Self, rq::Error> {
        Self::from_builder(rq::Client::builder(), policy)
    }

    /// A client from your own builder (timeouts, TLS, headers), with the
    /// resolver, the redirect policy, `referer(false)` and `no_proxy` set
    /// over it, last, so the builder cannot undo them.
    pub fn from_builder(builder: rq::ClientBuilder, policy: Policy) -> Result<Self, rq::Error> {
        let policy = Arc::new(policy);
        let resolver = GuardedResolver::new(Arc::clone(&policy));
        Self::build(builder, policy, resolver)
    }

    /// Like [`Guarded::from_builder`], with the policy enforced on the
    /// answers of your own resolver (Hickory, a caching resolver, a test
    /// double) instead of the system's.
    pub fn with_resolver(
        builder: rq::ClientBuilder,
        policy: Policy,
        resolver: Arc<dyn rq::dns::Resolve>,
    ) -> Result<Self, rq::Error> {
        let policy = Arc::new(policy);
        let resolver = GuardedResolver::with_resolver(Arc::clone(&policy), resolver);
        Self::build(builder, policy, resolver)
    }

    fn build(
        builder: rq::ClientBuilder,
        policy: Arc<Policy>,
        resolver: GuardedResolver,
    ) -> Result<Self, rq::Error> {
        let client = builder
            // An Arc is what both reqwest 0.12 and 0.13 accept here.
            .dns_resolver(Arc::new(resolver))
            .redirect(redirect_policy(Arc::clone(&policy), MAX_REDIRECTS))
            // reqwest's default Referer on a redirect carries the previous
            // URL, which for a webhook often holds a token.
            .referer(false)
            .no_proxy()
            .build()?;
        Ok(Self { client, policy })
    }

    /// The policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Starts a request after checking `url`. A URL reqwest cannot parse is
    /// [`Error::Malformed`].
    pub fn request(&self, method: rq::Method, url: &str) -> Result<rq::RequestBuilder, Error> {
        let url = rq::Url::parse(url).map_err(|_| Error::Malformed)?;
        self.request_url(method, url)
    }

    /// Starts a request to an already parsed URL after checking it.
    pub fn request_url(
        &self,
        method: rq::Method,
        url: rq::Url,
    ) -> Result<rq::RequestBuilder, Error> {
        check_url(&self.policy, &url)?;
        Ok(self.client.request(method, url))
    }

    /// `GET url`, checked.
    pub fn get(&self, url: &str) -> Result<rq::RequestBuilder, Error> {
        self.request(rq::Method::GET, url)
    }

    /// `POST url`, checked.
    pub fn post(&self, url: &str) -> Result<rq::RequestBuilder, Error> {
        self.request(rq::Method::POST, url)
    }

    /// Sends a request built elsewhere after checking its URL.
    pub async fn execute(&self, request: rq::Request) -> Result<rq::Response, ExecuteError> {
        check_url(&self.policy, request.url()).map_err(ExecuteError::Refused)?;
        self.client
            .execute(request)
            .await
            .map_err(ExecuteError::Request)
    }

    /// The underlying client. Requests made with it directly skip the check
    /// of the first URL (redirects and resolved names are still checked), so
    /// an IP literal would go through: prefer [`Guarded::request`].
    pub fn inner(&self) -> &rq::Client {
        &self.client
    }
}

/// Why [`Guarded::execute`] failed.
#[derive(Debug)]
pub enum ExecuteError {
    /// The policy refused the URL.
    Refused(Error),
    /// reqwest failed; a refusal of a redirect or a resolved address is its
    /// source.
    Request(rq::Error),
}

impl std::fmt::Display for ExecuteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecuteError::Refused(e) => e.fmt(f),
            ExecuteError::Request(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ExecuteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ExecuteError::Refused(e) => Some(e),
            ExecuteError::Request(e) => Some(e),
        }
    }
}

/// The policy refusal inside a reqwest error, if that is what failed: a
/// redirect target or a resolved address the policy refused.
pub fn refusal(error: &rq::Error) -> Option<Error> {
    let mut source = std::error::Error::source(error);
    while let Some(e) = source {
        if let Some(refused) = e.downcast_ref::<Error>() {
            return Some(*refused);
        }
        source = e.source();
    }
    None
}
