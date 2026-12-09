//! A [hyper-util](https://docs.rs/hyper-util) connector that enforces a
//! [`Policy`] on every connection it opens.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use egress_guard::{hyper::GuardedConnector, Policy};
//! use hyper_util::client::legacy::Client;
//! use hyper_util::rt::TokioExecutor;
//! # type Body = http_body_util::Empty<bytes::Bytes>;
//!
//! let connector = GuardedConnector::new(Policy::new().allow_http(true));
//! let client = Client::builder(TokioExecutor::new()).build::<_, Body>(connector);
//! let response = client.get("http://example.com/".parse()?).await?;
//! # Ok(()) }
//! ```
//!
//! For each connection, the connector:
//!
//! 1. checks the URI's scheme, host and port ([`Policy::check_destination`]),
//!    IP literals included;
//! 2. resolves a name itself and checks **every** address with the real
//!    port ([`Policy::check_connect`]);
//! 3. opens TCP to one of those checked addresses, never to the name.
//!
//! Every request goes through it, redirects you follow yourself included,
//! so there is no first-URL check to forget. TLS layers that wrap a
//! connector (such as `hyper-rustls`'s `HttpsConnector`) still verify the
//! certificate against the original hostname: only the TCP destination is
//! pinned.
//!
//! The client hyper-util builds has no proxy support, so nothing resolves
//! names behind the policy's back.

use std::future::{poll_fn, Future};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::Uri;
use hyper_util::client::legacy::connect::dns::{GaiResolver, Name};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tower_service::Service;

use crate::{Error, Host, Policy, Scheme};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Checks a URI hyper is about to connect to, before any lookup: its scheme,
/// host and port. Returns the canonical host and the port.
pub fn check_uri(policy: &Policy, uri: &Uri) -> Result<(Host, u16), Error> {
    let scheme = match uri.scheme_str() {
        Some("https") => Scheme::Https,
        Some("http") => Scheme::Http,
        _ => return Err(Error::Scheme),
    };
    // http::Uri keeps the host's case; DNS names are case-insensitive.
    let host = uri.host().ok_or(Error::MissingHost)?.to_ascii_lowercase();
    let host = Host::parse_canonical(&host)?;
    let port = uri.port_u16().unwrap_or_else(|| scheme.default_port());
    policy.check_destination(scheme, &host, port)?;
    Ok((host, port))
}

/// A hyper-util connector that enforces a [`Policy`]. See the module
/// documentation.
///
/// `R` is the resolver: the system's ([`GaiResolver`]) by default, or any
/// `Service<Name>` that answers with socket addresses, such as a Hickory
/// resolver or a test double.
#[derive(Debug, Clone)]
pub struct GuardedConnector<R = GaiResolver> {
    policy: Arc<Policy>,
    resolver: R,
    http: HttpConnector,
}

impl GuardedConnector {
    /// A connector enforcing `policy`, with the system resolver.
    pub fn new(policy: Policy) -> Self {
        Self::with_resolver(policy, GaiResolver::new())
    }
}

impl<R> GuardedConnector<R> {
    /// A connector enforcing `policy` on the answers of `resolver`.
    pub fn with_resolver(policy: Policy, resolver: R) -> Self {
        let mut http = HttpConnector::new();
        // The scheme is checked by the policy; TLS, if any, wraps this
        // connector, so `https` URIs must reach it.
        http.enforce_http(false);
        Self {
            policy: Arc::new(policy),
            resolver,
            http,
        }
    }

    /// The TCP connector that opens the checked addresses, for its
    /// settings (connect timeout, keep-alive, `TCP_NODELAY`, local
    /// address). Its own resolver is never used.
    pub fn http_mut(&mut self) -> &mut HttpConnector {
        &mut self.http
    }

    /// The policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

impl<R> Service<Uri> for GuardedConnector<R>
where
    R: Service<Name> + Clone + Send + 'static,
    R::Response: Iterator<Item = SocketAddr>,
    R::Error: Into<BoxError>,
    R::Future: Send,
{
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        // Readiness of the resolver and the TCP connector is awaited per
        // call, on clones.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let policy = Arc::clone(&self.policy);
        let mut resolver = self.resolver.clone();
        let mut http = self.http.clone();
        Box::pin(async move {
            let (host, port) = check_uri(&policy, &uri)?;
            let addresses: Vec<IpAddr> = match host.ip() {
                Some(ip) => vec![ip],
                None => {
                    let name =
                        Name::from_str(&host.server_name()).map_err(|_| Error::MissingHost)?;
                    poll_fn(|cx| resolver.poll_ready(cx))
                        .await
                        .map_err(Into::into)?;
                    resolver
                        .call(name)
                        .await
                        .map_err(Into::into)?
                        .map(|a| a.ip())
                        .collect()
                }
            };
            policy.check_connect(&host, Some(port), &addresses)?;
            let mut last: Option<BoxError> = None;
            for ip in addresses {
                let authority = match ip {
                    IpAddr::V4(a) => format!("{a}:{port}"),
                    IpAddr::V6(a) => format!("[{a}]:{port}"),
                };
                let target = Uri::from_str(&format!("http://{authority}/"))?;
                poll_fn(|cx| http.poll_ready(cx)).await?;
                match http.call(target).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last = Some(e.into()),
                }
            }
            Err(last.unwrap_or_else(|| Error::NoAddresses.into()))
        })
    }
}
