#![cfg(feature = "hyper")]

use std::future::{ready, Ready};
use std::net::SocketAddr;
use std::task::{Context, Poll};

use bytes::Bytes;
use egress_guard::hyper::GuardedConnector;
use egress_guard::{Error, NonPublic, Policy};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower_service::Service;

/// A loopback HTTP server that answers every request with "ok".
async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await;
        }
    });
    port
}

/// A resolver answering from a fixed table.
#[derive(Clone)]
struct FakeDns(Vec<(&'static str, Vec<&'static str>)>);

impl Service<Name> for FakeDns {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let addrs: Vec<SocketAddr> = self
            .0
            .iter()
            .find(|(n, _)| *n == name.as_str())
            .map(|(_, ips)| {
                ips.iter()
                    .map(|ip| (ip.parse::<std::net::IpAddr>().expect("ip"), 0).into())
                    .collect()
            })
            .unwrap_or_default();
        ready(Ok(addrs.into_iter()))
    }
}

/// The policy refusal behind a connector error, if that is what failed.
fn refusal(error: &(dyn std::error::Error + 'static)) -> Option<Error> {
    let mut current = Some(error);
    while let Some(e) = current {
        if let Some(refused) = e.downcast_ref::<Error>() {
            return Some(*refused);
        }
        current = e.source();
    }
    None
}

async fn connect<R>(connector: &mut GuardedConnector<R>, uri: &str) -> Result<(), Error>
where
    GuardedConnector<R>: Service<
        http::Uri,
        Error = Box<dyn std::error::Error + Send + Sync>,
        Response = hyper_util::rt::TokioIo<tokio::net::TcpStream>,
    >,
{
    match connector.call(uri.parse().expect("uri")).await {
        Ok(_) => Ok(()),
        Err(e) => Err(refusal(e.as_ref()).unwrap_or_else(|| panic!("{uri}: not a refusal: {e}"))),
    }
}

#[tokio::test]
async fn literals_and_resolved_names_are_checked_with_the_real_port() {
    let port = serve().await;
    let dns = FakeDns(vec![
        ("rebind.example.com", vec!["127.0.0.1"]),
        ("mixed.example.com", vec!["93.184.216.34", "10.0.0.1"]),
        ("metadata.platformequinix.com", vec!["93.184.216.34"]),
        ("sink.test", vec!["127.0.0.1"]),
    ]);
    let policy =
        Policy::new().test_destinations(format!("sink.test:{port}").parse().expect("tests"));
    let mut connector = GuardedConnector::with_resolver(policy, dns);

    let unlisted_port = format!("http://sink.test:{}/", port + 1);
    for (uri, expected) in [
        ("https://127.0.0.1/", Error::Address(NonPublic::Loopback)),
        (
            "https://[::ffff:169.254.169.254]/",
            Error::Address(NonPublic::Translated),
        ),
        (
            "https://169.254.169.254/",
            Error::Address(NonPublic::Metadata),
        ),
        (
            "https://rebind.example.com/",
            Error::Address(NonPublic::Loopback),
        ),
        (
            "https://mixed.example.com/",
            Error::Address(NonPublic::Private),
        ),
        ("https://metadata.platformequinix.com/", Error::SpecialName),
        ("https://unknown.example.com/", Error::NoAddresses),
        ("http://example.com/", Error::PlainHttp),
        ("https://example.com:22/", Error::PortNotAllowed),
        // Listed with one port only: the connector sees the real port.
        (unlisted_port.as_str(), Error::PlainHttp),
    ] {
        assert_eq!(connect(&mut connector, uri).await, Err(expected), "{uri}");
    }

    // The listed destination connects, to the address the resolver gave
    // (sink.test exists nowhere else), whatever the case of the host.
    for uri in [
        format!("http://sink.test:{port}/"),
        format!("http://SINK.Test:{port}/"),
    ] {
        assert_eq!(connect(&mut connector, &uri).await, Ok(()), "{uri}");
    }
}

#[tokio::test]
async fn a_hyper_client_requests_through_the_connector() {
    let port = serve().await;
    let dns = FakeDns(vec![("sink.test", vec!["127.0.0.1"])]);
    let policy =
        Policy::new().test_destinations(format!("sink.test:{port}").parse().expect("tests"));
    let client = Client::builder(TokioExecutor::new())
        .build::<_, Empty<Bytes>>(GuardedConnector::with_resolver(policy, dns));

    let response = client
        .get(format!("http://sink.test:{port}/").parse().expect("uri"))
        .await
        .expect("listed destination");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(&body[..], b"ok");

    let error = client
        .get(format!("http://127.0.0.1:{port}/").parse().expect("uri"))
        .await
        .expect_err("unlisted loopback literal");
    assert_eq!(refusal(&error), Some(Error::PlainHttp));
}

#[tokio::test]
async fn allowed_networks_reach_a_local_service_by_name_but_not_metadata() {
    let port = serve().await;
    let dns = FakeDns(vec![
        // A self-hosted service on the LAN, as an embedder would be.
        ("embedder.internal", vec!["127.0.0.1"]),
        ("imds.internal", vec!["fd00:ec2::254"]),
        ("metadata.google.internal", vec!["127.0.0.1"]),
    ]);
    let policy = Policy::new()
        .allow_http(true)
        .any_port()
        .allow_networks("127.0.0.0/8,fc00::/7".parse().expect("allowed"));
    let mut connector = GuardedConnector::with_resolver(policy, dns);

    let embedder = format!("http://embedder.internal:{port}/");
    assert_eq!(connect(&mut connector, &embedder).await, Ok(()));
    let literal = format!("http://127.0.0.1:{port}/");
    assert_eq!(connect(&mut connector, &literal).await, Ok(()));
    for (uri, expected) in [
        ("http://imds.internal/", Error::Address(NonPublic::Metadata)),
        ("http://metadata.google.internal/", Error::SpecialName),
        ("http://10.0.0.1/", Error::Address(NonPublic::Private)),
    ] {
        assert_eq!(connect(&mut connector, uri).await, Err(expected), "{uri}");
    }
}
