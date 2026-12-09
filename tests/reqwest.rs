#![cfg(feature = "reqwest")]

use egress_guard::reqwest::{refusal, Guarded};
use egress_guard::{Error, NonPublic, Policy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A loopback HTTP server that answers every request with `response`.
async fn serve(response: impl Fn(u16) -> String + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let mut read = 0;
            while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut buf[read..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read += n,
                }
            }
            let _ = socket.write_all(response(port).as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    port
}

fn ok() -> String {
    "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".into()
}

fn redirect(to: String) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    )
}

#[tokio::test]
async fn literal_urls_are_refused_before_any_request() {
    let client = Guarded::new(Policy::new()).expect("client");
    for (url, expected) in [
        ("http://example.com/", Error::PlainHttp),
        ("https://127.0.0.1/", Error::Address(NonPublic::Loopback)),
        // The URL parser turns these into 127.0.0.1 and ::ffff:7f00:1.
        ("https://2130706433/", Error::Address(NonPublic::Loopback)),
        ("https://0x7f.1/", Error::Address(NonPublic::Loopback)),
        (
            "https://[::ffff:127.0.0.1]/",
            Error::Address(NonPublic::Translated),
        ),
        (
            "https://169.254.169.254/",
            Error::Address(NonPublic::Metadata),
        ),
        ("https://localhost/", Error::SpecialName),
        ("https://example.com:22/", Error::PortNotAllowed),
        ("ftp://example.com/", Error::Scheme),
        ("not a url", Error::Malformed),
    ] {
        assert_eq!(client.get(url).map(|_| ()).unwrap_err(), expected, "{url}");
    }
}

#[tokio::test]
async fn redirects_are_checked_like_the_first_url() {
    let target = serve(|_| ok()).await;
    let unlisted = serve(|_| ok()).await;
    let to_target = serve(move |_| redirect(format!("http://127.0.0.1:{target}/"))).await;
    let to_unlisted = serve(move |_| redirect(format!("http://127.0.0.1:{unlisted}/"))).await;
    let to_mapped = serve(move |_| redirect(format!("http://[::ffff:127.0.0.1]:{target}/"))).await;
    let tests = format!(
        "127.0.0.1:{target},127.0.0.1:{to_target},127.0.0.1:{to_unlisted},127.0.0.1:{to_mapped}"
    );
    let client = Guarded::new(Policy::new().test_destinations(tests.parse().expect("tests")))
        .expect("client");

    let response = client
        .get(&format!("http://127.0.0.1:{to_target}/"))
        .expect("listed")
        .send()
        .await
        .expect("followed to a listed destination");
    assert_eq!(response.text().await.expect("body"), "ok");

    let error = client
        .get(&format!("http://127.0.0.1:{to_unlisted}/"))
        .expect("listed")
        .send()
        .await
        .expect_err("redirect to an unlisted private address");
    assert_eq!(refusal(&error), Some(Error::PlainHttp));

    let error = client
        .get(&format!("http://127.0.0.1:{to_mapped}/"))
        .expect("listed")
        .send()
        .await
        .expect_err("redirect to an IPv4-mapped address");
    assert_eq!(refusal(&error), Some(Error::PlainHttp));
}

#[tokio::test]
async fn names_go_through_the_checking_resolver() {
    let port = serve(|_| ok()).await;

    // A listed name resolves, and its loopback address is allowed for it.
    let listed =
        Policy::new().test_destinations(format!("localhost:{port}").parse().expect("tests"));
    let client = Guarded::new(listed).expect("client");
    let response = client
        .get(&format!("http://localhost:{port}/"))
        .expect("listed")
        .send()
        .await
        .expect("listed name");
    assert_eq!(response.text().await.expect("body"), "ok");

    // The inner client skips the first URL's check; the resolver still
    // refuses the name.
    let client = Guarded::new(Policy::new().allow_http(true).any_port()).expect("client");
    let error = client
        .inner()
        .get(format!("http://localhost:{port}/"))
        .send()
        .await
        .expect_err("resolver refusal");
    assert_eq!(refusal(&error), Some(Error::SpecialName));
}

/// A resolver that answers every name from a fixed table, and records what
/// it was asked.
struct FakeDns {
    answers: Vec<(&'static str, Vec<std::net::IpAddr>)>,
}

impl reqwest::dns::Resolve for FakeDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let addrs: Vec<std::net::SocketAddr> = self
            .answers
            .iter()
            .find(|(n, _)| *n == name.as_str())
            .map(|(_, ips)| ips.iter().map(|ip| (*ip, 0).into()).collect())
            .unwrap_or_default();
        Box::pin(async move {
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

fn fake(answers: Vec<(&'static str, Vec<&str>)>) -> std::sync::Arc<FakeDns> {
    std::sync::Arc::new(FakeDns {
        answers: answers
            .into_iter()
            .map(|(n, ips)| (n, ips.iter().map(|ip| ip.parse().expect("ip")).collect()))
            .collect(),
    })
}

#[tokio::test]
async fn every_answer_is_checked_and_only_checked_answers_are_dialled() {
    let port = serve(|_| ok()).await;
    let dns = fake(vec![
        // A public name that answers with a private address (DNS rebinding).
        ("rebind.example.com", vec!["127.0.0.1"]),
        // One public and one private answer: refused whichever would be used.
        ("mixed.example.com", vec!["93.184.216.34", "10.0.0.1"]),
        ("mapped.example.com", vec!["::ffff:127.0.0.1"]),
        ("empty.example.com", vec![]),
        // A listed test name, which only the fake resolver knows.
        ("sink.test", vec!["127.0.0.1"]),
    ]);
    let policy = Policy::new()
        .any_port()
        .allow_http(true)
        .test_destinations(format!("sink.test:{port}").parse().expect("tests"));
    let client = Guarded::with_resolver(reqwest::Client::builder(), policy, dns).expect("client");

    for (url, expected) in [
        (
            "http://rebind.example.com/",
            Error::Address(NonPublic::Loopback),
        ),
        (
            "http://mixed.example.com/",
            Error::Address(NonPublic::Private),
        ),
        (
            "http://mapped.example.com/",
            Error::Address(NonPublic::Translated),
        ),
        ("http://empty.example.com/", Error::NoAddresses),
    ] {
        let error = client
            .get(url)
            .expect("a public name passes the URL check")
            .send()
            .await
            .expect_err(url);
        assert_eq!(refusal(&error), Some(expected), "{url}");
    }

    // The connection goes to the address the resolver answered and the
    // policy checked: sink.test exists nowhere else.
    let response = client
        .get(&format!("http://sink.test:{port}/"))
        .expect("listed")
        .send()
        .await
        .expect("dialled the checked address");
    assert_eq!(response.text().await.expect("body"), "ok");
}

#[tokio::test]
async fn redirects_do_not_leak_the_previous_url_in_referer() {
    // Answers with the Referer header it received, or "none".
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let echo = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let referer = request
                .lines()
                .find_map(|l| l.strip_prefix("referer: "))
                .unwrap_or("none")
                .to_owned();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{referer}",
                referer.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    let hop = serve(move |_| redirect(format!("http://127.0.0.1:{echo}/"))).await;
    let tests = format!("127.0.0.1:{echo},127.0.0.1:{hop}");
    let client = Guarded::new(Policy::new().test_destinations(tests.parse().expect("tests")))
        .expect("client");
    let response = client
        .get(&format!("http://127.0.0.1:{hop}/hook?token=secret"))
        .expect("listed")
        .send()
        .await
        .expect("followed");
    assert_eq!(response.text().await.expect("body"), "none");
}

#[tokio::test]
async fn names_that_look_public_are_refused_at_the_resolver() {
    let dns = fake(vec![
        // Equinix Metal's metadata service answers on a public address and
        // trusts the caller's source address.
        ("metadata.platformequinix.com", vec!["93.184.216.34"]),
        ("127.0.0.1.nip.io", vec!["127.0.0.1"]),
        ("169.254.169.254.nip.io", vec!["169.254.169.254"]),
    ]);
    let client =
        Guarded::with_resolver(reqwest::Client::builder(), Policy::new(), dns).expect("client");
    for (url, expected) in [
        // inner() skips the first URL's check, so only the resolver decides.
        // Plain http: the tests build reqwest without TLS, and the resolver
        // does not look at the scheme.
        (
            "http://metadata.platformequinix.com/metadata",
            Error::SpecialName,
        ),
        (
            "http://127.0.0.1.nip.io/",
            Error::Address(NonPublic::Loopback),
        ),
        (
            "http://169.254.169.254.nip.io/",
            Error::Address(NonPublic::Metadata),
        ),
    ] {
        let error = client.inner().get(url).send().await.expect_err(url);
        assert_eq!(refusal(&error), Some(expected), "{url}");
    }
}
