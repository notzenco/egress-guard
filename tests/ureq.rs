#![cfg(feature = "ureq")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};

use egress_guard::ureq::{agent, agent_with_config, refusal, GuardedResolver};
use egress_guard::{Error, NonPublic, Policy};
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// A loopback HTTP server that answers every request with `response(port)`.
fn serve(response: impl Fn(u16) -> String + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response(port).as_bytes());
        }
    });
    port
}

fn ok(_: u16) -> String {
    "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".into()
}

fn redirect(to: String) -> impl Fn(u16) -> String {
    move |_| {
        format!(
            "HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
    }
}

/// A resolver answering from a fixed table, with the URI's port.
#[derive(Debug)]
struct FakeDns(Vec<(&'static str, Vec<&'static str>)>);

impl Resolver for FakeDns {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri
            .host()
            .unwrap_or_default()
            .trim_matches(|c| c == '[' || c == ']');
        let port = uri.port_u16().unwrap_or(80);
        let mut out = self.empty();
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            out.push(SocketAddr::new(ip, port));
        } else if let Some((_, ips)) = self.0.iter().find(|(n, _)| n.eq_ignore_ascii_case(host)) {
            for ip in ips {
                out.push(SocketAddr::new(ip.parse().expect("ip"), port));
            }
        }
        if out.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(out)
    }
}

fn fake_agent(policy: Policy, dns: FakeDns) -> ureq::Agent {
    let config = ureq::Agent::config_builder().proxy(None).build();
    ureq::Agent::with_parts(
        config,
        DefaultConnector::new(),
        GuardedResolver::with_resolver(policy, dns),
    )
}

fn get(agent: &ureq::Agent, url: &str) -> Result<String, Option<Error>> {
    match agent.get(url).call() {
        Ok(mut response) => Ok(response.body_mut().read_to_string().expect("body")),
        Err(e) => Err(refusal(&e)),
    }
}

#[test]
fn literals_and_resolved_names_are_checked_with_the_real_port() {
    let port = serve(ok);
    let dns = FakeDns(vec![
        ("rebind.example.com", vec!["127.0.0.1"]),
        ("mixed.example.com", vec!["93.184.216.34", "10.0.0.1"]),
        ("metadata.platformequinix.com", vec!["93.184.216.34"]),
        ("sink.test", vec!["127.0.0.1"]),
    ]);
    let policy = Policy::new()
        .allow_http(true)
        .test_destinations(format!("sink.test:{port}").parse().expect("tests"));
    let agent = fake_agent(policy, dns);

    let unlisted_port = format!("http://sink.test:{}/", port + 1);
    for (url, expected) in [
        ("http://127.0.0.1/", Error::Address(NonPublic::Loopback)),
        (
            "http://[::ffff:169.254.169.254]/",
            Error::Address(NonPublic::Translated),
        ),
        (
            "http://169.254.169.254/",
            Error::Address(NonPublic::Metadata),
        ),
        (
            "http://rebind.example.com/",
            Error::Address(NonPublic::Loopback),
        ),
        (
            "http://mixed.example.com/",
            Error::Address(NonPublic::Private),
        ),
        ("http://metadata.platformequinix.com/", Error::SpecialName),
        ("http://example.com:22/", Error::PortNotAllowed),
        // Listed with one port only: the resolver sees the real port.
        (unlisted_port.as_str(), Error::SpecialName),
    ] {
        assert_eq!(get(&agent, url), Err(Some(expected)), "{url}");
    }

    // The listed destination works, at the address the resolver gave
    // (sink.test exists nowhere else), whatever the host's case.
    for url in [
        format!("http://sink.test:{port}/"),
        format!("http://SINK.Test:{port}/"),
    ] {
        assert_eq!(get(&agent, &url), Ok("ok".to_owned()), "{url}");
    }
}

#[test]
fn redirects_are_checked_like_the_first_request() {
    let target = serve(ok);
    let unlisted = serve(ok);
    let to_target = serve(redirect(format!("http://127.0.0.1:{target}/")));
    let to_unlisted = serve(redirect(format!("http://127.0.0.1:{unlisted}/")));
    let tests = format!("127.0.0.1:{target},127.0.0.1:{to_target},127.0.0.1:{to_unlisted}");
    let agent = agent(Policy::new().test_destinations(tests.parse().expect("tests")));

    assert_eq!(
        get(&agent, &format!("http://127.0.0.1:{to_target}/")),
        Ok("ok".to_owned())
    );
    assert_eq!(
        get(&agent, &format!("http://127.0.0.1:{to_unlisted}/")),
        Err(Some(Error::PlainHttp))
    );
}

#[test]
fn a_configured_proxy_fails_closed() {
    let port = serve(ok);
    let config = ureq::Agent::config_builder()
        .proxy(Some(
            ureq::Proxy::new(&format!("http://127.0.0.1:{port}")).expect("proxy"),
        ))
        .build();
    let policy =
        Policy::new().test_destinations(format!("127.0.0.1:{port}").parse().expect("tests"));
    let agent = agent_with_config(config, policy);
    assert_eq!(get(&agent, "http://example.com/"), Err(Some(Error::Proxy)));
}
