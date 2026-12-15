#![cfg(feature = "dial")]

use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};

use egress_guard::dial::{Dialer, Resolver};
use egress_guard::{Error, NonPublic, Policy};

fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    (listener, addr)
}

struct FakeDns;

impl Resolver for FakeDns {
    async fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let ips = match name {
            "rebind.example.com" | "sink.test" | "mail.internal" => vec!["127.0.0.1"],
            "mixed.example.com" => vec!["1.1.1.1", "10.0.0.1"],
            "local-first.example.com" => vec!["127.0.0.1", "10.0.0.1"],
            "imds.internal" => vec!["fd00:ec2::254"],
            "denied.example.com" => vec!["93.184.216.34"],
            "empty.example.com" => vec![],
            "broken.example.com" => {
                return Err(io::Error::new(io::ErrorKind::Other, name.to_owned()))
            }
            _ => panic!("unexpected lookup: {name}"),
        };
        Ok(ips.into_iter().map(|ip| ip.parse().expect("ip")).collect())
    }
}

#[tokio::test]
async fn the_whole_answer_must_pass_before_the_first_dial() {
    let (listener, addr) = listen();
    let policy = Policy::new()
        .ports([addr.port()])
        .denied_addresses("93.184.216.34".parse().expect("denied"));
    let dialer = Dialer::with_resolver(policy.clone(), FakeDns);
    for (name, expected) in [
        ("rebind.example.com", Error::Address(NonPublic::Loopback)),
        ("mixed.example.com", Error::Address(NonPublic::Private)),
        ("empty.example.com", Error::NoAddresses),
        ("denied.example.com", Error::Denied),
    ] {
        assert_eq!(
            dialer.connect(name, addr.port()).await.unwrap_err(),
            expected
        );
    }
    // Even a reachable first answer must wait for the rest to pass.
    let policy = policy.allow_networks("127.0.0.0/8".parse().expect("allowed"));
    let dialer = Dialer::with_resolver(policy, FakeDns);
    assert_eq!(
        dialer
            .connect("local-first.example.com", addr.port())
            .await
            .unwrap_err(),
        Error::Address(NonPublic::Private)
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn refused_hosts_and_ports_never_reach_the_resolver() {
    let policy = Policy::new().denied_addresses("93.184.216.34".parse().expect("denied"));
    let dialer = Dialer::with_resolver(policy, FakeDns);
    for (host, port, kind) in [
        ("2130706433", 443, "ip-encoding"),
        ("0177.0.0.1", 443, "ip-encoding"),
        ("0x7f.0.0.1", 443, "ip-encoding"),
        ("127.1", 443, "ip-encoding"),
        ("[fe80::1%eth0]", 443, "zone-id"),
        ("fe80::1%eth0", 443, "percent"),
        ("example.com.", 443, "trailing-dot"),
        ("localhost", 443, "special-name"),
        ("example.com", 22, "port-not-allowed"),
        ("example.com:443", 443, "ipv6"),
        ("93.184.216.34", 443, "denied"),
    ] {
        assert_eq!(
            dialer.connect(host, port).await.unwrap_err().kind(),
            kind,
            "{host}"
        );
    }
    assert_eq!(
        dialer.connect("169.254.169.254", 443).await.unwrap_err(),
        Error::Address(NonPublic::Metadata)
    );
}

#[tokio::test]
async fn unbracketed_ipv6_is_classified_and_not_resolved() {
    let dialer = Dialer::with_resolver(Policy::new(), FakeDns);
    for (host, class) in [
        ("::1", NonPublic::Loopback),
        ("[::1]", NonPublic::Loopback),
        ("::", NonPublic::Unspecified),
        ("::7f00:1", NonPublic::Translated),
        ("::ffff:127.0.0.1", NonPublic::Translated),
        ("[::ffff:169.254.169.254]", NonPublic::Translated),
        ("2002:7f00:1::", NonPublic::Translated),
        ("64:ff9b::a9fe:a9fe", NonPublic::Translated),
        ("fe80::1", NonPublic::LinkLocal),
    ] {
        assert_eq!(
            dialer.connect(host, 443).await.unwrap_err(),
            Error::Address(class),
            "{host}"
        );
    }
}

#[tokio::test]
async fn a_test_destination_connects_only_on_its_listed_port() {
    let (_listener, addr) = listen();
    let port = addr.port();
    let policy =
        Policy::new().test_destinations(format!("sink.test:{port}").parse().expect("tests"));
    let dialer = Dialer::with_resolver(policy, FakeDns);
    let stream = dialer.connect("SINK.Test", port).await.expect("listed");
    assert_eq!(stream.peer_addr().expect("peer"), addr);
    assert_eq!(
        dialer.connect("sink.test", port - 1).await.unwrap_err(),
        Error::SpecialName
    );
}

#[tokio::test]
async fn the_system_resolver_answers_a_listed_name() {
    let (_listener, addr) = listen();
    let port = addr.port();
    let policy =
        Policy::new().test_destinations(format!("localhost:{port}").parse().expect("tests"));
    let stream = Dialer::new(policy)
        .connect("localhost", port)
        .await
        .expect("listed");
    let peer = stream.peer_addr().expect("peer");
    assert!(peer.ip().is_loopback() && peer.port() == port, "{peer}");
}

#[tokio::test]
async fn allowed_networks_reach_a_local_service_but_not_metadata() {
    let (_listener, addr) = listen();
    let policy = Policy::new()
        .ports([addr.port()])
        .allow_networks("127.0.0.0/8,fc00::/7".parse().expect("allowed"));
    let dialer = Dialer::with_resolver(policy, FakeDns);
    for host in ["mail.internal", "127.0.0.1"] {
        let stream = dialer.connect(host, addr.port()).await.expect("allowed");
        assert_eq!(stream.peer_addr().expect("peer"), addr);
    }
    assert_eq!(
        dialer
            .connect("imds.internal", addr.port())
            .await
            .unwrap_err(),
        Error::Address(NonPublic::Metadata)
    );
}

#[tokio::test]
async fn lookup_errors_do_not_repeat_the_name() {
    let dialer = Dialer::with_resolver(Policy::new(), FakeDns);
    let error = dialer.connect("broken.example.com", 443).await.unwrap_err();
    assert_eq!(error.kind(), "resolve");
    assert!(!error.to_string().contains("broken.example.com"));
}

#[tokio::test]
async fn connection_errors_keep_the_reason_but_not_the_destination() {
    // A closed port refuses at once. On macOS a port held by a bound socket
    // that is not listening takes about eight seconds to fail.
    let port = listen().1.port();
    let policy =
        Policy::new().test_destinations(format!("sink.test:{port}").parse().expect("tests"));
    let dialer = Dialer::with_resolver(policy, FakeDns);
    let error = dialer.connect("sink.test", port).await.unwrap_err();
    assert_eq!(error, Error::Connect(io::ErrorKind::ConnectionRefused));
    assert_eq!(error.kind(), "connect");
    assert_eq!(
        error.to_string(),
        "the TCP connection failed: connection refused"
    );
}
