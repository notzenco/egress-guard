# egress-guard

[![crates.io](https://img.shields.io/crates/v/egress-guard.svg)](https://crates.io/crates/egress-guard)
[![docs.rs](https://img.shields.io/docsrs/egress-guard)](https://docs.rs/egress-guard)
[![CI](https://github.com/notzenco/egress-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/notzenco/egress-guard/actions/workflows/ci.yml)
[![MSRV 1.70](https://img.shields.io/badge/MSRV-1.70-blue.svg)](#minimum-supported-rust-version)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#licence)

Server-side request forgery (SSRF) protection for Rust: decide whether a
request made on someone else's behalf may reach the destination they named,
and enforce it where the connection is made.

AI agents with a fetch tool, webhooks, link previews, image proxies, feed
readers, and OAuth and OpenID discovery all send requests to URLs someone
else chose. Without a policy, `https://169.254.169.254/latest/meta-data/`
reaches your cloud credentials and `https://internal.example.com`
(resolving to `10.0.0.5`) reaches your internal network.

- **No dependencies, no `unsafe`, no I/O** in the core crate.
- **Checks at connect time**, not just when a URL is accepted: every address
  a name resolves to, then a connection to one of those exact addresses, so
  DNS rebinding has nothing to answer.
- **Refuses the spellings URL parsers disagree about** instead of guessing
  which one your HTTP client will pick.
- **A hyper-util connector** (`features = ["hyper"]`) that dials only
  addresses it checked, for every connection, and **a ureq resolver**
  (`features = ["ureq"]`) for synchronous clients.
- **A TCP dialer** (`features = ["dial"]`) for SMTP, WebSockets and gRPC
  that checks the host and every resolved address, then dials only an
  address that passed.
- **A drop-in reqwest client** (`features = ["reqwest"]`) that checks the
  first URL, every redirect and every resolved address, with proxies and
  the `Referer` header off so neither leaks around the policy.

## Quick start

```toml
[dependencies]
egress-guard = { version = "0.2", features = ["reqwest"] }
```

```rust
use egress_guard::{reqwest::Guarded, Policy};

let client = Guarded::new(Policy::new())?; // https only, ports 443 and 8443
let response = client
    .post("https://hooks.example.com/in")? // refused here if the URL is not allowed
    .json(&payload)
    .send()
    .await?; // redirects and resolved addresses are checked too
```

A refusal is an `egress_guard::Error` with a stable `kind()` you can log or
show the user. Messages never repeat the URL, which may hold a token. For an
error from `send()`, `egress_guard::reqwest::refusal(&error)` returns the
policy's reason when a redirect or a resolved address was refused.

Using Hickory or another resolver? `Guarded::with_resolver(builder, policy,
resolver)` enforces the policy on its answers instead of the system's.

### Try it

The `check` example runs both checks with the strict policy: the URL, then
every address its host resolves to.

```console
$ cargo run --example check -- https://example.com/ https://169.254.169.254/latest/meta-data/ https://localhost/ https://127.0.0.1.nip.io/
allowed  https://example.com/
         resolved to 2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3, 172.66.147.243, 104.20.23.154
refused  https://169.254.169.254/latest/meta-data/
         address (the destination address is not public (metadata))
refused  https://localhost/
         special-name (the host must be a public DNS name: not a single label or a special-use name)
refused  https://127.0.0.1.nip.io/
         address (the destination address is not public (loopback))
```

The last name is public, but it resolves to `127.0.0.1`, so only the
connect-time check catches it.

## With hyper

`features = ["hyper"]` gives a hyper-util connector. It checks every URI it is
asked to connect to (IP literals and redirects you follow included),
resolves names itself, checks every address with the real port, and dials
only a checked address. Wrap it in a TLS connector as usual: certificates
are still verified against the hostname.

```rust
use egress_guard::{hyper::GuardedConnector, Policy};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};

let connector = GuardedConnector::new(Policy::new());
let client = Client::builder(TokioExecutor::new()).build::<_, Body>(connector);
```

`GuardedConnector::with_resolver(policy, resolver)` takes any hyper-util
resolver (`Service<Name>`), such as Hickory's.

## With ureq

`features = ["ureq"]` gives a ureq resolver. ureq passes it the whole URI for
every connection, redirects and IP literals included, so it checks the
scheme, host and port, resolves, checks every address with the real port,
and returns only addresses that passed.

```rust
use egress_guard::{ureq::agent, Policy};

let agent = agent(Policy::new()); // proxies off
let body = agent.get("https://hooks.example.com/status").call()?.body_mut().read_to_string()?;
```

ureq reads proxy settings from the environment by default, and a proxy
resolves names out of the policy's reach. `agent` turns proxies off; with your
own config (`agent_with_config`), a configured proxy makes requests fail
instead of bypassing the policy.

## TCP dialer

`features = ["dial"]` gives you a plain `tokio::net::TcpStream` for SMTP,
WebSockets, gRPC or another protocol. The dialer checks the host and port,
resolves once, checks every answer and tries the checked addresses in order.

```rust
use egress_guard::{dial::Dialer, Policy};

let dialer = Dialer::new(Policy::new().ports([587]));
let stream = dialer.connect("mail.example.com", 587).await?;
```

`Dialer::with_resolver(policy, resolver)` takes your own `dial::Resolver`.
The dialer connects directly, without a proxy. If you add TLS, verify the
certificate against the hostname. An IPv6 literal can be written `::1` or
`[::1]`. Name lookup runs off the async worker. Wrap `connect` in a timeout
so a destination that drops packets cannot hold the call until the
operating system gives up.

## Without reqwest

The core crate is two checks you can put in any client, proxy or resolver:

```rust
use egress_guard::{Error, NonPublic, Policy};

let policy = Policy::new();

// 1. When you accept a URL (a webhook registration, a link a user pasted).
let url = policy.check_url("https://Hooks.Example.com/in?token=x")?;
assert_eq!(url.host().to_string(), "hooks.example.com");

// 2. When you connect: check every address the name resolved to, then
//    connect to one of those addresses. Never resolve the name again.
let addresses = resolve(url.host()).await?;
policy.check_connect(url.host(), Some(url.port()), &addresses)?;
let stream = connect(&addresses, url.port()).await?;
```

Only need the address classification? `egress_guard::non_public(ip)` returns
why an address is not public, or `None`.

## What is refused

| Refused | Examples |
| --- | --- |
| Cloud metadata and credential services | `169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `192.0.0.192`, `fd00:ec2::254`, `fd00:ec2::23`, `fd20:ce::254`, `fd00:a9fe:a9fe::1`, `metadata.google.internal`, `metadata.goog`, `metadata.platformequinix.com` |
| Loopback, private, shared and link-local addresses | `127.0.0.1`, `10.0.0.5`, `100.64.0.1`, `169.254.170.2`, `::1`, `fd00::1`, `fe80::1`, `fec0::1` |
| IPv6 that embeds or translates to IPv4 | `::ffff:127.0.0.1`, `::7f00:1`, `::ffff:0:a00:1`, `64:ff9b::a9fe:a9fe`, `2002:7f00:1::`, `2001::1` |
| Unspecified, multicast, broadcast, reserved, documentation and benchmarking ranges | `0.0.0.0`, `224.0.0.1`, `255.255.255.255`, `240.0.0.1`, `192.0.2.1`, `198.18.0.1` |
| Non-canonical IPv4 | `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `127.1` |
| Host tricks | `user@host`, `\`, `%`-encoded hosts, `[fe80::1%25eth0]`, `example.com.`, zero-width and bidirectional characters, `xn--` labels that do not round-trip |
| Names that cannot be public | `localhost`, `intranet`, `*.internal`, `*.local`, `*.test`, `*.home.arpa`, `*.onion`, `*.svc` |
| Ports and schemes outside the policy | `:22`, `http://` unless allowed, `ftp://` |

Every check that passes a name to DNS also checks what DNS answered: a name
that resolves to one public and one private address is refused, and so is
`127.0.0.1.nip.io`, which only DNS can reveal.

## Configuring the policy

```rust
use egress_guard::Policy;

let policy = Policy::new()
    .allow_http(true)                 // also allows port 80
    .ports([80, 443, 8443])           // or .any_port()
    .test_destinations("webhook-sink.test:8080,10.0.0.5:9000".parse()?)
    .allow_networks("192.168.10.0/24,fd00:10::/64".parse()?)
    .denied_addresses("203.0.113.7,2001:db8:1::/48".parse()?);
```

- **Test destinations** let a test stack reach a local sink. Each entry is
  an exact `host:port` that is non-public by construction (a private
  literal, a single label or a special-use name), so the list cannot open a
  public destination by mistake. Metadata, link-local and translated
  addresses stay refused even for them.
- **Allowed networks** open non-public ranges, such as a LAN where a
  self-hosted embedder or model server runs. Any address inside them is
  reachable on any port the policy allows, except cloud metadata,
  link-local and the other never-reachable classes, which stay refused
  even inside a listed range. With allowed networks set, names like
  `localhost` or `ollama.internal` are judged by what they resolve to
  instead of being refused up front; metadata names are still refused.
- **Denied addresses** are public addresses to refuse anyway, typically your
  own servers': a user's name pointing at your server would otherwise reach
  what it serves publicly, from its own address.

### Loading a policy with serde

Enable the `serde` feature to load a policy from a self-describing format
such as JSON or TOML. Unknown and duplicate fields are refused. Setting
`allow_http` to true adds port 80 to the defaults. An explicit `ports` list
replaces those defaults, so include 80 if needed. You cannot combine
`ports` with `any_port: true`.

All three operator lists use their existing parsers. Supply a comma-separated
string or an array with one entry per element. A comma inside an array
element is an error.

```json
{
  "allow_http": false,
  "ports": [443, 8443],
  "test_destinations": ["sink.test:8080", "10.0.0.5:9000"],
  "denied_addresses": "93.184.216.34,2606:4700::/32",
  "allowed_networks": []
}
```

## Limitations

Read these before you rely on the crate:

- **Translated IPv6 is refused, not unwrapped.** On an IPv6-only network
  with DNS64, IPv4-only destinations resolve to `64:ff9b::/96` addresses and
  are refused. A network-specific NAT64 prefix (anything other than
  `64:ff9b::/96` and `64:ff9b:1::/48`) cannot be recognised from the address
  alone; on such a network, deny that prefix with `denied_addresses`.
- **Host normalisation is a subset of UTS 46.** Spellings outside it become
  A-labels that do not resolve, so the gap fails closed, but some valid
  international names are refused.
- **The reqwest integration cannot see the port in the resolver.** Test
  destinations match their host with any port there; the port is checked on
  the URL and on each redirect. The hyper connector has no such gap.
- **reqwest's `resolve` and `resolve_to_addrs` overrides bypass the
  resolver.** Do not use them on a builder you pass to
  `Guarded::from_builder`.
- **Requests sent with `Guarded::inner()` skip the first URL's check.** An
  IP-literal URL then goes straight to its address.
- The policy is conservative: a few IETF assignments that IANA marks
  globally reachable are refused.

## Conformance vectors

[`conformance/`](conformance/) holds the test vectors as plain
tab-separated files (every special-purpose range boundary, numeric host
spellings, host tricks, special-use names), so other implementations, in
Rust or not, can run them too. New vectors from published bypasses are the
most useful contribution there is.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the next steps, including fuzzing and
checks against the IANA registries.

## Minimum supported Rust version

The core crate supports Rust 1.70. The `reqwest`, `hyper`, `ureq`, `dial` and `serde`
features need what those crates need (1.85 for reqwest 0.13), and `dial` needs at
least 1.75 for `impl Future` in its `Resolver` trait. The `reqwest` feature
works with reqwest 0.12.28 and later 0.12 releases as well as 0.13. Raising any of them is
a minor version change.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report bypasses privately, as
[SECURITY.md](SECURITY.md) describes.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
