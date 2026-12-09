# Roadmap

Where `egress-guard` is going, and why. Pick anything here up: open an issue
first for the larger items so the design can be agreed.

## Why this crate exists

Rust projects keep writing this code themselves: Meilisearch, Vaultwarden,
Zed's agent fetch tool, the Rust MCP SDK and Lemmy's ActivityPub library
each carry their own SSRF guard, and several have published advisories for
guards that checked the host string but not the resolved address, missed
`0.0.0.0`, accepted decimal or octal IPv4, or did not re-check redirects.
Rust's own `IpAddr::is_global` is still unstable, and it treats multicast,
NAT64 and IPv4-compatible addresses as global, so it cannot stand in.

The aim is one small, well-tested policy core with integrations that enforce
it where the connection is made, and a conformance suite every
implementation can share.

## 0.1: core and reqwest (this release)

- [x] Address classification with reasons, including metadata addresses
      and translated IPv6.
- [x] Strict host normalisation and URL checks.
- [x] Configurable policy, test destinations, denied addresses.
- [x] reqwest client: checked URL, resolver, redirects, no proxy, no
      Referer.
- [x] Conformance vectors as plain TSV.

## 0.2: more transports

- [ ] `hyper-util` connector that resolves, checks and dials the checked
      address, so even IP-literal URLs cannot bypass it.
- [ ] `ureq` resolver, for synchronous clients.
- [ ] A plain `tokio::net::TcpStream` dialer for non-HTTP protocols (SMTP,
      WebSockets, gRPC).
- [ ] Optional `serde` support for `Policy`, `TestDestinations` and
      `DeniedAddresses`.

## 0.3: assurance

- [ ] `cargo-fuzz` targets for host normalisation, URL and authority
      parsing, Punycode and the list parsers; regressions become vectors.
- [ ] Exhaustive IPv4 and sampled IPv6 differential test against nightly
      `is_global`, with every deliberate difference recorded as a vector.
- [ ] Scheduled CI check against the IANA special-purpose registries.
- [ ] `no_std` + `alloc` core.

## Under consideration

- An opt-in mode that unwraps `64:ff9b::/96` and checks the embedded IPv4,
  for IPv6-only networks with DNS64 (`64:ff9b:1::/48` stays refused).
- A policy preset that allows private addresses but never metadata, for
  operator-configured internal endpoints.
- A `tower` layer and an `axum` extractor, if users ask for them. Neither
  can stand in for the connect-time check.
- Full UTS 46 through an optional `idna` feature.

## 1.0

Released when the API has been used by at least one downstream project and
reviewed independently, with no known unaddressed bypass.
