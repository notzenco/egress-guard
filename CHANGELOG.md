# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/); while the version is 0.x, a minor
version may break the API, and each break is called out.

## Unreleased

## 0.2.3 (2026-12-16)

### Added

- An optional `dial` feature for opening a plain `tokio::net::TcpStream`
  to a checked address, with the system resolver or your own. IPv6
  literals can be written with or without brackets.
- `Policy::check_host_port`, the checks of `check_destination` without a
  URL scheme, for protocols other than HTTP.
- `Error::Resolve` and `Error::Connect`, for a failed lookup or TCP
  connection. `Error::Connect` holds the `io::ErrorKind` of the last
  attempt. Neither names the destination.

## 0.2.2 (2026-12-16)

### Added

- An optional `serde` feature for deserializing `Policy`, `TestDestinations`,
  `DeniedAddresses` and `AllowedNetworks` from configuration files.

## 0.2.1 (2026-12-16)

### Added

- A `check` example: `cargo run --example check -- <url>...` runs the URL
  check and the connect-time check on each URL with the strict policy.

### Fixed

- The README's quick start asked for version 0.1, which Cargo resolves to
  0.1.x rather than 0.2.

## 0.2.0 (2026-12-09)

### Added

- `ureq` feature: `GuardedResolver`, `agent` and `agent_with_config`. ureq
  passes the resolver every URI, redirects and IP literals included, so it
  checks the destination, every resolved address (with the real port), and
  returns only addresses that passed. A configured proxy fails closed.
- `Error::Proxy`, for a client configured with a proxy that would bypass the
  policy.
- `AllowedNetworks` and `Policy::allow_networks`: non-public ranges to reach
  anyway, such as a LAN service. Metadata and other never-reachable classes
  stay refused inside them, and special-use names are then judged by the
  addresses they resolve to.

### Changed

- The `reqwest` feature accepts reqwest 0.12 (from 0.12.28) as well as 0.13.

## 0.1.1 (2026-12-09)

No changes to the library.

### Changed

- The README shows badges for the version, docs, CI, MSRV and licence.

### Added

- A release workflow: pushing a `v*` tag publishes to crates.io through
  trusted publishing and creates the GitHub release.

## 0.1.0 (2026-12-09)

### Added

- `non_public` and `is_public`: address classification with a reason
  (`NonPublic`), covering cloud metadata addresses and IPv6 forms that embed
  IPv4 (IPv4-mapped and -compatible, NAT64, 6to4, Teredo).
- `Host`: one canonical ASCII form for a destination host, with
  `Host::normalise` (a documented UTS 46 subset and RFC 3492 Punycode) and
  `Host::parse_canonical`.
- `Policy`: strict by default (`https`, ports 443 and 8443), with
  `check_url`, `check_destination` and `check_connect`.
- `TestDestinations` and `DeniedAddresses`.
- `reqwest` feature: `Guarded` (with `with_resolver` for Hickory or any
  reqwest resolver), `GuardedResolver`, `redirect_policy` and `refusal`.
- `hyper` feature: `GuardedConnector`, a hyper-util connector that checks
  every URI and resolved address (with the real port) and dials only checked
  addresses, with any hyper-util resolver.
- `conformance/`: tab-separated test vectors any implementation can run,
  covering range boundaries, metadata endpoints, ambiguous IPv4 spellings,
  parser differentials and the test-destination exception.
