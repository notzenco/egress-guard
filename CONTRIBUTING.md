# Contributing

Thank you for helping. Bug reports, bypasses (see [SECURITY.md](SECURITY.md)
for those), new test vectors and integrations are all welcome.

## Before you open a pull request

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

- A behaviour change starts with a failing test.
- The core crate has no dependencies and no `unsafe`; keep it that way.
  Integrations (reqwest and others) live behind features.
- The core crate supports Rust 1.70 (see the `msrv` job in CI). Features
  may need a newer Rust, as their dependencies do. Don't cap an optional
  dependency's version to keep a feature building on 1.70: the cap would
  hold that crate back for everyone who enables the feature.
- Error messages never repeat their input: a URL may hold credentials.

## Adding an address range or special-use name

Cite the registry or RFC that assigns it (the
[IANA IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and
[IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/)
special-purpose registries, or the
[special-use domain names](https://www.iana.org/assignments/special-use-domain-names/)
registry), and add a test with an address inside it and one just outside.

## Releasing (maintainers)

1. In a pull request, set the version in `Cargo.toml` (and in the README's
   quick start for a new minor version), and rename the changelog's
   **Unreleased** section to `## 0.x.y (date)` with a fresh **Unreleased**
   above it.
2. After it merges, tag `main` and push the tag:
   `git tag -a v0.x.y -m "egress-guard 0.x.y" && git push origin v0.x.y`.
3. The `release` workflow checks the tag is on `main` and runs the tests.
4. Approve the waiting deployment to the `release` environment in the
   workflow run. The workflow then publishes to crates.io through trusted
   publishing (no stored token) and creates the GitHub release from the
   changelog section.

## Licence

Contributions are dual-licensed under MIT or Apache-2.0, as the crate is,
unless you say otherwise.
