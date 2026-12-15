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

## How a pull request moves

1. **Open.** Fill in the template's Problem, Change and Verification, and
   fix one problem per pull request. The title becomes the squashed commit:
   a lowercase [Conventional Commit](https://www.conventionalcommits.org/)
   of at most 72 characters, such as `fix(host): refuse octal ipv4 literals`.
2. **Gates.** The `pr flow` workflow checks every change and reports a
   `pr-gates` status. A failing gate adds `pr:gate-failed` and one comment
   that lists what to fix and updates as you push. The gates:
   - the title is a lowercase Conventional Commit of at most 72 characters;
   - Problem, Change and Verification are filled in;
   - a change under `src/` adds a `CHANGELOG.md` entry, unless a maintainer
     adds `no-changelog`;
   - a change to `src/ip.rs`, `src/host.rs`, `src/policy.rs`, `src/lists.rs`
     or `src/punycode.rs` adds vectors under `conformance/`, unless a
     maintainer adds `no-vectors`;
   - the pull request is not labelled `do-not-merge`.
3. **CI.** Formatting, clippy, docs, the tests on Linux, macOS and Windows,
   and the MSRV check. A maintainer approves the first run of a first-time
   contributor.
4. **Review or takeover.** A maintainer reviews. When fixing something is
   quicker than another round, they add `takeover`. The workflow checks it
   can push to your branch, swaps the label for `takeover:in-progress` and
   tells you so. On a fork that needs **Allow edits by maintainers**;
   without it the label becomes `takeover:blocked`. The maintainer adds
   commits on top of yours, never rewrites them, and explains each push in
   a comment, so pull before you push again. They finish with
   `takeover:ready`, or `takeover:blocked` and the reason.
5. **Land.** A maintainer turns on auto-merge (squash), which merges once
   the required checks pass. If a gate fails while it is on, the workflow
   turns it off and says why.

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
