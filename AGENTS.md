# egress-guard

A Rust crate against server-side request forgery: it decides whether an
outbound request may reach a destination, and enforces that decision when the
connection opens. Every rule below exists because breaking it opens a bypass.
[CONTRIBUTING.md](CONTRIBUTING.md) has the full contribution guide.

## Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
node --test .github/scripts/pr-flow.test.cjs   # after changing .github/scripts
```

## Layout

- `src/ip.rs` classifies addresses, `src/host.rs` puts hosts in one canonical
  form, `src/lists.rs` parses operator lists, `src/punycode.rs` encodes IDNs,
  and `src/policy.rs` makes the decisions: `check_url`, `check_destination`,
  `check_host_port` before a lookup, `check_connect` on every answer.
- `src/reqwest.rs`, `src/hyper.rs`, `src/ureq.rs` and `src/dial.rs` enforce
  a policy at connect time, each behind a feature of the same name.
- `conformance/*.tsv` holds language-neutral vectors that
  `tests/conformance.rs` runs.

## Rules that keep it safe

- Fail closed. Refuse a spelling that parsers disagree about instead of
  guessing which reading the client will pick.
- Check a destination before any lookup, check every resolved address with
  `Policy::check_connect`, and connect only to an address that passed. Never
  look a name up a second time and never connect to the name.
- Error messages never repeat the URL, host, port or address. The strings
  `Error::kind()` returns are stable API.
- No proxies, and no reading of proxy environment variables.
- The core crate has no dependencies, no I/O and no `unsafe`, and builds on
  Rust 1.70. Any new dependency, optional ones included, needs the
  maintainer's approval. Don't cap an optional dependency's version to keep
  a feature building on old Rust.

## Making a change

- A behaviour change starts with a test that fails; show it failing before
  the fix.
- A change to address classes, host parsing or policy decisions adds vectors
  under `conformance/`. A new range or special-use name cites its registry
  or RFC.
- Anything users will notice gets an entry under **Unreleased** in
  `CHANGELOG.md`. Don't bump the version: releases are their own PRs.
- Keep the diff to one problem. An item under "Under consideration" in
  ROADMAP.md needs an issue before any code.
- A way around the policy is a security report: follow SECURITY.md, never a
  public issue or PR.

## Pull requests

- Open one only when asked. The title becomes the squashed commit: a
  lowercase Conventional Commit of at most 72 characters. Fill in the
  template's Problem, Change and Verification; Verification says what you ran
  and what you saw, not "tests pass".
- The `pr flow` workflow gates every PR and manages its labels, as
  [CONTRIBUTING.md](CONTRIBUTING.md#how-a-pull-request-moves) describes.
  Change those labels only as the takeover steps below say.

### Taking over a PR

When the maintainer asks you to take over a PR labelled
`takeover:in-progress`:

1. Push commits on top of the contributor's to the PR's head branch (for a
   fork, `gh pr view <n> --json headRepository,headRefName` names it). Never
   force-push or rewrite their commits.
2. After each push, comment on the PR: for each commit, what changed and why.
3. When the gates and CI pass, replace `takeover:in-progress` with
   `takeover:ready`. If you cannot finish, use `takeover:blocked` and comment
   the reason.
4. Merge only when the maintainer asks.
