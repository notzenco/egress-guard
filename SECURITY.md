# Security policy

`egress-guard` is a security control, so a bypass is a vulnerability: an
input the policy accepts that reaches a non-public destination, or an input
it normalises differently from the HTTP client that uses it.

## Reporting

Please report vulnerabilities privately, through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository, not in a public issue. Include the input, the policy you
used and what you expected.

You can expect an acknowledgement within a week. Fixed vulnerabilities are
published as GitHub security advisories and submitted to the
[RustSec advisory database](https://rustsec.org/).

## Supported versions

Only the latest release receives fixes while the crate is 0.x.
