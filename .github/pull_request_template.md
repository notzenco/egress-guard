<!--
Read CONTRIBUTING.md first. Use a Conventional Commits title in lowercase,
such as "fix(host): refuse octal ipv4 literals". The PR gates check the title
and that Problem, Change and Verification are filled in.

Found a way around the policy? Report it privately instead: see SECURITY.md.
-->

## Problem

<!-- What is wrong or missing, in a sentence or two. Link the issue if there is one. -->

## Change

<!-- How this fixes it. Fix one problem: split independent changes into their own PRs. -->

## Verification

<!-- What you ran and what you saw for the changed behaviour: the test that failed
before the change and passes after it, the conformance vectors you added, a manual
check. "Tests pass" alone is not evidence. Say what you could not check. -->

## Checklist

- [ ] A behaviour change starts with a test that failed before it.
- [ ] Security-relevant changes (address classes, host parsing, policy decisions) add vectors to `conformance/`.
- [ ] New address ranges or special-use names cite their registry or RFC.
- [ ] `CHANGELOG.md` has an entry under **Unreleased** for anything users will notice.
- [ ] Error messages do not repeat their input.
