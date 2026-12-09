# Conformance vectors

Plain tab-separated files, so any implementation in any language can run
them. `tests/conformance.rs` runs them against this crate.

| File | Columns |
| --- | --- |
| `addresses.tsv` | address, then `public` or a class name |
| `urls.tsv` | URL, then `ok` and the normalised URL, or an error kind |

Lines starting with `#` and blank lines are ignored. Each vector should name
its source in a comment above it when it comes from an RFC, a registry or a
published bypass.
