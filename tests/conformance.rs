//! Runs the vectors in `conformance/` (see its README).

use std::net::IpAddr;
use std::path::Path;

use egress_guard::{non_public, Error, Policy, TestDestinations};

fn vectors(file: &str) -> Vec<(usize, Vec<String>)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance")
        .join(file);
    let text = std::fs::read_to_string(&path).expect("vector file");
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|(i, l)| (i + 1, l.split('\t').map(str::to_owned).collect()))
        .collect()
}

/// `\\`, `\t`, `\n`, `\r` and `\u{...}`.
fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('u') => {
                assert_eq!(chars.next(), Some('{'), "bad escape in {s}");
                let hex: String = chars.by_ref().take_while(|&c| c != '}').collect();
                let code = u32::from_str_radix(&hex, 16).expect("hex escape");
                out.push(char::from_u32(code).expect("scalar value"));
            }
            other => panic!("bad escape {other:?} in {s}"),
        }
    }
    out
}

#[test]
fn addresses() {
    let mut failures = Vec::new();
    let all = vectors("addresses.tsv");
    for (line, fields) in &all {
        let [ip, expected] = &fields[..] else {
            panic!("addresses.tsv:{line}: expected two columns");
        };
        let ip: IpAddr = ip.parse().expect("address");
        let got = non_public(ip).map_or("public", |c| c.as_str());
        if got != expected {
            failures.push(format!(
                "addresses.tsv:{line}: {ip}: expected {expected}, got {got}"
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    assert!(all.len() > 50, "too few vectors: {}", all.len());
}

#[test]
fn urls() {
    let policy = Policy::new();
    let mut failures = Vec::new();
    let all = vectors("urls.tsv");
    for (line, fields) in &all {
        let input = unescape(&fields[0]);
        let got = match policy.check_url(&input) {
            Ok(u) => format!("ok\t{}", u.as_text()),
            Err(Error::Address(class)) => format!("address:{class}"),
            Err(e) => e.kind().to_owned(),
        };
        let expected = fields[1..].join("\t");
        if got != expected {
            failures.push(format!(
                "urls.tsv:{line}: {:?}: expected {expected:?}, got {got:?}",
                fields[0]
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    assert!(all.len() > 50, "too few vectors: {}", all.len());
}

#[test]
fn test_destinations() {
    let mut failures = Vec::new();
    let all = vectors("test-destinations.tsv");
    for (line, fields) in &all {
        let [entry, expected] = &fields[..] else {
            panic!("test-destinations.tsv:{line}: expected two columns");
        };
        let got = match TestDestinations::parse(entry) {
            Ok(_) => "accept",
            Err(_) => "refuse",
        };
        if got != expected {
            failures.push(format!(
                "test-destinations.tsv:{line}: {entry}: expected {expected}, got {got}"
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
