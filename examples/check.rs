//! Checks URLs against the strict policy, the way a guarded client does:
//! the URL when it is accepted, then every address its host resolves to.
//!
//! ```sh
//! cargo run --example check -- https://example.com/ https://169.254.169.254/latest/meta-data/
//! ```
//!
//! Names are resolved with the system resolver, so they need a network.

use std::net::{IpAddr, ToSocketAddrs};
use std::process::ExitCode;

use egress_guard::{Error, Host, Policy};

fn main() -> ExitCode {
    let urls: Vec<String> = std::env::args().skip(1).collect();
    if urls.is_empty() {
        eprintln!("usage: cargo run --example check -- <url>...");
        return ExitCode::from(2);
    }
    let policy = Policy::new();
    let mut refused = false;
    for url in &urls {
        match check(&policy, url) {
            Ok(addresses) => println!("allowed  {url}\n         resolved to {addresses}"),
            Err(error) => {
                refused = true;
                println!("refused  {url}\n         {} ({error})", error.kind());
            }
        }
    }
    if refused {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn check(policy: &Policy, url: &str) -> Result<String, Error> {
    let checked = policy.check_url(url)?;
    let addresses: Vec<IpAddr> = match checked.host() {
        // A failed lookup leaves no addresses, which check_connect refuses.
        Host::Name(name) => (name.as_str(), checked.port())
            .to_socket_addrs()
            .map(|found| found.map(|a| a.ip()).collect())
            .unwrap_or_default(),
        literal => literal.ip().into_iter().collect(),
    };
    policy.check_connect(checked.host(), Some(checked.port()), &addresses)?;
    let shown: Vec<String> = addresses.iter().map(IpAddr::to_string).collect();
    Ok(shown.join(", "))
}
