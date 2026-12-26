//! Inspect a credential file and print what was established.
//!
//!     cargo run --example inspect --features all-formats -- test-vectors/fixtures/student-id-x5c.sdjwt

use vchecklib::{CredentialInput, Verifier};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: inspect <credential-file>")?;
    let verifier = Verifier::offline();
    let report = verifier.inspect_blocking(&CredentialInput::bytes(std::fs::read(path)?))?;

    println!("verdict: {}", report.verdict.as_str());
    for check in &report.checks {
        println!("  {:<28} {:<15} {}", check.id.as_str(), check.state.as_str(), check.code.as_str());
    }
    for claim in &report.claims {
        println!("  claim {} = {} ({})", claim.id, claim.value, claim.integrity.as_str());
    }
    Ok(())
}
