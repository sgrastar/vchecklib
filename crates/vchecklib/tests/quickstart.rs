//! The code shown in README.md and docs/quickstart/rust.md, kept compiling.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use vchecklib::{CheckId, CheckState, CredentialInput, KnownKey, Verdict, Verifier};

/// `inspect` never awaits I/O, so a single poll completes it.
fn block_on<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("inspect must not suspend"),
    }
}

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/");

#[test]
fn readme_quickstart() -> Result<(), Box<dyn std::error::Error>> {
    let raw_credential = std::fs::read_to_string(format!("{ROOT}fixtures/student-id-x5c.sdjwt"))?;

    let verifier = Verifier::builder().fixed_time(1_798_243_200).build()?;
    let report = block_on(verifier.inspect(CredentialInput::text(raw_credential)))?;

    assert_eq!(report.verdict, Verdict::Inspected);
    let signature = report.check(CheckId::IssuerSignature);
    assert_eq!((signature.state.as_str(), signature.code.as_str()), ("passed", "SIGNATURE_VALID"));
    assert!(report.claims.iter().any(|claim| claim.id == "student_eligibility" && claim.value == true));
    // Never treat `Inspected` as "accepted": issuer trust is not evaluated here.
    assert_eq!(report.check(CheckId::IssuerTrust).state, CheckState::NotRun);
    Ok(())
}

#[test]
fn known_keys_quickstart() -> Result<(), Box<dyn std::error::Error>> {
    let jwks = std::fs::read_to_string(format!("{ROOT}keys/issuer-jwks.json"))?;
    let verifier =
        Verifier::builder().known_keys(KnownKey::from_jwk_or_set_json(&jwks)?).fixed_time(1_798_243_200).build()?;
    let raw = std::fs::read(format!("{ROOT}fixtures/student-id.sdjwt"))?;
    let report = verifier.inspect_blocking(&CredentialInput::bytes(raw))?;
    assert_eq!(report.signature.key_source, Some(vchecklib::KeySource::CallerSupplied));
    Ok(())
}
