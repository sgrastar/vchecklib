//! Test vectors published in the specifications themselves, copied verbatim
//! into test-vectors/spec/ (see the PROVENANCE.md files there).

use serde_json::Value;
use std::path::{Path, PathBuf};
use vchecklib::{CheckId, CheckState, CredentialInput, KnownKey, ReasonCode, RingProvider, Verdict, Verifier};
use vchecklib_core::conformance;

fn spec(path: &str) -> String {
    let full: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/spec").join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

fn json(path: &str) -> Value {
    serde_json::from_str(&spec(path)).unwrap()
}

/// 2026-12-26T00:00:00Z; the RFC 9901 examples are valid until 2029.
const NOW: i64 = 1_798_243_200;

#[test]
fn rfc7515_and_rfc8037_jws_examples() {
    for (dir, name) in [("rfc7515", "a2-rs256"), ("rfc7515", "a3-es256"), ("rfc8037", "a4-ed25519")] {
        let token = spec(&format!("{dir}/{name}.jws"));
        let jwk = spec(&format!("{dir}/{name}.jwk.json"));
        let payload = conformance::jws_verify(&token, &jwk, &RingProvider).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!payload.is_empty());

        // Any change to the protected content must break the signature.
        let mut parts: Vec<String> = token.trim().split('.').map(str::to_string).collect();
        parts[1] = "e30".to_string(); // base64url of "{}"
        assert_eq!(
            conformance::jws_verify(&parts.join("."), &jwk, &RingProvider),
            Err("SIGNATURE_INVALID".to_string()),
            "{name}"
        );
    }
    // A key of another type is never tried.
    assert_eq!(
        conformance::jws_verify(&spec("rfc7515/a3-es256.jws"), &spec("rfc8037/a4-ed25519.jwk.json"), &RingProvider),
        Err("KEY_ALGORITHM_MISMATCH".to_string())
    );
}

#[test]
fn rfc9901_processed_payloads() {
    let key = spec("rfc9901/issuer-key.jwk.json");
    for name in [
        "5.2-presentation-kb",
        "a1-simple-structured-presentation",
        "a2-complex-structured-presentation",
        "a3-sd-jwt-vc-presentation-kb",
        "a4-w3c-vcdm-presentation-kb",
    ] {
        let processed = conformance::sd_jwt_process(&spec(&format!("rfc9901/{name}.sdjwt")), &key, &RingProvider)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(processed, json(&format!("rfc9901/{name}.processed.json")), "{name}");
    }
    for name in ["5.1-issuance", "a3-sd-jwt-vc-issuance", "a4-w3c-vcdm-issuance"] {
        conformance::sd_jwt_process(&spec(&format!("rfc9901/{name}.sdjwt")), &key, &RingProvider)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn rfc9901_sd_jwt_vc_through_inspect() {
    let verifier = Verifier::builder()
        .fixed_time(NOW)
        .known_key(KnownKey::from_jwk_json(&spec("rfc9901/issuer-key.jwk.json")).unwrap())
        .build()
        .unwrap();

    let report =
        verifier.inspect_blocking(&CredentialInput::text(spec("rfc9901/a3-sd-jwt-vc-presentation-kb.sdjwt"))).unwrap();
    assert_eq!(report.verdict, Verdict::Inspected);
    assert_eq!(report.format.as_deref(), Some("dc+sd-jwt"));
    assert_eq!(report.credential_types, vec!["urn:eudi:pid:de:1"]);
    assert_eq!(report.check(CheckId::IssuerSignature).code, ReasonCode::SignatureValid);
    assert_eq!(report.check(CheckId::DisclosedClaimsIntegrity).state, CheckState::Passed);
    assert_eq!(report.check(CheckId::TimeValidity).state, CheckState::Passed);
    assert_eq!(report.check(CheckId::HolderBinding).code, ReasonCode::HolderProofValid);
    assert_eq!(report.check(CheckId::PresentationBinding).code, ReasonCode::PresentationContextRequired);
    let claim = |id: &str| report.claims.iter().find(|c| c.id == id).map(|c| c.value.clone());
    assert_eq!(claim("nationalities"), Some(serde_json::json!(["DE"])));
    assert_eq!(claim("age_equal_or_over"), Some(serde_json::json!({"18": true})));
    assert_eq!(claim("given_name"), None, "undisclosed claims are not reported");
    assert!(report.claims.iter().all(|c| c.selectively_disclosed));

    let issued =
        verifier.inspect_blocking(&CredentialInput::text(spec("rfc9901/a3-sd-jwt-vc-issuance.sdjwt"))).unwrap();
    assert_eq!(issued.check(CheckId::IssuerSignature).code, ReasonCode::SignatureValid);
    assert_eq!(issued.check(CheckId::HolderBinding).code, ReasonCode::HolderProofNotPresented);
    assert_eq!(claim("given_name"), None);
    assert!(issued.claims.iter().any(|c| c.id == "given_name" && c.value == "Erika"));

    // The generic RFC examples use typ example+sd-jwt: not a credential format.
    let generic = verifier.inspect_blocking(&CredentialInput::text(spec("rfc9901/5.2-presentation-kb.sdjwt"))).unwrap();
    assert_eq!(generic.verdict, Verdict::Unsupported);
    assert_eq!(generic.check(CheckId::Format).code, ReasonCode::UnsupportedTyp);
    assert!(generic.claims.is_empty());
}

#[test]
fn w3c_eddsa_jcs_2022_example() {
    let credential = spec("w3c-vc-di-eddsa/b3-eddsa-jcs-2022.json");

    // The example issuer is an HTTPS URL while the proof key is a did:key:
    // the proof verifies, but nothing ties that key to the issuer.
    let report = Verifier::builder()
        .fixed_time(NOW)
        .build()
        .unwrap()
        .inspect_blocking(&CredentialInput::text(credential.clone()))
        .unwrap();
    assert_eq!(report.verdict, Verdict::Inspected);
    assert_eq!(report.format.as_deref(), Some("ldp_vc"));
    let signature = report.check(CheckId::IssuerSignature);
    assert_eq!((signature.state, signature.code), (CheckState::Unknown, ReasonCode::SignatureValidKeyNotBoundToIssuer));
    assert!(report.claims.iter().all(|c| c.integrity == vchecklib::ClaimIntegrity::Unverified));

    // Once the caller vouches for that verification method, the check passes.
    let multibase = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
    let method = format!("did:key:{multibase}#{multibase}");
    let decoded = base58(&multibase[1..]);
    assert_eq!(&decoded[..2], &[0xed, 0x01], "multicodec ed25519-pub");
    let key = KnownKey::new(Some(method), vchecklib::PublicKey::Ed25519(decoded[2..].to_vec())).unwrap();
    let report = Verifier::builder()
        .fixed_time(NOW)
        .known_key(key)
        .build()
        .unwrap()
        .inspect_blocking(&CredentialInput::text(credential.clone()))
        .unwrap();
    let signature = report.check(CheckId::IssuerSignature);
    assert_eq!((signature.state, signature.code), (CheckState::Passed, ReasonCode::SignatureValid));
    assert_eq!(report.check(CheckId::TimeValidity).state, CheckState::Passed);
    assert!(report.claims.iter().any(|c| c.id == "credentialSubject.alumniOf" && c.value == "The School of Examples"));

    // One changed character in a claim invalidates the proof.
    let tampered = credential.replace("The School of Examples", "The School of Exampels");
    let report = Verifier::builder()
        .fixed_time(NOW)
        .build()
        .unwrap()
        .inspect_blocking(&CredentialInput::text(tampered))
        .unwrap();
    assert_eq!(report.check(CheckId::IssuerSignature).code, ReasonCode::SignatureInvalid);
}

/// Independent base58btc decoder for the test (big-integer arithmetic on u128 limbs is
/// avoided by working on a little-endian byte vector).
fn base58(text: &str) -> Vec<u8> {
    const ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = vec![0];
    for c in text.chars() {
        let mut carry = ALPHABET.find(c).expect("base58 character") as u32;
        for b in bytes.iter_mut() {
            carry += u32::from(*b) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    bytes.reverse();
    bytes
}
