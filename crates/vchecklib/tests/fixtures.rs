//! Runs every case in test-vectors/manifest.json. The manifest states what
//! any binding must report for each fixture at a fixed time; the Swift tests
//! and the CLI consume the same file.

use serde_json::Value;
use std::path::{Path, PathBuf};
use vchecklib::{CredentialInput, KnownKey, Verifier};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors")
}

fn check(report: &Value, id: &str) -> (String, String) {
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("check {id} missing"));
    (check["state"].as_str().unwrap().to_string(), check["code"].as_str().unwrap().to_string())
}

#[test]
fn manifest_cases() {
    let root = root();
    let manifest: Value = serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    let now = manifest["nowUnix"].as_i64().unwrap();
    let cases = manifest["cases"].as_array().unwrap();
    assert!(cases.len() >= 40, "manifest unexpectedly small");
    let mut failures = Vec::new();

    for case in cases {
        // OpenID4VP responses have a report of their own; see `response_cases`.
        if case["operation"] == "response" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        let bytes = std::fs::read(root.join(case["file"].as_str().unwrap())).unwrap();
        let input = match case["encoding"].as_str().unwrap() {
            "binary" => CredentialInput::bytes(bytes),
            _ => CredentialInput::text(String::from_utf8(bytes).unwrap()),
        };
        let mut builder = Verifier::builder().fixed_time(now);
        for key_file in case["knownKeys"].as_array().into_iter().flatten() {
            let text = std::fs::read_to_string(root.join(key_file.as_str().unwrap())).unwrap();
            builder = builder.known_keys(KnownKey::from_jwk_or_set_json(&text).unwrap());
        }
        for file in case["trustRoots"].as_array().into_iter().flatten() {
            let bytes = std::fs::read(root.join(file.as_str().unwrap())).unwrap();
            builder = builder.trust_anchors(vchecklib::TrustAnchor::from_pem_or_der(&bytes).unwrap());
        }
        let presentation = case.get("presentation").map(|expected| {
            let mut context = vchecklib::PresentationContext::new();
            if let Some(nonce) = expected["nonce"].as_str() {
                context = context.nonce(nonce);
            }
            if let Some(audience) = expected["audience"].as_str() {
                context = context.audience(audience);
            }
            if let Some(max_age) = expected["maxAge"].as_u64() {
                context = context.max_age_secs(max_age as u32);
            }
            if let Some(file) = expected["sessionTranscript"].as_str() {
                context = context.session_transcript_cbor(&std::fs::read(root.join(file)).unwrap()).unwrap();
            }
            context
        });
        let verifying = case["operation"] == "verify";
        let expect = &case["expect"];
        let mut fail = |what: String| failures.push(format!("{id}: {what}"));
        let report = if verifying {
            let verifier = builder.trust_store(trust_store(&root, case)).build().unwrap();
            let context = vchecklib::VerifyContext {
                format: None,
                presentation,
                resources: case["resources"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|resource| vchecklib::Resource {
                        url: resource["url"].as_str().unwrap().to_string(),
                        bytes: std::fs::read(root.join(resource["file"].as_str().unwrap())).unwrap(),
                        fetched_at: now - resource["age"].as_i64().unwrap(),
                    })
                    .collect(),
                human_check_confirmed: case["humanCheckConfirmed"] == true,
            };
            if let Some(urls) = expect.get("requiredResources") {
                let needed = verifier.required_resources(&input, &context);
                if &serde_json::json!(needed) != urls {
                    fail(format!("required resources {needed:?} != {urls}"));
                }
            }
            verifier.verify_blocking(&input, &policy(&case["policy"]), &context).unwrap()
        } else {
            builder.build().unwrap().inspect_blocking_with(&input, None, presentation.as_ref()).unwrap()
        };
        let json = report.to_json();
        let expected_policy = expect.get("policyId").and_then(Value::as_str).or(case["policy"]["id"].as_str());
        if json["policyId"] != expected_policy.unwrap_or(vchecklib::POLICY_INSPECT_GENERIC) {
            fail(format!("policyId {}", json["policyId"]));
        }
        if let Some(name) = expect.get("issuerName") {
            if &json["issuer"]["displayName"] != name {
                fail(format!("issuer name {} != {name}", json["issuer"]["displayName"]));
            }
        }
        let attributes = json["attributes"].as_array().unwrap();
        let attribute = |name: &str| attributes.iter().find(|a| a["id"] == name);
        if let Some(expected) = expect.get("attributes").and_then(Value::as_object) {
            if expected.is_empty() && !attributes.is_empty() {
                fail(format!("attributes reported: {}", json["attributes"]));
            }
            for (name, value) in expected {
                match attribute(name) {
                    Some(found) if &found["value"] == value => {}
                    found => fail(format!("attribute {name}: {found:?} != {value}")),
                }
            }
        }
        for name in expect["absentAttributes"].as_array().into_iter().flatten() {
            if attribute(name.as_str().unwrap()).is_some() {
                fail(format!("attribute {name} must not be reported"));
            }
        }

        if json["verdict"] != expect["verdict"] {
            fail(format!("verdict {} != {}", json["verdict"], expect["verdict"]));
        }
        if json["checks"].as_array().unwrap().len() != 10 {
            fail("report does not contain all ten checks".to_string());
        }
        if let Some(format) = expect.get("format") {
            if &json["format"] != format {
                fail(format!("format {} != {format}", json["format"]));
            }
        }
        if let Some(issuer) = expect.get("issuerId") {
            if &json["issuer"]["id"] != issuer {
                fail(format!("issuer {} != {issuer}", json["issuer"]["id"]));
            }
        }
        if let Some(source) = expect.get("issuerNameSource") {
            if &json["issuer"]["nameSource"] != source {
                fail(format!("nameSource {} != {source}", json["issuer"]["nameSource"]));
            }
        }
        if let Some(source) = expect.get("keySource") {
            if &json["signature"]["keySource"] != source {
                fail(format!("keySource {} != {source}", json["signature"]["keySource"]));
            }
        }
        if let Some(types) = expect.get("credentialTypes") {
            if &json["credentialTypes"] != types {
                fail(format!("credentialTypes {} != {types}", json["credentialTypes"]));
            }
        }
        for (check_id, expected) in expect["checks"].as_object().into_iter().flatten() {
            let (state, code) = check(&json, check_id);
            if expected[0] != state.as_str() || expected[1] != code.as_str() {
                fail(format!("check {check_id}: {state}/{code} != {expected}"));
            }
        }
        let claims = json["claims"].as_array().unwrap();
        let claim = |name: &str| claims.iter().find(|c| c["id"] == name);
        for (name, value) in expect["claims"].as_object().into_iter().flatten() {
            match claim(name) {
                Some(found) if &found["value"] == value => {}
                Some(found) => fail(format!("claim {name}: {} != {value}", found["value"])),
                None => fail(format!("claim {name} missing")),
            }
        }
        for name in expect["absentClaims"].as_array().into_iter().flatten() {
            if claim(name.as_str().unwrap()).is_some() {
                fail(format!("claim {name} must not be reported"));
            }
        }
        if let Some(integrity) = expect.get("claimIntegrity") {
            if claims.is_empty() || claims.iter().any(|c| &c["integrity"] != integrity) {
                fail(format!("claim integrity is not uniformly {integrity}"));
            }
        }
        if let Some(count) = expect.get("claimCount") {
            if claims.len() as u64 != count.as_u64().unwrap() {
                fail(format!("claim count {} != {count}", claims.len()));
            }
        }
        let embedded = json["embedded"].as_array().unwrap();
        if let Some(count) = expect.get("embedded") {
            if embedded.len() as u64 != count.as_u64().unwrap() {
                fail(format!("embedded count {} != {count}", embedded.len()));
            }
        }
        for (index, format) in expect["embeddedFormats"].as_array().into_iter().flatten().enumerate() {
            if &embedded[index]["format"] != format {
                fail(format!("embedded[{index}] format {} != {format}", embedded[index]["format"]));
            }
        }
        for (index, expected) in expect["embeddedIssuerSignature"].as_array().into_iter().flatten().enumerate() {
            let (state, code) = check(&embedded[index], "issuer_signature");
            if expected[0] != state.as_str() || expected[1] != code.as_str() {
                fail(format!("embedded[{index}] issuer_signature: {state}/{code} != {expected}"));
            }
        }
        for violation in invariant_violations(&json, verifying) {
            fail(violation);
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

fn policy(policy: &Value) -> vchecklib::Policy {
    use vchecklib::Policy;
    let mut built = match policy["id"].as_str().unwrap() {
        "student.eligibility" => Policy::student_eligibility(),
        "student.institution" => Policy::student_institution(policy["institution"].as_str().unwrap()),
        "student.person" => Policy::student_person(),
        other => panic!("unknown policy {other}"),
    };
    if policy["allowStatic"] == true {
        built = built.allow_static_credential();
    }
    if let Some(seconds) = policy["statusMaxAge"].as_u64() {
        built = built.status_max_age_secs(seconds as u32);
    }
    built
}

fn pack_keys(root: &Path, files: &Value) -> Vec<KnownKey> {
    let mut keys = Vec::new();
    for file in files.as_array().into_iter().flatten() {
        let text = std::fs::read_to_string(root.join(file.as_str().unwrap())).unwrap();
        keys.extend(KnownKey::from_jwk_or_set_json(&text).unwrap());
    }
    keys
}

fn trust_store(root: &Path, case: &Value) -> vchecklib::TrustStore {
    let mut store = vchecklib::TrustStore::new();
    for pack in case["trustPacks"].as_array().into_iter().flatten() {
        let bytes = std::fs::read(root.join(pack["file"].as_str().unwrap())).unwrap();
        let keys = pack_keys(root, &pack["keys"]);
        store.merge(vchecklib::load_trust_pack(&bytes, &keys, pack["minVersion"].as_u64()).unwrap());
    }
    for file in case["localTrust"].as_array().into_iter().flatten() {
        let text = std::fs::read_to_string(root.join(file.as_str().unwrap())).unwrap();
        store.merge(vchecklib::TrustStore::from_local_json(&text).unwrap());
    }
    store
}

/// Invariants that hold for every report, whatever the input, and for every
/// report embedded in it.
fn invariant_violations(report: &Value, verifying: bool) -> Vec<String> {
    let mut out = Vec::new();
    let claims = report["claims"].as_array().unwrap();
    if report["checks"].as_array().unwrap().len() != 10 {
        out.push("a report must contain all ten checks".to_string());
    }
    let passed = |id: &str| check(report, id).0 == "passed";
    if verifying {
        if report["verdict"] == "inspected" {
            out.push("verify must never return inspected".to_string());
        }
        let decided = report["verdict"] != "unsupported"
            && passed("format")
            && check(report, "profile_match").1 != "VERIFY_PRESENTATION_UNSUPPORTED";
        if decided && check(report, "issuer_trust").0 == "not_run" {
            out.push("verify must evaluate issuer trust".to_string());
        }
        let required = [
            "format",
            "issuer_signature",
            "disclosed_claims_integrity",
            "time_validity",
            "issuer_trust",
            "profile_match",
        ];
        if report["verdict"] == "accepted" {
            if let Some(missing) = required.iter().find(|id| !passed(id)) {
                out.push(format!("accepted although {missing} did not pass"));
            }
            if !matches!(check(report, "credential_status").0.as_str(), "passed" | "not_applicable") {
                out.push("accepted although the credential status is not settled".to_string());
            }
            if report["issuer"]["nameSource"] != "trusted_registry" {
                out.push("accepted without an issuer name from the trust store".to_string());
            }
        }
        if !passed("issuer_trust") && !report["attributes"].as_array().unwrap().is_empty() {
            out.push("attributes reported for an issuer that is not trusted".to_string());
        }
        if passed("issuer_trust") && !passed("issuer_signature") {
            out.push("issuer trusted without a verified signature".to_string());
        }
        if passed("credential_status") && !passed("issuer_trust") {
            out.push("status accepted for an issuer that is not trusted".to_string());
        }
    } else {
        if report["verdict"] == "accepted" || report["verdict"] == "incomplete" {
            out.push("inspect must never accept or return incomplete".to_string());
        }
        if check(report, "issuer_trust").0 != "not_run" {
            out.push("inspect must not evaluate issuer trust".to_string());
        }
        if !report["attributes"].as_array().unwrap().is_empty() {
            out.push("inspect must not report profile attributes".to_string());
        }
    }
    let checks = report["checks"].as_array().unwrap();
    if check(report, "format").0 != "passed" && !claims.is_empty() {
        out.push("claims reported for input that did not parse".to_string());
    }
    let any_failed = checks.iter().any(|c| c["state"] == "failed");
    if any_failed && report["verdict"] != "rejected" {
        out.push("a failed check must make the report rejected".to_string());
    }
    if report["verdict"] == "inspected" && any_failed {
        out.push("an inspected report must not contain a failed check".to_string());
    }
    if check(report, "presentation_binding").0 == "passed" && check(report, "holder_binding").0 != "passed" {
        out.push("presentation binding passed without a passed holder proof".to_string());
    }
    let certificate = &report["signature"]["certificate"];
    if (report["signature"]["keySource"] == "trusted_certificate") != (certificate["chainValidated"] == true) {
        out.push("trusted_certificate and chainValidated disagree".to_string());
    }
    let signature = check(report, "issuer_signature").0;
    let integrity = check(report, "disclosed_claims_integrity").0;
    if claims.iter().any(|c| c["integrity"] == "verified") && (signature != "passed" || integrity != "passed") {
        out.push("a claim is verified without a passed signature and integrity check".to_string());
    }
    if signature == "passed" && report["signature"]["keySource"].is_null() {
        out.push("a passed signature must name its key source".to_string());
    }
    if check(report, "holder_binding").0 == "passed"
        && signature != "passed"
        && !matches!(report["format"].as_str(), Some("jwt_vp_json" | "vp+jwt" | "ldp_vp"))
    {
        out.push("holder binding passed although the issuer signature did not".to_string());
    }
    for embedded in report["embedded"].as_array().unwrap() {
        out.extend(invariant_violations(embedded, false).into_iter().map(|v| format!("embedded: {v}")));
    }
    out
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(root().join(name)).unwrap()
}

/// A key scoped to an issuer is offered only to credentials naming that issuer.
#[test]
fn known_keys_can_be_scoped_to_an_issuer() {
    let jwks = String::from_utf8(fixture("keys/issuer-jwks.json")).unwrap();
    let input = CredentialInput::bytes(fixture("fixtures/student-id.sdjwt"));
    let inspect_with = |issuer: &str| {
        let keys = KnownKey::from_jwk_or_set_json(&jwks).unwrap().into_iter().map(|k| k.for_issuer(issuer));
        let verifier = Verifier::builder().fixed_time(1_798_243_200).known_keys(keys).build().unwrap();
        verifier.inspect_blocking(&input).unwrap()
    };
    let right = inspect_with("https://issuer.example.edu");
    assert_eq!(right.check(vchecklib::CheckId::IssuerSignature).code, vchecklib::ReasonCode::SignatureValid);
    let wrong = inspect_with("https://other-issuer.example");
    let check = wrong.check(vchecklib::CheckId::IssuerSignature);
    assert_eq!((check.state, check.code), (vchecklib::CheckState::Unknown, vchecklib::ReasonCode::KeyNotAvailable));
    assert!(wrong.claims.iter().all(|c| c.integrity == vchecklib::ClaimIntegrity::Unverified));
}

/// Certificates on a trusted path are checked against the verification time.
#[test]
fn trusted_chain_is_checked_at_verification_time() {
    let input = CredentialInput::bytes(fixture("fixtures/student-id-signer-chain.cbor"));
    let anchors = vchecklib::TrustAnchor::from_pem_or_der(&fixture("keys/root-ca.der")).unwrap();
    let code_at = |time: i64| {
        let verifier = Verifier::builder().fixed_time(time).trust_anchors(anchors.clone()).build().unwrap();
        let report = verifier.inspect_blocking(&input).unwrap();
        (report.verdict, report.check(vchecklib::CheckId::IssuerSignature).code, report.signature.key_source)
    };
    use vchecklib::{KeySource, ReasonCode, Verdict};
    assert_eq!(code_at(1_798_243_200).1, ReasonCode::SignatureValid);
    assert_eq!(code_at(1_798_243_200).2, Some(KeySource::TrustedCertificate));
    // 2001: before the certificates existed. 2100: long after they expired.
    assert_eq!(code_at(1_000_000_000), (Verdict::Rejected, ReasonCode::CertificateNotYetValid, None));
    assert_eq!(code_at(4_102_444_800), (Verdict::Rejected, ReasonCode::CertificateExpired, None));

    // Without a trust anchor the certificate is only a key container.
    let verifier = Verifier::builder().fixed_time(4_102_444_800).build().unwrap();
    let report = verifier.inspect_blocking(&input).unwrap();
    assert_eq!(report.signature.key_source, Some(KeySource::EmbeddedCertificate));
    assert_eq!(report.signature.certificate.as_ref().map(|c| c.chain_validated), Some(false));
}

/// PEM bundles and DER files load the same anchors.
#[test]
fn trust_anchors_from_pem() {
    let der = fixture("keys/root-ca.der");
    let block = String::from_utf8(fixture("keys/root-ca.pem")).unwrap();
    let pem = format!("# comment\n{block}\n{block}");
    let anchors = vchecklib::TrustAnchor::from_pem_or_der(pem.as_bytes()).unwrap();
    assert_eq!(anchors.len(), 2);
    assert_eq!(anchors[0], vchecklib::TrustAnchor::from_der(&der).unwrap());
    assert!(anchors[0].subject().contains("Example Test Root CA"));
}

/// Session values apply to the presentation handed over, never to what it contains.
#[test]
fn presentation_context_does_not_leak_into_embedded_credentials() {
    let verifier = Verifier::builder().fixed_time(1_798_243_200).build().unwrap();
    let input = CredentialInput::bytes(fixture("fixtures/student-presentation-vp11.jwt"));
    let expected = vchecklib::PresentationContext::new().nonce("n-0S6_WzA2Mj").audience("https://verifier.example.org");
    let with = verifier.inspect_blocking_with(&input, None, Some(&expected)).unwrap();
    let without = verifier.inspect_blocking(&input).unwrap();
    assert_eq!(with.check(vchecklib::CheckId::PresentationBinding).state, vchecklib::CheckState::Passed);
    assert_eq!(with.embedded, without.embedded);

    // An embedded SD-JWT VC whose key binding carries the very same nonce
    // and audience: it must still not be judged against the outer session.
    let jwks = String::from_utf8(fixture("keys/issuer-jwks.json")).unwrap();
    let keys = KnownKey::from_jwk_or_set_json(&jwks).unwrap();
    let verifier = Verifier::builder().fixed_time(1_798_243_200).known_keys(keys).build().unwrap();
    let input = CredentialInput::bytes(fixture("fixtures/student-presentation-vp11-sdjwt.jwt"));
    let with = verifier.inspect_blocking_with(&input, None, Some(&expected)).unwrap();
    let without = verifier.inspect_blocking(&input).unwrap();
    assert_eq!(with.check(vchecklib::CheckId::PresentationBinding).state, vchecklib::CheckState::Passed);
    assert_eq!(with.embedded, without.embedded);
    let inner = &with.embedded[0];
    assert_eq!(inner.check(vchecklib::CheckId::HolderBinding).state, vchecklib::CheckState::Passed);
    assert_eq!(
        inner.check(vchecklib::CheckId::PresentationBinding).code,
        vchecklib::ReasonCode::PresentationContextRequired
    );
}

/// A format hint describes the outer input only.
#[test]
fn format_hint_does_not_leak_into_embedded_credentials() {
    let verifier = Verifier::builder().fixed_time(1_798_243_200).build().unwrap();
    let input = CredentialInput::bytes(fixture("fixtures/student-presentation-vp11.jwt"));
    let hinted = verifier.inspect_blocking_as(&input, Some(vchecklib::FormatHint::Jwt)).unwrap();
    let detected = verifier.inspect_blocking(&input).unwrap();
    assert_eq!(hinted.to_json(), detected.to_json());
    assert_eq!(hinted.embedded[1].format.as_deref(), Some("ldp_vc"));
}

/// `--format mdoc` must read the same encodings as detection does.
#[test]
fn mdoc_hint_accepts_text_encodings() {
    let verifier = Verifier::builder().fixed_time(1_798_243_200).build().unwrap();
    let hint = Some(vchecklib::FormatHint::Mdoc);
    let binary =
        verifier.inspect_blocking_as(&CredentialInput::bytes(fixture("fixtures/student-id-issuer-signed.cbor")), hint);
    let text = verifier
        .inspect_blocking_as(&CredentialInput::bytes(fixture("fixtures/student-id-issuer-signed.b64u.txt")), hint);
    assert_eq!(binary.unwrap().to_json(), text.unwrap().to_json());
}

/// The report never echoes the raw credential or undisclosed material.
#[test]
fn reports_do_not_contain_raw_input() {
    let root = root();
    let text = std::fs::read_to_string(root.join("fixtures/student-id-kb.sdjwt")).unwrap();
    let keys = std::fs::read_to_string(root.join("keys/issuer-jwks.json")).unwrap();
    let verifier = Verifier::builder()
        .fixed_time(1_798_243_200)
        .known_keys(KnownKey::from_jwk_or_set_json(&keys).unwrap())
        .build()
        .unwrap();
    let json = verifier.inspect_blocking(&CredentialInput::text(text.clone())).unwrap().to_json_string();
    let text = text.trim();
    let jwt = text.split('~').next().unwrap();
    for part in jwt.split('.').chain(text.split('~').skip(1)) {
        if part.len() > 16 {
            assert!(!json.contains(part), "report contains a raw segment of the input");
        }
    }
    assert!(!json.contains("n-0S6_WzA2Mj"), "report contains the presentation nonce");
    assert!(!json.contains("S-2026-00042"), "report contains an undisclosed claim");
}

#[test]
fn async_inspect_needs_no_runtime() {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    let verifier = Verifier::builder().fixed_time(0).build().unwrap();
    let mut future = pin!(verifier.inspect(CredentialInput::text("")));
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(report)) => assert_eq!(report.verdict, vchecklib::Verdict::Rejected),
        other => panic!("inspect did not complete synchronously: {other:?}"),
    }
}

#[test]
fn limits_and_configuration() {
    let huge = "A".repeat(3 * 1024 * 1024);
    let report = Verifier::offline().inspect_blocking(&CredentialInput::text(huge)).unwrap();
    assert_eq!(report.verdict, vchecklib::Verdict::Rejected);
    assert_eq!(report.check(vchecklib::CheckId::Format).code, vchecklib::ReasonCode::InputTooLarge);

    assert!(Verifier::builder().clock_skew_secs(86_400).build().is_err());
}

/// A trust pack that cannot be relied on is an error, never a store that
/// silently trusts less.
#[test]
fn trust_packs_that_do_not_load() {
    use vchecklib::TrustPackError as E;
    let root = root();
    let manifest: Value = serde_json::from_slice(&fixture("manifest.json")).unwrap();
    let cases = manifest["trustPackErrors"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for case in cases {
        let bytes = fixture(case["file"].as_str().unwrap());
        let keys = pack_keys(&root, &case["keys"]);
        let error = vchecklib::load_trust_pack(&bytes, &keys, case["minVersion"].as_u64()).unwrap_err();
        let kind = match error {
            E::Malformed(_) => "malformed",
            E::SignatureInvalid => "signature_invalid",
            E::UnsupportedAlgorithm => "unsupported_algorithm",
            E::UnsupportedSchema(_) => "unsupported_schema",
            E::Rollback { .. } => "rollback",
            E::Invalid(_) => "invalid",
        };
        assert_eq!(kind, case["error"], "{}: {error}", case["id"]);
    }
}

#[test]
fn trust_pack_identity() {
    let root = root();
    let keys = pack_keys(&root, &serde_json::json!(["keys/pack-signer-jwk.json"]));
    let store = vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, Some(7)).unwrap();
    let packs = store.packs();
    assert_eq!((packs[0].pack_id.as_str(), packs[0].version), ("example-students", 7));
    assert_eq!(packs[0].signer_fingerprint.as_deref().map(str::len), Some(43));
    assert_eq!(packs[0].source.as_deref(), Some("https://trust.example.org/packs/example-students"));

    // An older pack never replaces a newer one with the same id.
    let old = vchecklib::load_trust_pack(&fixture("trust/students-expired.pack.jwt"), &keys, None).unwrap();
    let mut merged = store.clone();
    merged.merge(old);
    assert_eq!(merged.packs()[0].version, 7);
}

/// The asynchronous `verify` fetches what is missing through the resolver,
/// and only that.
#[test]
fn verify_fetches_status_lists_through_the_resolver() {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use vchecklib::{CheckId, ReasonCode, ResolveError, ResolveFuture, ResourceResolver, Verdict, VerifyContext};

    struct Files {
        asked: Mutex<Vec<String>>,
        fail: bool,
    }
    impl ResourceResolver for Files {
        fn fetch<'a>(&'a self, url: &'a str) -> ResolveFuture<'a> {
            self.asked.lock().unwrap().push(url.to_string());
            let result = if self.fail { Err(ResolveError("offline".into())) } else { Ok(fixture("status/list-1.jwt")) };
            Box::pin(std::future::ready(result))
        }
    }

    let root = root();
    let keys = pack_keys(&root, &serde_json::json!(["keys/pack-signer-jwk.json"]));
    let store = vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, None).unwrap();
    let presentation =
        vchecklib::PresentationContext::new().nonce("n-0S6_WzA2Mj").audience("https://verifier.example.org");
    let run = |file: &str, fail: bool| {
        let files = Arc::new(Files { asked: Mutex::new(Vec::new()), fail });
        let verifier = Verifier::builder()
            .fixed_time(1_798_243_200)
            .trust_store(store.clone())
            .resolver(files.clone())
            .build()
            .unwrap();
        let context = VerifyContext { presentation: Some(presentation.clone()), ..Default::default() };
        let policy = vchecklib::Policy::student_eligibility();
        let mut future = pin!(verifier.verify(CredentialInput::bytes(fixture(file)), &policy, context));
        let Poll::Ready(Ok(report)) = future.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("verify did not complete");
        };
        let asked = files.asked.lock().unwrap().clone();
        (report.verdict, report.check(CheckId::CredentialStatus).code, asked)
    };
    let url = "https://issuer.example.edu/statuslists/1".to_string();
    assert_eq!(
        run("verify/status-valid.sdjwt", false),
        (Verdict::Accepted, ReasonCode::StatusValid, vec![url.clone()])
    );
    assert_eq!(run("verify/status-revoked.sdjwt", false).0, Verdict::Rejected);
    assert_eq!(
        run("verify/status-valid.sdjwt", true),
        (Verdict::Incomplete, ReasonCode::StatusResourceRequired, vec![url])
    );
    // No status reference, a plain-http reference, an untrusted issuer: nothing is fetched.
    for file in ["verify/student.sdjwt", "verify/status-http.sdjwt", "verify/status-untrusted-issuer.sdjwt"] {
        assert!(run(file, false).2.is_empty(), "{file}");
    }
}

/// Base64url without padding; enough for the JSON parts of the fixtures.
fn b64url(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => continue,
        };
        bits = (bits << 6) | u32::from(v);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// The payload of a compact JWS.
fn jws_payload(jws: &str) -> Value {
    serde_json::from_slice(&b64url(jws.split('.').nth(1).unwrap_or(""))).unwrap_or(Value::Null)
}

/// Every string below `value` whose key is one of `keys`.
fn strings_at(value: &Value, keys: &[&str], out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if keys.contains(&key.as_str()) {
                    match child {
                        Value::String(s) => out.push(s.clone()),
                        Value::Array(items) => out.extend(items.iter().filter_map(Value::as_str).map(str::to_string)),
                        _ => {}
                    }
                }
                strings_at(child, keys, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| strings_at(item, keys, out)),
        _ => {}
    }
}

/// Everything a `verify` report or the CLI output must not repeat, read from
/// the fixtures themselves: raw segments of the credential, the trust pack
/// and the status list, digests of undisclosed claims, the holder's and the
/// registered public keys, the pack signer's key, the bits of the status
/// list, and the session values.
fn must_not_appear(root: &Path, credential: &str) -> Vec<(&'static str, String)> {
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap().trim().to_string();
    let pack = read("trust/students.pack.jwt");
    let list = read("status/list-1.jwt");
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for (what, source) in [("credential", credential), ("trust pack", pack.as_str()), ("status list", list.as_str())] {
        out.extend(source.split(['.', '~']).filter(|part| part.len() > 16).map(|part| (what, part.to_string())));
    }
    let mut found = Vec::new();
    let parts: Vec<&str> = credential.trim().split('~').collect();
    let payload = jws_payload(parts[0]);
    // Digests of claims that were not disclosed, and the holder's key.
    strings_at(&payload, &["_sd"], &mut found);
    strings_at(&payload["cnf"], &["x", "y"], &mut found);
    if let Some(key_binding) = parts.last().filter(|part| part.contains('.')) {
        strings_at(&jws_payload(key_binding), &["sd_hash", "nonce"], &mut found);
    }
    assert!(found.len() >= 3, "the credential fixture has no digests or holder key to look for");
    out.extend(found.drain(..).map(|s| ("credential content", s)));
    strings_at(&jws_payload(&pack), &["x", "y", "certificates"], &mut found);
    let signer: Value = serde_json::from_str(&read("keys/pack-signer-jwk.json")).unwrap();
    strings_at(&signer, &["x", "y"], &mut found);
    assert!(found.len() >= 4, "the trust pack fixture has no key material to look for");
    out.extend(found.drain(..).map(|s| ("trust pack key material", s)));
    strings_at(&jws_payload(&list), &["lst"], &mut found);
    assert_eq!(found.len(), 1, "the status list fixture has no bit string");
    out.extend(found.drain(..).map(|s| ("status list bits", s)));
    out.push(("nonce", "n-0S6_WzA2Mj".to_string()));
    out.push(("audience", "verifier.example.org".to_string()));
    out.push(("undisclosed claim", "S-2026-00042".to_string()));
    out
}

/// Every string in a JSON value, with the path it was found at.
fn all_strings(value: &Value, path: String, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(s) => out.push((path, s.clone())),
        Value::Array(items) => {
            items.iter().enumerate().for_each(|(i, item)| all_strings(item, format!("{path}[{i}]"), out));
        }
        Value::Object(map) => {
            map.iter().for_each(|(key, child)| all_strings(child, format!("{path}.{key}"), out));
        }
        _ => {}
    }
}

/// `verify` reports are as sparing as `inspect` reports. They hold nothing
/// of the credential, the trust pack or the status list beyond what the
/// report schema names, no session values, and claim values only where a
/// claim or an attribute is reported.
#[test]
fn verify_reports_do_not_contain_raw_input() {
    let root = root();
    let keys = pack_keys(&root, &serde_json::json!(["keys/pack-signer-jwk.json"]));
    let store = vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, None).unwrap();
    let verifier = Verifier::builder().fixed_time(1_798_243_200).trust_store(store).build().unwrap();
    let context = |human_check_confirmed: bool| vchecklib::VerifyContext {
        presentation: Some(
            vchecklib::PresentationContext::new().nonce("n-0S6_WzA2Mj").audience("https://verifier.example.org"),
        ),
        resources: vec![vchecklib::Resource {
            url: "https://issuer.example.edu/statuslists/1".to_string(),
            bytes: fixture("status/list-1.jwt"),
            fetched_at: 1_798_243_100,
        }],
        human_check_confirmed,
        ..Default::default()
    };
    let eligibility = vchecklib::Policy::student_eligibility;
    let person = vchecklib::Policy::student_person;
    let base = ["institution", "student_eligibility"];
    // file, policy, human check, verdict, the code of one check, claims, attributes
    #[allow(clippy::type_complexity)]
    let cases: [(&str, fn() -> vchecklib::Policy, bool, &str, (&str, &str), &[&str], &[&str]); 6] = [
        (
            "verify/student.sdjwt",
            person,
            true,
            "accepted",
            ("human_check", "HUMAN_CHECK_CONFIRMED"),
            &["institution", "student_eligibility", "full_name"],
            &["fullName", "institution", "studentEligibility"],
        ),
        (
            "verify/student.sdjwt",
            person,
            false,
            "incomplete",
            ("human_check", "HUMAN_CHECK_REQUIRED"),
            &["institution", "student_eligibility", "full_name"],
            &["fullName", "institution", "studentEligibility"],
        ),
        (
            "verify/status-valid.sdjwt",
            eligibility,
            false,
            "accepted",
            ("credential_status", "STATUS_VALID"),
            &base,
            &["institution", "studentEligibility"],
        ),
        (
            "verify/status-revoked.sdjwt",
            eligibility,
            false,
            "rejected",
            ("credential_status", "STATUS_REVOKED"),
            &base,
            &["institution", "studentEligibility"],
        ),
        ("verify/forged.sdjwt", eligibility, false, "rejected", ("issuer_signature", "SIGNATURE_INVALID"), &base, &[]),
        (
            "verify/unregistered-issuer.sdjwt",
            eligibility,
            false,
            "incomplete",
            ("issuer_trust", "ISSUER_NOT_TRUSTED"),
            &base,
            &[],
        ),
    ];
    for (file, policy, confirmed, verdict, (check_id, code), claims, attributes) in cases {
        let input = fixture(file);
        let report =
            verifier.verify_blocking(&CredentialInput::bytes(input.clone()), &policy(), &context(confirmed)).unwrap();
        let json = report.to_json_string();
        let value: Value = serde_json::from_str(&json).unwrap();
        // The case exercises the path it is meant to.
        assert_eq!(value["verdict"], verdict, "{file}");
        assert_eq!(check(&value, check_id).1, code, "{file}");

        // Exactly the disclosed claims, and exactly the attributes of the profile.
        let ids = |key: &str| -> Vec<String> {
            let mut ids: Vec<String> =
                value[key].as_array().unwrap().iter().map(|entry| entry["id"].as_str().unwrap().to_string()).collect();
            ids.sort();
            ids
        };
        let sorted = |expected: &[&str]| {
            let mut expected: Vec<String> = expected.iter().map(|id| id.to_string()).collect();
            expected.sort();
            expected
        };
        assert_eq!(ids("claims"), sorted(claims), "{file}: claims");
        assert_eq!(ids("attributes"), sorted(attributes), "{file}: attributes");
        assert!(value["claims"].as_array().unwrap().iter().all(|claim| claim["disclosed"] == true), "{file}");

        // Nothing of the inputs, neither in the JSON text nor in any string
        // value (where it could hide behind JSON escaping).
        let mut strings = Vec::new();
        all_strings(&value, String::new(), &mut strings);
        for (what, secret) in must_not_appear(&root, &String::from_utf8_lossy(&input)) {
            assert!(!json.contains(&secret), "{file}: the report contains {what}: {secret}");
            for (path, text) in &strings {
                assert!(!text.contains(&secret), "{file}: {path} contains {what}: {secret}");
            }
        }
        for forbidden_key in ["cnf", "jwk", "x5c", "_sd", "sd_hash", "lst"] {
            assert!(!json.contains(&format!("\"{forbidden_key}\"")), "{file}: the report has a {forbidden_key} member");
        }

        // A claim value appears where a claim or an attribute is reported,
        // and nowhere else: not in a check detail, not in the signature.
        let values: Vec<String> = value["claims"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|claim| claim["value"].as_str())
            .filter(|text| text.chars().count() >= 4)
            .map(str::to_string)
            .collect();
        assert!(!values.is_empty(), "{file}: no claim value to look for");
        for (path, text) in &strings {
            let reported = path.starts_with(".claims[") || path.starts_with(".attributes[");
            // The issuer's registered name comes from the trust pack.
            if reported || path == ".issuer.displayName" {
                continue;
            }
            for claim_value in &values {
                assert!(!text.contains(claim_value), "{file}: {path} repeats the claim value {claim_value:?}");
            }
        }

        // Attributes repeat only claims the report lists as disclosed and verified.
        for attribute in value["attributes"].as_array().unwrap() {
            let claim = value["claims"]
                .as_array()
                .unwrap()
                .iter()
                .find(|claim| claim["id"] == attribute["claim"])
                .unwrap_or_else(|| panic!("{file}: attribute without a claim"));
            assert_eq!(claim["value"], attribute["value"], "{file}");
            assert_eq!(claim["integrity"], "verified", "{file}");
        }
    }

    // A status list that was not supplied is named by `required_resources`,
    // not spelled out in the report.
    let report = verifier
        .verify_blocking(
            &CredentialInput::bytes(fixture("verify/status-valid.sdjwt")),
            &eligibility(),
            &vchecklib::VerifyContext::default(),
        )
        .unwrap();
    let json = report.to_json_string();
    assert!(json.contains("STATUS_RESOURCE_REQUIRED"));
    assert!(!json.contains("statuslists"), "the report repeats the status list URL");
}

fn resources(root: &Path, case: &Value, now: i64) -> Vec<vchecklib::Resource> {
    case["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|resource| vchecklib::Resource {
            url: resource["url"].as_str().unwrap().to_string(),
            bytes: std::fs::read(root.join(resource["file"].as_str().unwrap())).unwrap(),
            fetched_at: now - resource["age"].as_i64().unwrap(),
        })
        .collect()
}

fn response_input(body: String) -> vchecklib::ResponseInput {
    if body.trim_start().starts_with('{') {
        vchecklib::ResponseInput::Json(body)
    } else {
        vchecklib::ResponseInput::Form(body)
    }
}

/// OpenID4VP responses of the manifest, each against its stored transaction.
#[test]
fn response_cases() {
    let root = root();
    let manifest: Value = serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    let now = manifest["nowUnix"].as_i64().unwrap();
    let cases: Vec<&Value> =
        manifest["cases"].as_array().unwrap().iter().filter(|case| case["operation"] == "response").collect();
    assert!(cases.len() >= 30, "manifest has unexpectedly few response cases");
    let mut failures = Vec::new();
    for case in cases {
        response_case(&root, case, now, &mut failures);
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// Responses captured from wallets other people wrote
/// (test-vectors/interop), each at the time it was received.
#[test]
fn interop_response_cases() {
    let root = root();
    let manifest: Value = serde_json::from_slice(&std::fs::read(root.join("interop/manifest.json")).unwrap()).unwrap();
    let cases = manifest["cases"].as_array().unwrap();
    assert!(cases.len() >= 10, "interop manifest has unexpectedly few cases");
    let fetching = cases.iter().filter(|case| case["expect"]["resourcesToFetch"] != serde_json::json!([])).count();
    assert!(fetching >= 7, "interop cases that name a status list");
    let mut failures = Vec::new();
    for case in cases {
        assert_eq!(case["operation"], "response", "{}", case["id"]);
        response_case(&root, case, case["nowUnix"].as_i64().unwrap(), &mut failures);
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// One response case: the report, the state of the transaction, and that a
/// second attempt is a replay.
fn response_case(root: &Path, case: &Value, now: i64, failures: &mut Vec<String>) {
    let id = case["id"].as_str().unwrap();
    let expect = &case["expect"];
    let mut fail = |what: String| failures.push(format!("{id}: {what}"));
    let verifier = Verifier::builder().fixed_time(now).trust_store(trust_store(root, case)).build().unwrap();
    let stored = String::from_utf8(fixture(case["transaction"].as_str().unwrap())).unwrap();
    let mut transaction = vchecklib::Transaction::from_json(&stored).unwrap();
    let was_used = transaction.is_used();
    let input = response_input(String::from_utf8(fixture(case["file"].as_str().unwrap())).unwrap());
    let context = vchecklib::VerifyContext {
        resources: resources(root, case, now),
        human_check_confirmed: case["humanCheckConfirmed"] == true,
        ..Default::default()
    };
    // What a host learns it has to fetch, before it has fetched anything.
    if let Some(urls) = expect.get("resourcesToFetch") {
        let nothing = vchecklib::VerifyContext { resources: Vec::new(), ..context.clone() };
        let needed = verifier.response_required_resources(&transaction, &input, &nothing);
        if &serde_json::json!(needed) != urls {
            fail(format!("resources to fetch {needed:?} != {urls}"));
        }
    }
    if let Some(urls) = expect.get("requiredResources") {
        let needed = verifier.response_required_resources(&transaction, &input, &context);
        if &serde_json::json!(needed) != urls {
            fail(format!("required resources {needed:?} != {urls}"));
        }
        if transaction.is_used() != was_used {
            fail("asking for resources used the transaction up".into());
        }
    }
    let policy = policy(&case["policy"]);
    let report = verifier.verify_response_blocking(&mut transaction, &input, &policy, &context).unwrap();
    let json = report.to_json();
    if json["verdict"] != expect["verdict"] || json["code"] != expect["code"] {
        fail(format!("{}/{} != {}/{}", json["verdict"], json["code"], expect["verdict"], expect["code"]));
    }
    if json["schemaVersion"] != 1 || json["kind"] != "openid4vp_response" || json["policyId"] != case["policy"]["id"] {
        fail("report header".into());
    }
    if transaction.is_used() != (expect["transactionUsed"] == true) {
        fail(format!("transaction used: {}", transaction.is_used()));
    }
    let credentials = json["credentials"].as_array().unwrap();
    let expected = expect["credentials"].as_array().unwrap();
    if credentials.len() != expected.len() {
        fail(format!("{} credentials reported, {} expected", credentials.len(), expected.len()));
        return;
    }
    for (got, want) in credentials.iter().zip(expected) {
        let name = format!("credential {}#{}", got["queryId"], got["index"]);
        if got["queryId"] != want["queryId"] || got["index"] != want["index"] {
            fail(format!("{name}: expected {}#{}", want["queryId"], want["index"]));
        }
        if let Some(ids) = want.get("claimIds") {
            let disclosed: Vec<&Value> = got["report"]["claims"].as_array().unwrap().iter().map(|c| &c["id"]).collect();
            if &serde_json::json!(disclosed) != ids {
                fail(format!("{name}: claims {disclosed:?} != {ids}"));
            }
        }
        if got["report"]["verdict"] != want["verdict"] {
            fail(format!("{name}: verdict {} != {}", got["report"]["verdict"], want["verdict"]));
        }
        // `null`: not stated, because it depends on checks a failed signature leaves open.
        if !want["query"].is_null() && got["query"]["code"] != want["query"] {
            fail(format!("{name}: query {} != {}", got["query"]["code"], want["query"]));
        }
        if !want["queryState"].is_null() && got["query"]["state"] != want["queryState"] {
            fail(format!("{name}: query state {} != {}", got["query"]["state"], want["queryState"]));
        }
        // A note on a part of the query that was not evaluated.
        if let Some(part) = want["queryDetail"].as_str() {
            if !got["query"]["detail"].as_str().is_some_and(|detail| detail.contains(part)) {
                fail(format!("{name}: query detail {} does not name {part}", got["query"]["detail"]));
            }
        }
        for (check_id, pair) in want["checks"].as_object().unwrap() {
            let (state, code) = check(&got["report"], check_id);
            if pair[0] != state.as_str() || pair[1] != code.as_str() {
                fail(format!("{name}: {check_id}: {state}/{code} != {pair}"));
            }
        }
        for violation in invariant_violations(&got["report"], true) {
            fail(format!("{name}: {violation}"));
        }
    }
    // The verdicts agree with the credentials: accepted only if every
    // credential is, and never accepted with nothing presented.
    let all_accepted = !credentials.is_empty()
        && credentials.iter().all(|c| c["report"]["verdict"] == "accepted" && c["query"]["state"] == "passed");
    if json["verdict"] == "accepted" && !all_accepted {
        fail("accepted although a credential is not".into());
    }
    // Session values and raw presentations stay out of the report.
    let text = report.to_json_string();
    for secret in [transaction.nonce(), transaction.state().unwrap_or("n/a"), "S-2026-00042"] {
        if text.contains(secret) {
            fail(format!("the report contains {secret}"));
        }
    }
    // Whatever the first outcome, a second attempt is a replay.
    if transaction.is_used() {
        let again = verifier.verify_response_blocking(&mut transaction, &input, &policy, &context).unwrap();
        if again.code != vchecklib::ReasonCode::TransactionAlreadyUsed || again.verdict != vchecklib::Verdict::Rejected
        {
            fail(format!("second attempt: {}", again.code.as_str()));
        }
    }
}

/// The request the SDK writes, and the round trip through a stored transaction.
#[test]
fn presentation_request() {
    use vchecklib::{Policy, PresentationRequest, ReasonCode, ResponseInput, Transaction, Verdict, VerifyContext};
    let root = root();
    let keys = pack_keys(&root, &serde_json::json!(["keys/pack-signer-jwk.json"]));
    let store = vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, None).unwrap();
    let verifier = Verifier::builder().fixed_time(1_798_243_200).trust_store(store).build().unwrap();
    let request = || PresentationRequest {
        client_id: Some("redirect_uri:https://verifier.example.org/response".into()),
        response_uri: "https://verifier.example.org/response".into(),
        // The fixtures answered here are not encrypted; openid4vp_haip.rs covers the default.
        encrypt_response: Some(false),
        ..Default::default()
    };

    // The query asks for what the policy needs and nothing else.
    let transaction = verifier.start_presentation(&Policy::student_eligibility(), request()).unwrap();
    let golden: Value = serde_json::from_slice(&fixture("openid4vp/query-eligibility.json")).unwrap();
    assert_eq!(transaction.query().to_json(), golden);
    let text = transaction.query().to_json_string();
    assert!(!text.contains("full_name") && !text.contains("student_number") && !text.contains("portrait"));
    let person = verifier.start_presentation(&Policy::student_person(), request()).unwrap().query().to_json_string();
    assert!(person.contains("full_name") && person.contains("portrait") && !person.contains("student_number"));
    let one = verifier.start_presentation(&Policy::student_institution("example-university-did"), request());
    assert!(one.is_err(), "an issuer without SD-JWT VC or mdoc credentials cannot be asked");
    let static_ok = Policy::student_eligibility().allow_static_credential();
    let unbound = verifier.start_presentation(&static_ok, request()).unwrap().query().to_json_string();
    assert!(unbound.contains("\"require_cryptographic_holder_binding\":false"));

    // An issuer registered by certificate alone is also named by the key
    // identifier of its authority. The query above does not do that: its
    // issuers are registered with a key as well, which no authority covers.
    assert!(!text.contains("trusted_authorities"));
    let college = Policy::student_institution("shared-root-college");
    let named = verifier.start_presentation(&college, request()).unwrap();
    let by_authority: Value = serde_json::from_slice(&fixture("openid4vp/query-authority.json")).unwrap();
    assert_eq!(named.query().to_json(), by_authority);
    let unnamed = PresentationRequest { trusted_authorities: Some(false), ..request() };
    let unnamed = verifier.start_presentation(&college, unnamed).unwrap().query().to_json_string();
    assert!(!unnamed.contains("trusted_authorities") && unnamed.contains("student_eligibility"));
    let pki = String::from_utf8(fixture("trust/pki.json")).unwrap();
    let pki = Verifier::builder()
        .fixed_time(1_798_243_200)
        .trust_store(vchecklib::TrustStore::from_local_json(&pki).unwrap())
        .build()
        .unwrap();
    // What is written for each kind of registered certificate: for a CA,
    // root or intermediate, the identifier of its own key; for a pinned
    // signer certificate, the identifier of the authority it names.
    let written = |certificate: &str, extra: &str| {
        let certificate = vchecklib_core_b64(&fixture(certificate));
        let text = String::from_utf8(fixture("trust/pki.json")).unwrap();
        let mut pack: Value = serde_json::from_str(&text).unwrap();
        pack["issuers"][0]["certificates"] = serde_json::json!([certificate]);
        if !extra.is_empty() {
            pack["issuers"][0]["keys"] = serde_json::from_slice::<Value>(&fixture(extra)).unwrap()["keys"].clone();
        }
        let store = vchecklib::TrustStore::from_local_json(&pack.to_string()).unwrap();
        let verifier = Verifier::builder().fixed_time(1_798_243_200).trust_store(store).build().unwrap();
        let query = verifier.start_presentation(&Policy::student_eligibility(), request()).unwrap().query().to_json();
        query["credentials"][0]["trusted_authorities"].clone()
    };
    let aki = |id: &str| serde_json::json!([{"type": "aki", "values": [id]}]);
    assert_eq!(written("keys/intermediate-ca-aki.der", ""), aki("w0-z86LfmZECKsQ6WCLx05b4t_Q"));
    assert_eq!(written("keys/issuer-es256-signer-aki-cert.der", ""), aki("rEzZSS79catzFuWXBL3wcSRoDTM"));
    // Nothing to name: a certificate without the extension, an issuer that is also registered by key.
    assert!(written("keys/issuer-es256-signer-cert.der", "").is_null());
    assert!(written("keys/intermediate-ca.der", "").is_null());
    assert!(written("keys/intermediate-ca-aki.der", "keys/issuer-jwks.json").is_null());
    let by_authority: Value = serde_json::from_slice(&fixture("openid4vp/query-authority-pki.json")).unwrap();
    let asked = pki.start_presentation(&Policy::student_eligibility(), request()).unwrap();
    assert_eq!(asked.query().to_json(), by_authority);

    // Nonce and state are fresh for every request.
    let other = verifier.start_presentation(&Policy::student_eligibility(), request()).unwrap();
    assert_ne!(transaction.nonce(), other.nonce());
    assert_ne!(transaction.state(), other.state());
    assert_eq!(transaction.nonce().len(), 48);
    assert_eq!(transaction.expires_at(), 1_798_243_200 + 300);

    // The request carries the same values as the transaction.
    let parameters = transaction.request_parameters();
    assert_eq!(parameters["response_type"], "vp_token");
    assert_eq!(parameters["response_mode"], "direct_post");
    assert_eq!(parameters["nonce"], transaction.nonce());
    assert_eq!(parameters["state"], transaction.state().unwrap());
    assert_eq!(parameters["dcql_query"], golden);
    assert!(parameters["client_metadata"]["vp_formats_supported"]["mso_mdoc"].is_object());
    let url = transaction.request_url("openid4vp://");
    assert!(url.contains(&format!("&nonce={}&", transaction.nonce())));

    // A query that makes every credential optional is not answered by nothing.
    let optional = vchecklib::DcqlQuery::parse(
        r#"{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["https://credentials.example.edu/student_id"]}}],
            "credential_sets":[{"options":[["a"]],"required":false}]}"#,
    )
    .unwrap();
    let mut nothing = verifier
        .start_presentation(&Policy::student_eligibility(), PresentationRequest { query: Some(optional), ..request() })
        .unwrap();
    let body = format!("vp_token=%7B%7D&state={}", nothing.state().unwrap());
    let empty = verifier
        .verify_response_blocking(
            &mut nothing,
            &ResponseInput::Form(body),
            &Policy::student_eligibility(),
            &VerifyContext::default(),
        )
        .unwrap();
    assert_eq!(empty.verdict, Verdict::Rejected);
    assert_eq!(empty.code, ReasonCode::ResponseRequiredCredentialMissing);

    // A mismatched client identifier is refused before anything is shown.
    let wrong = PresentationRequest { client_id: Some("redirect_uri:https://other.example/cb".into()), ..request() };
    assert!(verifier.start_presentation(&Policy::student_eligibility(), wrong).is_err());

    // Stored, loaded, answered once; the stored copy then refuses a replay.
    let fixed = PresentationRequest {
        nonce: Some("n-0S6_WzA2Mj-openid4vp-1".into()),
        state: Some("state-7f3a9c2e4b1d8a60".into()),
        ..request()
    };
    let started = Verifier::builder()
        .fixed_time(1_798_243_200 - 60)
        .trust_store(vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, None).unwrap())
        .build()
        .unwrap()
        .start_presentation(&Policy::student_eligibility(), fixed)
        .unwrap();
    let mut loaded = Transaction::from_json(&started.to_json_string()).unwrap();
    assert_eq!(loaded, started);
    let body = ResponseInput::Form(String::from_utf8(fixture("openid4vp/response-sdjwt.txt")).unwrap());
    let policy = Policy::student_eligibility();
    let context = vchecklib::VerifyContext::default();
    let first = verifier.verify_response_blocking(&mut loaded, &body, &policy, &context).unwrap();
    assert_eq!(first.verdict, Verdict::Accepted);
    let mut stored_again = Transaction::from_json(&loaded.to_json_string()).unwrap();
    let second = verifier.verify_response_blocking(&mut stored_again, &body, &policy, &context).unwrap();
    assert_eq!((second.verdict, second.code.as_str()), (Verdict::Rejected, "TRANSACTION_ALREADY_USED"));
    assert!(second.credentials.is_empty());
}

/// Standard base64, as a trust pack holds a certificate.
fn vchecklib_core_b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |acc, b| (acc << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
