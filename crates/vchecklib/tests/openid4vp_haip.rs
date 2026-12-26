//! Signed requests and encrypted responses, end to end: the verifier makes
//! the request with a key it generates, and a wallet written here against
//! `ring` (not against the SDK's own JOSE code) answers it.

use serde_json::{json, Value};
use vchecklib::{
    CryptoProvider, Policy, PresentationRequest, PublicKey, ReasonCode, RequestSigner, ResponseInput, RingProvider,
    SignatureAlgorithm, Transaction, Verdict, Verifier, VerifyContext,
};

const NOW: i64 = 1_798_243_200;
const RESPONSE_URI: &str = "https://verifier.example.org/response";
const REQUEST_URI: &str = "https://verifier.example.org/request/1";

#[path = "support/wallet.rs"]
mod wallet;
use wallet::{encrypt, fixture, presentation, text, unb64};

fn trust() -> vchecklib::TrustStore {
    let keys = vchecklib::KnownKey::from_jwk_or_set_json(&text("keys/pack-signer-jwk.json")).unwrap();
    vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, None).unwrap()
}

fn signer() -> RequestSigner {
    RequestSigner::from_pem(&text("keys/verifier-es256.pem"), &text("keys/verifier-chain.pem")).unwrap()
}

fn verifier() -> Verifier {
    Verifier::builder().fixed_time(NOW).trust_store(trust()).request_signer(signer()).build().unwrap()
}

fn haip_request() -> PresentationRequest {
    PresentationRequest {
        response_uri: RESPONSE_URI.into(),
        request_uri: Some(REQUEST_URI.into()),
        ..Default::default()
    }
}

#[test]
fn haip_request_and_encrypted_response() {
    let verifier = verifier();
    let policy = Policy::student_eligibility();
    let transaction = verifier.start_presentation(&policy, haip_request()).unwrap();

    // The client identifier is the hash of the certificate, as computed by the fixture generator.
    assert_eq!(transaction.client_id(), text("keys/verifier-client-id.txt").trim());
    assert!(transaction.is_response_encrypted());
    let parameters = transaction.request_parameters();
    assert_eq!(parameters["response_mode"], "direct_post.jwt");
    let metadata = &parameters["client_metadata"];
    assert_eq!(metadata["encrypted_response_enc_values_supported"], json!(["A128GCM", "A256GCM"]));
    let jwk = &metadata["jwks"]["keys"][0];
    assert_eq!((&jwk["alg"], &jwk["use"], &jwk["crv"]), (&json!("ECDH-ES"), &json!("enc"), &json!("P-256")));
    assert!(jwk.get("d").is_none(), "the request must not carry the private key");
    // A key per request.
    let other = verifier.start_presentation(&policy, haip_request()).unwrap();
    assert_ne!(other.request_parameters()["client_metadata"]["jwks"], metadata["jwks"]);

    // The URL only points at the request object.
    let url = transaction.request_url("haip-vp://");
    assert_eq!(
        url,
        format!(
            "haip-vp://?client_id={}&request_uri=https%3A%2F%2Fverifier.example.org%2Frequest%2F1",
            transaction.client_id().replace(':', "%3A")
        )
    );

    // The request object: signed by the key of the certificate it carries.
    let object = verifier.request_object(&transaction, None).unwrap();
    let parts: Vec<&str> = object.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: Value = serde_json::from_slice(&unb64(parts[0])).unwrap();
    assert_eq!((&header["alg"], &header["typ"]), (&json!("ES256"), &json!("oauth-authz-req+jwt")));
    assert_eq!(header["x5c"].as_array().unwrap().len(), 1);
    assert_eq!(unb64(header["x5c"][0].as_str().unwrap()), fixture("keys/verifier-san-cert.der"));
    assert!(!header["x5c"][0].as_str().unwrap().contains(['-', '_']), "x5c is standard base64");
    let key: Value = serde_json::from_str(&text("keys/verifier-jwk.json")).unwrap();
    let key = PublicKey::EcP256 { x: unb64(key["x"].as_str().unwrap()), y: unb64(key["y"].as_str().unwrap()) };
    let signed = format!("{}.{}", parts[0], parts[1]);
    RingProvider.verify(SignatureAlgorithm::Es256, &key, signed.as_bytes(), &unb64(parts[2])).unwrap();
    let claims: Value = serde_json::from_slice(&unb64(parts[1])).unwrap();
    for (name, value) in &parameters {
        assert_eq!(&claims[name], value, "{name}");
    }
    assert_eq!(claims["aud"], "https://self-issued.me/v2");
    assert_eq!(claims["exp"], NOW + 300);
    assert!(claims.get("wallet_nonce").is_none());
    // POST to the request URI: the wallet's nonce is signed into the request.
    let posted = verifier
        .request_object(&transaction, Some("wallet_metadata=%7B%7D&wallet_nonce=qPmxiNFCR3QTm19POc8u"))
        .unwrap();
    let claims: Value = serde_json::from_slice(&unb64(posted.split('.').nth(1).unwrap())).unwrap();
    assert_eq!(claims["wallet_nonce"], "qPmxiNFCR3QTm19POc8u");
    // Whatever string the wallet chose is echoed (5.10); a body that cannot be read is refused.
    let spaced = verifier.request_object(&transaction, Some("wallet%5Fnonce=a%20b%2Bc")).unwrap();
    let claims: Value = serde_json::from_slice(&unb64(spaced.split('.').nth(1).unwrap())).unwrap();
    assert_eq!(claims["wallet_nonce"], "a b+c");
    assert!(verifier.request_object(&transaction, Some("wallet_nonce=%zz")).is_err());
    assert!(verifier.request_object(&transaction, Some("wallet_nonce=a&wallet_nonce=b")).is_err());
    assert!(verifier.request_object(&transaction, Some("wallet_metadata=%7B%7D")).unwrap().split('.').count() == 3);

    // What is stored holds the private key; what is printed for debugging does not.
    let stored = transaction.to_json_string();
    let stored_value: Value = serde_json::from_str(&stored).unwrap();
    let d = stored_value["responseEncryptionKey"]["d"].as_str().unwrap();
    assert_eq!(unb64(d).len(), 32);
    assert!(!format!("{transaction:?}").contains(d));
    assert!(!url.contains(d));
    for part in object.split('.').take(2) {
        assert!(!String::from_utf8_lossy(&unb64(part)).contains(d), "the request object must not carry the key");
    }
    assert_eq!(transaction.response_key_id(), jwk["kid"].as_str());

    // The wallet answers; the host loads the stored transaction and verifies.
    let payload = json!({"vp_token": {"student_0": [presentation(&transaction, NOW)]}, "state": transaction.state()});
    let body = ResponseInput::Form(encrypt(&transaction, &payload));
    let context = VerifyContext::default();

    // Presentations in the clear are refused, and cost the attempt.
    let mut in_the_clear = Transaction::from_json(&stored).unwrap();
    let clear = ResponseInput::Json(payload.to_string());
    let refused = verifier.verify_response_blocking(&mut in_the_clear, &clear, &policy, &context).unwrap();
    assert_eq!((refused.verdict, refused.code), (Verdict::Rejected, ReasonCode::ResponseNotEncrypted));
    assert!(refused.credentials.is_empty());

    // A response encrypted for another request does not use this one up.
    let mut another = other.clone();
    let stray = verifier.verify_response_blocking(&mut another, &body, &policy, &context).unwrap();
    assert_eq!((stray.verdict, stray.code), (Verdict::Rejected, ReasonCode::ResponseDecryptionFailed));
    assert!(!another.is_used());
    assert!(verifier.response_required_resources(&another, &body, &context).is_empty());

    let mut loaded = Transaction::from_json(&stored).unwrap();
    assert_eq!(loaded, transaction);
    let report = verifier.verify_response_blocking(&mut loaded, &body, &policy, &context).unwrap();
    assert_eq!(
        (report.verdict, report.code),
        (Verdict::Accepted, ReasonCode::ResponseSatisfiesRequest),
        "{:?}",
        report.detail
    );
    assert!(loaded.is_used());
    assert!(!report.to_json().to_string().contains(d));
    // What is stored from now on can no longer decrypt the response.
    let spent = loaded.to_json_string();
    assert!(!spent.contains(d) && !spent.contains("\"d\""), "{spent}");
    assert!(loaded.is_response_encrypted());
    let mut reloaded = Transaction::from_json(&spent).unwrap();
    assert_eq!(reloaded, loaded);
    let replayed = verifier.verify_response_blocking(&mut reloaded, &body, &policy, &context).unwrap();
    assert_eq!(replayed.code, ReasonCode::TransactionAlreadyUsed);
    let replay = verifier.verify_response_blocking(&mut loaded, &body, &policy, &context).unwrap();
    assert_eq!(replay.code, ReasonCode::TransactionAlreadyUsed);
    // No request object for a transaction that was answered.
    assert!(verifier.request_object(&loaded, None).is_err());

    // From the deadline on the request object is no longer served: it would be expired.
    let at =
        |now: i64| Verifier::builder().fixed_time(now).trust_store(trust()).request_signer(signer()).build().unwrap();
    assert!(at(NOW + 299).request_object(&transaction, None).is_ok());
    assert!(at(NOW + 300).request_object(&transaction, None).is_err());
    transaction.request_object(&signer(), None, &RingProvider).unwrap();
}

#[test]
fn defaults_and_refusals() {
    let policy = Policy::student_eligibility();
    let message = |result: Result<Transaction, vchecklib::RequestError>| result.unwrap_err().to_string();

    // Without a signer: unsigned, by value, and still encrypted.
    let plain = Verifier::builder().fixed_time(NOW).trust_store(trust()).build().unwrap();
    let unsigned = PresentationRequest { response_uri: RESPONSE_URI.into(), ..Default::default() };
    let transaction = plain.start_presentation(&policy, unsigned.clone()).unwrap();
    assert_eq!(transaction.client_id(), format!("redirect_uri:{RESPONSE_URI}"));
    assert!(transaction.is_response_encrypted() && transaction.request_uri().is_none());
    assert!(transaction.request_url("openid4vp://").contains("response_mode=direct_post.jwt"));
    assert!(plain.request_object(&transaction, None).is_err());
    let off = PresentationRequest { encrypt_response: Some(false), ..unsigned.clone() };
    let transaction = plain.start_presentation(&policy, off).unwrap();
    assert_eq!(transaction.request_parameters()["response_mode"], "direct_post");
    assert!(transaction.request_parameters()["client_metadata"].get("jwks").is_none());
    assert!(!transaction.to_json_string().contains("responseEncryptionKey"));
    // A request URI means a signed request, which needs the signer.
    assert!(message(plain.start_presentation(&policy, haip_request())).contains("request signer"));
    let hashed = PresentationRequest { client_id: Some(text("keys/verifier-client-id.txt").trim().into()), ..unsigned };
    assert!(message(plain.start_presentation(&policy, hashed)).contains("signed request"));

    // With a signer: the wallet has to fetch the request somewhere.
    let signing = verifier();
    let nowhere = PresentationRequest { request_uri: None, ..haip_request() };
    assert!(message(signing.start_presentation(&policy, nowhere)).contains("request_uri"));
    // An x509_hash identifier that is not the signer's certificate.
    let wrong = PresentationRequest {
        client_id: Some("x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk".into()),
        ..haip_request()
    };
    assert!(message(signing.start_presentation(&policy, wrong)).contains("x509_hash"));
    // x509_san_dns: the response URI must be on that host.
    let san = |name: &str| PresentationRequest { client_id: Some(format!("x509_san_dns:{name}")), ..haip_request() };
    assert!(signing.start_presentation(&policy, san("verifier.example.org")).is_ok());
    assert!(message(signing.start_presentation(&policy, san("other.example.org"))).contains("x509_san_dns"));
    // ... and the name must be in the certificate.
    let elsewhere = PresentationRequest {
        client_id: Some("x509_san_dns:other.example.org".into()),
        response_uri: "https://other.example.org/response".into(),
        ..haip_request()
    };
    assert!(message(signing.start_presentation(&policy, elsewhere)).contains("subjectAltName"));
    // POST to the request URI is announced in the URL.
    let post = PresentationRequest { request_uri_post: true, ..haip_request() };
    let transaction = signing.start_presentation(&policy, post).unwrap();
    assert!(transaction.request_url("openid4vp://").ends_with("&request_uri_method=post"));

    // Signers that wallets would turn down are refused when the verifier is built.
    let build = |key: &str, chain: &str| {
        let signer = RequestSigner::from_pem(&text(key), &text(chain)).unwrap();
        Verifier::builder().request_signer(signer).build().map(|_| ()).map_err(|e| e.to_string())
    };
    assert!(build("keys/holder-es256.pem", "keys/verifier-chain.pem").unwrap_err().contains("does not belong"));
    assert!(build("keys/issuer-es256.pem", "keys/issuer-es256-cert.pem").unwrap_err().contains("self-signed"));
    assert!(build("keys/issuer-ed25519.pem", "keys/verifier-chain.pem").unwrap_err().contains("P-256"));
    assert!(RequestSigner::from_pem(&text("keys/verifier-es256.pem"), "").is_err());
}
