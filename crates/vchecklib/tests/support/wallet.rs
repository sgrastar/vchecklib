//! A wallet for tests, written against `ring` rather than the SDK's own
//! JOSE code: it presents the student credential of the fixtures with a
//! holder proof for a given transaction, and encrypts the response.
#![allow(dead_code)]

use ring::{aead, agreement, digest, rand};
use serde_json::{json, Value};
use std::path::PathBuf;
use vchecklib::{CryptoProvider, PublicKey, RingProvider, SignatureAlgorithm, Transaction};

pub fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn text(name: &str) -> String {
    String::from_utf8(fixture(name)).unwrap()
}

pub fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = u32::from(chunk[0]) << 16
            | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

/// Base64url or standard base64, padding ignored.
pub fn unb64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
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

/// The wallet: a student credential with a holder proof for this request.
pub fn presentation(transaction: &Transaction, now: i64) -> String {
    presentation_of("openid4vp/response-sdjwt.txt", transaction, now)
}

/// The same with the credential of another fixture response, such as
/// `openid4vp/response-status.txt`, whose credential names a status list.
pub fn presentation_of(response: &str, transaction: &Transaction, now: i64) -> String {
    present(response, transaction.client_id(), transaction.nonce(), now)
}

/// What a wallet reads out of a signed request object, after checking that
/// the key of the certificate in its header signed it. Nothing here comes
/// from the verifier's transaction.
pub fn request_claims(object: &str) -> Value {
    let parts: Vec<&str> = object.split('.').collect();
    assert_eq!(parts.len(), 3, "a request object is a compact JWS");
    let header: Value = serde_json::from_slice(&unb64(parts[0])).unwrap();
    assert_eq!((&header["alg"], &header["typ"]), (&json!("ES256"), &json!("oauth-authz-req+jwt")));
    assert_eq!(unb64(header["x5c"][0].as_str().unwrap()), fixture("keys/verifier-san-cert.der"));
    // The public key of that certificate, as the fixture generator read it.
    let key: Value = serde_json::from_str(&text("keys/verifier-jwk.json")).unwrap();
    let key = PublicKey::EcP256 { x: unb64(key["x"].as_str().unwrap()), y: unb64(key["y"].as_str().unwrap()) };
    let signed = format!("{}.{}", parts[0], parts[1]);
    RingProvider.verify(SignatureAlgorithm::Es256, &key, signed.as_bytes(), &unb64(parts[2])).unwrap();
    serde_json::from_slice(&unb64(parts[1])).unwrap()
}

/// The wallet's whole answer to a request object: the credential of a
/// fixture response for the first credential query, bound to `client_id`
/// and `nonce` and encrypted to the key of `client_metadata`, all as the
/// request object states them.
pub fn answer_request(response: &str, claims: &Value, now: i64) -> String {
    assert_eq!((&claims["response_type"], &claims["response_mode"]), (&json!("vp_token"), &json!("direct_post.jwt")));
    let presented = present(response, claims["client_id"].as_str().unwrap(), claims["nonce"].as_str().unwrap(), now);
    let query = claims["dcql_query"]["credentials"][0]["id"].as_str().unwrap();
    let mut payload = json!({"vp_token": {query: [presented]}});
    if !claims["state"].is_null() {
        payload["state"] = claims["state"].clone();
    }
    encrypt_to(&claims["client_metadata"], &payload)
}

fn present(response: &str, client_id: &str, nonce: &str, now: i64) -> String {
    let body = text(response);
    let token = body.trim().split('&').find_map(|pair| pair.strip_prefix("vp_token=")).unwrap();
    let token: Value = serde_json::from_str(&percent_decode(token)).unwrap();
    let presented = token["student_0"][0].as_str().unwrap();
    // Everything up to and including the last `~`: the SD-JWT without its Key Binding JWT.
    let sd_jwt = &presented[..=presented.rfind('~').unwrap()];
    let header = b64(br#"{"alg":"ES256","typ":"kb+jwt"}"#);
    let claims = json!({
        "iat": now, "aud": client_id, "nonce": nonce,
        "sd_hash": b64(digest::digest(&digest::SHA256, sd_jwt.as_bytes()).as_ref()),
    });
    let input = format!("{header}.{}", b64(claims.to_string().as_bytes()));
    let holder =
        unb64(text("keys/holder-es256.pem").lines().filter(|l| !l.starts_with("-----")).collect::<String>().as_str());
    let signature = RingProvider.sign_es256(&holder, input.as_bytes()).unwrap();
    format!("{sd_jwt}{input}.{}", b64(&signature))
}

pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            out.push(u8::from_str_radix(&text[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// The wallet: encrypt `payload` to the key the request advertises.
pub fn encrypt(transaction: &Transaction, payload: &Value) -> String {
    encrypt_to(&transaction.request_parameters()["client_metadata"], payload)
}

/// The same from the `client_metadata` of a request.
pub fn encrypt_to(metadata: &Value, payload: &Value) -> String {
    let jwk = &metadata["jwks"]["keys"][0];
    let enc = metadata["encrypted_response_enc_values_supported"][1].as_str().unwrap().to_string();
    assert_eq!(enc, "A256GCM");
    let mut peer = vec![4u8];
    peer.extend(unb64(jwk["x"].as_str().unwrap()));
    peer.extend(unb64(jwk["y"].as_str().unwrap()));

    let random = rand::SystemRandom::new();
    let ephemeral = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &random).unwrap();
    let public = ephemeral.compute_public_key().unwrap();
    let public = public.as_ref();
    let header = json!({
        "alg": "ECDH-ES", "enc": enc, "kid": jwk["kid"],
        "epk": {"kty": "EC", "crv": "P-256", "x": b64(&public[1..33]), "y": b64(&public[33..])},
    });
    let protected = b64(header.to_string().as_bytes());
    let key =
        agreement::agree_ephemeral(ephemeral, &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer), |z| {
            // RFC 7518 4.6.2: round 1 || Z || AlgorithmID || PartyUInfo || PartyVInfo || keydatalen.
            let mut input = vec![0, 0, 0, 1];
            input.extend_from_slice(z);
            input.extend_from_slice(&(enc.len() as u32).to_be_bytes());
            input.extend_from_slice(enc.as_bytes());
            input.extend_from_slice(&[0; 8]);
            input.extend_from_slice(&256u32.to_be_bytes());
            digest::digest(&digest::SHA256, &input).as_ref().to_vec()
        })
        .unwrap();
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap());
    let iv = [7u8; 12];
    let mut data = payload.to_string().into_bytes();
    let tag = key
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(protected.as_bytes()),
            &mut data,
        )
        .unwrap();
    format!("response={protected}..{}.{}.{}", b64(&iv), b64(&data), b64(tag.as_ref()))
}
