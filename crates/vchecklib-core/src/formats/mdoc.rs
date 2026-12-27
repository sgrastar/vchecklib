//! ISO/IEC 18013-5 mdoc: `IssuerSigned`, `Document` and `DeviceResponse`.
//!
//! Implemented here: issuer data authentication (section 9.1.2) — the
//! `issuerAuth` COSE_Sign1, the Mobile Security Object, the per-element
//! digests and the validity window — and mdoc ECDSA / EdDSA authentication
//! (section 9.1.3.6): the `deviceSignature` over the DeviceAuthentication
//! structure, when the caller supplies the SessionTranscript of the session.
//! mdoc MAC authentication needs the reader's ephemeral private key and is
//! reported as not supported. Device-signed data elements are not listed as
//! claims.

use super::cbor::{self, Cbor, Node};
use super::common::{self, SigState};
use super::cose::{self, CoseAlgorithm};
use crate::b64;
use crate::crypto::HashAlgorithm;
use crate::error::{Fail, PResult};
use crate::inspect::Ctx;
use crate::keys::{self, Candidates};
use crate::report::{CheckId, CheckState, Claim, ReasonCode, Report, ReportBuilder, Validity};
use crate::time;
use serde_json::{json, Map, Value};
use std::collections::HashSet;

pub(crate) const FORMAT: &str = "mso_mdoc";
pub(crate) const PROFILE: &str = "iso-18013-5-2021";

fn malformed(detail: &str) -> Fail {
    Fail::malformed(ReasonCode::MalformedMdoc, detail)
}

/// JSON rendering of an element value for the report. Byte strings and
/// unknown tags are wrapped in a tagged object so that they cannot be
/// mistaken for text.
fn to_json(node: &Node<'_>) -> Value {
    match &node.value {
        Cbor::Int(i) => match (i64::try_from(*i), u64::try_from(*i)) {
            (Ok(v), _) => json!(v),
            (_, Ok(v)) => json!(v),
            _ => json!(i.to_string()),
        },
        Cbor::Bytes(bytes) => json!({"_type": "bytes", "length": bytes.len(), "base64url": b64::url_encode(bytes)}),
        Cbor::Text(text) => json!(text),
        Cbor::Array(items) => Value::Array(items.iter().map(to_json).collect()),
        Cbor::Map(entries) => {
            let mut map = Map::new();
            let mut collision = false;
            for (key, value) in entries {
                let name = match &key.value {
                    Cbor::Text(t) => (*t).to_string(),
                    Cbor::Int(i) => i.to_string(),
                    _ => format!("0x{}", key.raw.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                };
                collision |= map.insert(name, to_json(value)).is_some();
            }
            if collision {
                // Distinct CBOR keys (say the integer 1 and the text "1") would
                // share a JSON member name. Keep every entry instead of
                // silently dropping one.
                let entries: Vec<Value> = entries.iter().map(|(k, v)| json!([to_json(k), to_json(v)])).collect();
                return json!({"_type": "map", "entries": entries});
            }
            Value::Object(map)
        }
        // tdate (0), epoch time (1) and full-date (1004) read naturally as their content.
        Cbor::Tag(0 | 1 | 1004, inner) => to_json(inner),
        Cbor::Tag(tag, inner) => json!({"_type": "tag", "tag": tag, "value": to_json(inner)}),
        Cbor::Bool(v) => json!(v),
        Cbor::Float(v) => serde_json::Number::from_f64(*v).map(Value::Number).unwrap_or(Value::Null),
        Cbor::Null | Cbor::Undefined | Cbor::Simple(_) => Value::Null,
    }
}

/// A `tdate`: tag 0 wrapping an RFC 3339 text string.
fn tdate(node: Option<&Node<'_>>) -> Option<i64> {
    match &node?.value {
        Cbor::Tag(0, inner) => time::parse_rfc3339(inner.as_text()?),
        _ => None,
    }
}

struct Mso<'a> {
    doc_type: &'a str,
    digest_algorithm: HashAlgorithm,
    value_digests: &'a Node<'a>,
    validity: Validity,
    validity_malformed: bool,
    status: Option<crate::status::StatusRef>,
}

fn parse_mso<'a>(mso: &'a Node<'a>) -> PResult<Mso<'a>> {
    if mso.as_map().is_none() {
        return Err(malformed("the MobileSecurityObject is not a map"));
    }
    let version = mso.get("version").and_then(Node::as_text).ok_or_else(|| malformed("MSO version is missing"))?;
    if version != "1.0" {
        return Err(Fail::unsupported(ReasonCode::UnsupportedMdocVersion, "only MSO version 1.0 is supported"));
    }
    let digest_algorithm = match mso.get("digestAlgorithm").and_then(Node::as_text) {
        Some("SHA-256") => HashAlgorithm::Sha256,
        Some("SHA-384") => HashAlgorithm::Sha384,
        Some("SHA-512") => HashAlgorithm::Sha512,
        Some(_) => {
            return Err(Fail::unsupported(
                ReasonCode::UnsupportedDigestAlgorithm,
                "the MSO digestAlgorithm is not SHA-256, SHA-384 or SHA-512",
            ))
        }
        None => return Err(malformed("MSO digestAlgorithm is missing")),
    };
    let value_digests = mso
        .get("valueDigests")
        .filter(|n| n.as_map().is_some())
        .ok_or_else(|| malformed("MSO valueDigests is missing"))?;
    let doc_type = mso.get("docType").and_then(Node::as_text).ok_or_else(|| malformed("MSO docType is missing"))?;
    if mso.get("deviceKeyInfo").and_then(|d| d.get("deviceKey")).is_none() {
        return Err(malformed("MSO deviceKeyInfo.deviceKey is missing"));
    }
    let info = mso.get("validityInfo");
    let signed = tdate(info.and_then(|i| i.get("signed")));
    let valid_from = tdate(info.and_then(|i| i.get("validFrom")));
    let valid_until = tdate(info.and_then(|i| i.get("validUntil")));
    Ok(Mso {
        doc_type,
        digest_algorithm,
        value_digests,
        validity: Validity { issued_at: signed, not_before: valid_from, expires_at: valid_until },
        // All three are mandatory in ValidityInfo.
        validity_malformed: signed.is_none() || valid_from.is_none() || valid_until.is_none(),
        status: mso.get("status").map(status_reference),
    })
}

/// The `Status` structure of an MSO (ISO/IEC 18013-5 second edition; Token
/// Status List section 6.3). The `certificate` an issuer may add to
/// `status_list` is not used: the list has to be signed by a key or under a
/// certificate that the trust store registers for the issuer.
fn status_reference(status: &Node<'_>) -> crate::status::StatusRef {
    use crate::status::StatusRef;
    // A map of at least one mechanism, each named by a text string.
    let named = |entries: &[(Node<'_>, Node<'_>)]| {
        !entries.is_empty() && entries.iter().all(|(key, _)| key.as_text().is_some())
    };
    if !status.as_map().is_some_and(named) {
        return StatusRef::Malformed("the MSO status is not a map of named status mechanisms");
    }
    let Some(list) = status.get("status_list") else {
        return StatusRef::Unsupported("the MSO status uses a mechanism other than status_list");
    };
    let index = list.get("idx").and_then(Node::as_int).and_then(|idx| u64::try_from(idx).ok());
    match (index, list.get("uri").and_then(Node::as_text)) {
        (Some(index), Some(uri)) => StatusRef::TokenStatusList { uri: uri.to_string(), index },
        _ => StatusRef::Malformed("status_list needs an unsigned integer idx and a text string uri"),
    }
}

struct Element<'a> {
    namespace: &'a str,
    identifier: &'a str,
    value: &'a Node<'a>,
}

/// Outcome of checking the presented elements against the MSO digests.
enum DigestCheck {
    Ok,
    NoElements,
    Failed(ReasonCode, &'static str),
}

/// Parse `IssuerNameSpaces` and compare every `IssuerSignedItemBytes` with
/// its digest in the MSO. The digest input is the tagged item exactly as
/// received (`#6.24(bstr .cbor IssuerSignedItem)`), section 9.1.2.5.
fn check_elements<'a>(
    name_spaces: Option<&'a Node<'a>>,
    decoded_items: &'a [Vec<Node<'a>>],
    mso: &Mso<'a>,
    ctx: &Ctx<'_>,
) -> PResult<(Vec<Element<'a>>, DigestCheck)> {
    let Some(name_spaces) = name_spaces else {
        return Ok((Vec::new(), DigestCheck::NoElements));
    };
    let entries = name_spaces.as_map().ok_or_else(|| malformed("nameSpaces is not a map"))?;
    let mut elements = Vec::new();
    let mut check = DigestCheck::Ok;
    for ((namespace, items), decoded) in entries.iter().zip(decoded_items) {
        let namespace = namespace.as_text().ok_or_else(|| malformed("a namespace is not a text string"))?;
        let items = items.as_array().ok_or_else(|| malformed("a namespace does not map to an array"))?;
        let digests = mso.value_digests.get(namespace);
        let mut seen_ids = HashSet::new();
        let mut seen_names = HashSet::new();
        for (item, inner) in items.iter().zip(decoded) {
            let digest_id =
                inner.get("digestID").and_then(Node::as_int).ok_or_else(|| malformed("digestID is missing"))?;
            let identifier = inner
                .get("elementIdentifier")
                .and_then(Node::as_text)
                .ok_or_else(|| malformed("elementIdentifier is missing"))?;
            let value = inner.get("elementValue").ok_or_else(|| malformed("elementValue is missing"))?;
            if inner.get("random").and_then(Node::as_bytes).is_none() {
                return Err(malformed("random is missing"));
            }
            if !seen_ids.insert(digest_id) || !seen_names.insert(identifier) {
                return Err(malformed("a digestID or elementIdentifier is repeated within a namespace"));
            }
            let expected = digests.and_then(|d| d.get_int(digest_id)).and_then(Node::as_bytes);
            match expected {
                None => {
                    check = DigestCheck::Failed(
                        ReasonCode::DigestMissing,
                        "a presented element has no digest in the signed MobileSecurityObject",
                    );
                }
                Some(expected) => {
                    if ctx.crypto.digest(mso.digest_algorithm, item.raw) != expected {
                        check = DigestCheck::Failed(
                            ReasonCode::DigestMismatch,
                            "a presented element does not match its digest in the signed MobileSecurityObject",
                        );
                    }
                }
            }
            elements.push(Element { namespace, identifier, value });
        }
    }
    if elements.is_empty() && matches!(check, DigestCheck::Ok) {
        check = DigestCheck::NoElements;
    }
    Ok((elements, check))
}

/// Decode the tag-24 wrapped items of every namespace up front, so that the
/// decoded nodes outlive the element list borrowed from them.
fn decode_items<'a>(name_spaces: Option<&Node<'a>>, ctx: &Ctx<'_>) -> PResult<Vec<Vec<Node<'a>>>> {
    let Some(entries) = name_spaces.and_then(Node::as_map) else {
        return Ok(Vec::new());
    };
    entries
        .iter()
        .map(|(_, items)| {
            items
                .as_array()
                .ok_or_else(|| malformed("a namespace does not map to an array"))?
                .iter()
                .map(|item| {
                    let bytes = item.embedded_cbor().ok_or_else(|| malformed("an element is not #6.24(bstr)"))?;
                    let inner = cbor::decode(bytes, &ctx.options.limits)?;
                    if inner.as_map().is_none() {
                        return Err(malformed("an IssuerSignedItem is not a map"));
                    }
                    Ok(inner)
                })
                .collect()
        })
        .collect()
}

fn document(
    outer_doc_type: Option<&str>,
    issuer_signed: &Node<'_>,
    device_signed: Option<&Node<'_>>,
    ctx: &Ctx<'_>,
    b: &mut ReportBuilder,
) -> PResult<()> {
    let limits = &ctx.options.limits;
    b.format(FORMAT, PROFILE);
    let issuer_auth = issuer_signed.get("issuerAuth").ok_or_else(|| malformed("issuerAuth is missing"))?;
    let sign1 = cose::parse_sign1(issuer_auth, limits)?;
    let payload = sign1.payload.ok_or_else(|| malformed("issuerAuth has a detached payload"))?;

    // The payload is MobileSecurityObjectBytes = #6.24(bstr .cbor MobileSecurityObject).
    let wrapped = cbor::decode(payload, limits)?;
    let mso_bytes = wrapped.embedded_cbor().ok_or_else(|| malformed("the issuerAuth payload is not #6.24(bstr)"))?;
    let mso_node = cbor::decode(mso_bytes, limits)?;
    let mso = parse_mso(&mso_node)?;

    let name_spaces = issuer_signed.get("nameSpaces");
    let decoded = decode_items(name_spaces, ctx)?;
    let (elements, digest_check) = check_elements(name_spaces, &decoded, &mso, ctx)?;

    b.set(CheckId::Format, CheckState::Passed, ReasonCode::FormatRecognized);
    b.report.credential_types = vec![mso.doc_type.to_string()];

    // Issuer signature over Sig_structure, with the leaf of x5chain or a known key.
    b.report.signature.algorithm = Some(sign1.algorithm.name());
    let sig = match sign1.algorithm {
        CoseAlgorithm::Unsupported(_) => {
            b.set_detail(
                CheckId::IssuerSignature,
                CheckState::Unknown,
                ReasonCode::AlgorithmUnsupported,
                Some("the COSE signature algorithm is not supported by this build"),
            );
            SigState::Unverified
        }
        CoseAlgorithm::Supported(alg) => {
            let mut candidates =
                Candidates { keys: keys::known(&ctx.options.known_keys, None, None), problems: Vec::new() };
            keys::from_chain(&sign1.x5chain, ctx, &mut candidates);
            let message = cose::sig_structure(sign1.protected, b"", payload);
            common::record_issuer_signature(ctx, b, alg, &candidates, &message, sign1.signature)
        }
    };

    // Element digests and docType consistency.
    let doc_type_mismatch = outer_doc_type.is_some_and(|outer| outer != mso.doc_type);
    let elements_ok = match digest_check {
        _ if doc_type_mismatch => {
            b.set_detail(
                CheckId::DisclosedClaimsIntegrity,
                CheckState::Failed,
                ReasonCode::DocTypeMismatch,
                Some("the document docType differs from the docType in the signed MobileSecurityObject"),
            );
            false
        }
        DigestCheck::Failed(code, detail) => {
            b.set_detail(CheckId::DisclosedClaimsIntegrity, CheckState::Failed, code, Some(detail));
            false
        }
        DigestCheck::NoElements => {
            b.set_detail(
                CheckId::DisclosedClaimsIntegrity,
                CheckState::NotApplicable,
                ReasonCode::NotEvaluated,
                Some("no data elements were presented"),
            );
            true
        }
        DigestCheck::Ok => {
            common::record_integrity(b, sig, ReasonCode::DigestsValid);
            true
        }
    };

    common::record_time(ctx, b, mso.validity, mso.validity_malformed);
    common::record_status(b, mso.status);

    // Device authentication (section 9.1.3) is bound to the session.
    if let Some(device_signed) = device_signed {
        let doc_type = outer_doc_type.unwrap_or(mso.doc_type);
        let (state, code, detail) = device_auth(device_signed, &mso_node, doc_type, sig, ctx);
        b.set_detail(CheckId::HolderBinding, state, code, Some(detail));
        // The device signature covers the SessionTranscript, so the two
        // checks stand or fall together.
        match state {
            CheckState::Passed => b.set_detail(
                CheckId::PresentationBinding,
                CheckState::Passed,
                ReasonCode::PresentationBindingValid,
                Some("the device signature covers the supplied SessionTranscript"),
            ),
            CheckState::Failed if code == ReasonCode::HolderProofInvalid => b.set_detail(
                CheckId::PresentationBinding,
                CheckState::Failed,
                ReasonCode::HolderProofInvalid,
                Some("the device signature does not cover the supplied SessionTranscript"),
            ),
            _ => b.set_detail(
                CheckId::PresentationBinding,
                CheckState::Unknown,
                ReasonCode::PresentationContextRequired,
                Some("binding to the session is established only by a verified device signature over its SessionTranscript"),
            ),
        }
    } else {
        b.set(CheckId::PresentationBinding, CheckState::NotApplicable, ReasonCode::NoPresentation);
        b.set_detail(
            CheckId::HolderBinding,
            CheckState::Unknown,
            ReasonCode::HolderProofNotPresented,
            Some("the credential is bound to a device key, but no device authentication was presented"),
        );
    }

    if elements_ok {
        let integrity = sig.integrity();
        b.report.claims = elements
            .iter()
            .map(|e| Claim {
                id: format!("{}/{}", e.namespace, e.identifier),
                value: to_json(e.value),
                disclosed: true,
                selectively_disclosed: true,
                integrity,
            })
            .collect();
    }
    Ok(())
}

/// `DeviceAuthenticationBytes` (section 9.1.3.4):
/// `#6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript, DocType, DeviceNameSpacesBytes])`.
/// The transcript and the namespaces are inserted exactly as received.
fn device_authentication_bytes(session_transcript: &[u8], doc_type: &str, device_name_spaces: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(64 + session_transcript.len() + device_name_spaces.len());
    cbor::write_head(&mut inner, 4, 4);
    cbor::write_text(&mut inner, "DeviceAuthentication");
    inner.extend_from_slice(session_transcript);
    cbor::write_text(&mut inner, doc_type);
    inner.extend_from_slice(device_name_spaces);
    let mut out = Vec::with_capacity(inner.len() + 12);
    cbor::write_head(&mut out, 6, 24);
    cbor::write_bytes(&mut out, &inner);
    out
}

/// Verify `deviceSigned.deviceAuth` against the device key in the MSO.
/// Returns the `holder_binding` result.
fn device_auth(
    device_signed: &Node<'_>,
    mso: &Node<'_>,
    doc_type: &str,
    issuer_signature: SigState,
    ctx: &Ctx<'_>,
) -> (CheckState, ReasonCode, &'static str) {
    let failed = |code, detail| (CheckState::Failed, code, detail);
    let unknown = |code, detail| (CheckState::Unknown, code, detail);

    let name_spaces = device_signed.get("nameSpaces").filter(|n| n.embedded_cbor().is_some());
    let auth = device_signed.get("deviceAuth").filter(|n| n.as_map().is_some());
    let (Some(name_spaces), Some(auth)) = (name_spaces, auth) else {
        return failed(ReasonCode::HolderProofMalformed, "deviceSigned lacks nameSpaces (#6.24 bstr) or deviceAuth");
    };
    let Some(signature) = auth.get("deviceSignature") else {
        return if auth.get("deviceMac").is_some() {
            unknown(
                ReasonCode::DeviceMacNotSupported,
                "the device authenticated with a MAC, which can only be checked with the reader's session key",
            )
        } else {
            failed(ReasonCode::HolderProofMalformed, "deviceAuth carries neither deviceSignature nor deviceMac")
        };
    };
    let Some(transcript) = ctx.options.presentation.as_ref().and_then(|p| p.session_transcript.as_deref()) else {
        return unknown(
            ReasonCode::DeviceAuthNotVerified,
            "DeviceAuth is present but can only be verified with the SessionTranscript of the presentation",
        );
    };
    let sign1 = match cose::parse_sign1(signature, &ctx.options.limits) {
        Ok(sign1) => sign1,
        Err(fail) if fail.unsupported => return unknown(fail.code, "the deviceSignature uses an unsupported feature"),
        Err(_) => return failed(ReasonCode::HolderProofMalformed, "deviceSignature is not a valid COSE_Sign1"),
    };
    let alg = match sign1.algorithm {
        CoseAlgorithm::Supported(alg) => alg,
        CoseAlgorithm::Unsupported(_) => {
            return unknown(ReasonCode::AlgorithmUnsupported, "the deviceSignature algorithm is not supported")
        }
    };
    let device_key = mso.get("deviceKeyInfo").and_then(|info| info.get("deviceKey"));
    if device_key.is_some_and(|key| !cose::key_permits(key, alg)) {
        return failed(
            ReasonCode::KeyAlgorithmMismatch,
            "the device key is restricted to another algorithm or does not permit verification",
        );
    }
    let key = match device_key.map(cose::public_key) {
        Some(Ok(key)) => key,
        Some(Err(ReasonCode::KeyTypeUnsupported)) => {
            return unknown(ReasonCode::KeyTypeUnsupported, "the device key type is not supported")
        }
        _ => return failed(ReasonCode::KeyInvalid, "the device key in the MobileSecurityObject is malformed"),
    };
    let authentication = device_authentication_bytes(transcript, doc_type, name_spaces.raw);
    // The payload is detached (nil); an attached one must be the same bytes.
    if sign1.payload.is_some_and(|attached| attached != authentication) {
        return failed(
            ReasonCode::HolderProofInvalid,
            "deviceSignature carries a payload other than DeviceAuthentication",
        );
    }
    let candidate = keys::ResolvedKey {
        key,
        alg: None,
        source: crate::report::KeySource::CallerSupplied,
        bound_to_issuer: true,
        certificate: None,
        origin: None,
        authority_key_ids: Vec::new(),
    };
    let message = cose::sig_structure(sign1.protected, b"", &authentication);
    match keys::verify_any(ctx.crypto, alg, &[candidate], &message, sign1.signature) {
        keys::Outcome::Valid(_) if issuer_signature == SigState::Verified => (
            CheckState::Passed,
            ReasonCode::HolderProofValid,
            "the device signature verifies with the device key in the signed MobileSecurityObject",
        ),
        // The device key is only as trustworthy as the issuer signature over the MSO.
        keys::Outcome::Valid(_) => unknown(
            ReasonCode::HolderKeyNotAuthenticated,
            "the device signature verifies with the device key, but the issuer signature that vouches for that key was not verified",
        ),
        keys::Outcome::KeyMismatch => {
            failed(ReasonCode::KeyAlgorithmMismatch, "the device key does not match the deviceSignature algorithm")
        }
        keys::Outcome::AlgorithmUnsupported => {
            unknown(ReasonCode::AlgorithmUnsupported, "the deviceSignature algorithm is not supported")
        }
        keys::Outcome::Invalid | keys::Outcome::NoKey => failed(
            ReasonCode::HolderProofInvalid,
            "the device signature does not verify with the device key over the supplied SessionTranscript",
        ),
    }
}

fn device_response(root: &Node<'_>, ctx: &Ctx<'_>, b: &mut ReportBuilder) -> PResult<()> {
    b.format(FORMAT, PROFILE);
    if root.get("version").and_then(Node::as_text) != Some("1.0") {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedMdocVersion,
            "only DeviceResponse version 1.0 is supported",
        ));
    }
    let documents = match root.get("documents") {
        Some(node) => node.as_array().ok_or_else(|| malformed("documents is not an array"))?,
        None => &[],
    };
    if documents.is_empty() {
        return Err(malformed("the DeviceResponse contains no documents"));
    }
    if documents.len() > ctx.options.limits.max_embedded_credentials {
        return Err(Fail::malformed(ReasonCode::LimitExceeded, "too many documents in the DeviceResponse"));
    }
    let parts = |doc: &'_ Node<'_>| -> PResult<()> {
        if doc.get("docType").and_then(Node::as_text).is_none() || doc.get("issuerSigned").is_none() {
            return Err(malformed("a document lacks docType or issuerSigned"));
        }
        Ok(())
    };
    for doc in documents {
        parts(doc)?;
    }
    if let [doc] = documents {
        return document(
            doc.get("docType").and_then(Node::as_text),
            doc.get("issuerSigned").unwrap(),
            doc.get("deviceSigned"),
            ctx,
            b,
        );
    }

    // Several documents: one embedded report each.
    let mut embedded: Vec<Report> = Vec::with_capacity(documents.len());
    for doc in documents {
        let mut inner = ReportBuilder::new(ctx.options.now);
        let outcome = document(
            doc.get("docType").and_then(Node::as_text),
            doc.get("issuerSigned").unwrap(),
            doc.get("deviceSigned"),
            ctx,
            &mut inner,
        );
        match outcome {
            Ok(()) => crate::inspect::finish_parsed(&mut inner),
            Err(fail) => inner = crate::inspect::failed_report(ctx.options.now, inner, fail),
        }
        embedded.push(inner.report);
    }
    b.set(CheckId::Format, CheckState::Passed, ReasonCode::FormatRecognized);
    b.report.embedded = embedded;
    for id in [
        CheckId::IssuerSignature,
        CheckId::DisclosedClaimsIntegrity,
        CheckId::TimeValidity,
        CheckId::CredentialStatus,
        CheckId::PresentationBinding,
        CheckId::HolderBinding,
    ] {
        b.set_detail(
            id,
            CheckState::NotApplicable,
            ReasonCode::SeeEmbeddedCredentials,
            Some("reported per embedded document"),
        );
    }
    Ok(())
}

pub(crate) fn inspect(bytes: &[u8], ctx: &Ctx<'_>, b: &mut ReportBuilder) -> PResult<()> {
    let root = cbor::decode(bytes, &ctx.options.limits)?;
    if root.as_map().is_none() {
        return Err(Fail::unsupported(ReasonCode::FormatUnrecognized, "the CBOR input is not an mdoc structure"));
    }
    let response_only = ctx.options.presentation.as_ref().is_some_and(|p| p.device_response_only);
    if response_only && root.get("documents").is_none() {
        return Err(malformed("the presentation is not a DeviceResponse with documents"));
    }
    if response_only && root.get("status").and_then(Node::as_int) != Some(0) {
        return Err(malformed("the DeviceResponse does not report status 0 (OK)"));
    }
    if root.get("documents").is_some() || root.get("documentErrors").is_some() {
        device_response(&root, ctx, b)
    } else if root.get("issuerAuth").is_some() {
        document(None, &root, None, ctx, b)
    } else if let Some(issuer_signed) = root.get("issuerSigned") {
        let Some(doc_type) = root.get("docType").and_then(Node::as_text) else {
            return Err(malformed("a document lacks docType"));
        };
        document(Some(doc_type), issuer_signed, root.get("deviceSigned"), ctx, b)
    } else {
        Err(Fail::unsupported(ReasonCode::FormatUnrecognized, "the CBOR input is not an mdoc structure"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    #[test]
    fn element_values_keep_every_map_entry() {
        // {1: true, "a": false}
        let plain = cbor::decode(&[0xa2, 0x01, 0xf5, 0x61, 0x61, 0xf4], &Limits::default()).unwrap();
        assert_eq!(to_json(&plain), json!({"1": true, "a": false}));
        // {1: true, "1": false}: distinct CBOR keys with the same JSON name.
        let colliding = cbor::decode(&[0xa2, 0x01, 0xf5, 0x61, 0x31, 0xf4], &Limits::default()).unwrap();
        assert_eq!(to_json(&colliding), json!({"_type": "map", "entries": [[1, true], ["1", false]]}));
    }
}
