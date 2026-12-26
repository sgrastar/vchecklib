//! W3C Verifiable Credentials Data Model (1.1 and 2.0): the structural rules
//! shared by the JOSE and Data Integrity securing mechanisms.

use crate::error::{Fail, PResult};
use crate::inspect::{CredentialInput, Ctx};
use crate::report::{ReasonCode, Report, Validity};
use crate::time;
use serde_json::{Map, Value};

pub(crate) const CONTEXT_V1: &str = "https://www.w3.org/2018/credentials/v1";
pub(crate) const CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DataModel {
    V1,
    V2,
}

fn malformed(detail: &str) -> Fail {
    Fail::malformed(ReasonCode::MalformedCredential, detail)
}

/// The data model version named by the first `@context` entry.
pub(crate) fn data_model(doc: &Map<String, Value>) -> PResult<DataModel> {
    let first = match doc.get("@context") {
        Some(Value::Array(items)) => items.first().and_then(Value::as_str),
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    };
    match first {
        Some(CONTEXT_V1) => Ok(DataModel::V1),
        Some(CONTEXT_V2) => Ok(DataModel::V2),
        Some(_) => Err(malformed("the first @context entry is not a W3C credentials context")),
        None => Err(malformed("@context is missing or not a string / array of contexts")),
    }
}

/// `type` as a list of strings.
pub(crate) fn types(doc: &Map<String, Value>) -> Vec<String> {
    match doc.get("type") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

/// An `id`-bearing member that may be a string or an object (`issuer`, `holder`).
pub(crate) fn id_of(value: Option<&Value>) -> Result<Option<String>, ()> {
    match value {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Object(m)) => match m.get("id") {
            Some(Value::String(s)) => Ok(Some(s.clone())),
            _ => Err(()),
        },
        Some(_) => Err(()),
    }
}

/// What the adapters need from a credential document.
pub(crate) struct CredentialView {
    pub model: DataModel,
    pub issuer_id: Option<String>,
    /// `issuer.name`, if the issuer is an object with a plain-string name. Self-asserted.
    pub issuer_name: Option<String>,
    pub types: Vec<String>,
    pub validity: Validity,
    pub time_malformed: bool,
    pub status: Option<crate::status::StatusRef>,
    pub claims: Vec<(String, Value)>,
}

fn timestamp(doc: &Map<String, Value>, name: &str, malformed: &mut bool) -> Option<i64> {
    match doc.get(name) {
        None => None,
        Some(Value::String(s)) => {
            let parsed = time::parse_rfc3339(s);
            *malformed |= parsed.is_none();
            parsed
        }
        Some(_) => {
            *malformed = true;
            None
        }
    }
}

/// Read a credential document. `issuer_required` is false only for the
/// VC 1.1 JWT encoding, where `iss` may stand in for `issuer`.
pub(crate) fn read_credential(doc: &Map<String, Value>, issuer_required: bool) -> PResult<CredentialView> {
    let model = data_model(doc)?;
    let types = types(doc);
    if !types.iter().any(|t| t == "VerifiableCredential") {
        return Err(malformed("type does not include VerifiableCredential"));
    }
    let issuer_id =
        id_of(doc.get("issuer")).map_err(|_| malformed("issuer is neither a string nor an object with an id"))?;
    if issuer_required && issuer_id.is_none() {
        return Err(malformed("issuer is missing"));
    }
    let issuer_name = doc.get("issuer").and_then(|i| i.get("name")).and_then(Value::as_str).map(str::to_string);

    let mut time_malformed = false;
    let (from, until) = match model {
        DataModel::V1 => ("issuanceDate", "expirationDate"),
        DataModel::V2 => ("validFrom", "validUntil"),
    };
    let not_before = timestamp(doc, from, &mut time_malformed);
    let expires_at = timestamp(doc, until, &mut time_malformed);

    let mut claims = Vec::new();
    match doc.get("credentialSubject") {
        Some(Value::Object(subject)) => {
            for (name, value) in subject {
                claims.push((format!("credentialSubject.{name}"), value.clone()));
            }
        }
        Some(Value::Array(subjects)) if !subjects.is_empty() && subjects.iter().all(Value::is_object) => {
            for (index, subject) in subjects.iter().enumerate() {
                for (name, value) in subject.as_object().into_iter().flatten() {
                    claims.push((format!("credentialSubject[{index}].{name}"), value.clone()));
                }
            }
        }
        _ => return Err(malformed("credentialSubject is missing or not an object")),
    }

    Ok(CredentialView {
        model,
        issuer_id,
        issuer_name,
        types,
        validity: Validity { issued_at: None, not_before, expires_at },
        time_malformed,
        status: doc.get("credentialStatus").map(crate::status::StatusRef::from_credential_status),
        claims,
    })
}

const ENVELOPED_JWT_PREFIXES: [&str; 2] = ["data:application/vc+jwt,", "data:application/vc+sd-jwt,"];

/// Inspect the credentials carried by a presentation document.
pub(crate) fn embedded_credentials(vp: &Map<String, Value>, ctx: &Ctx<'_>) -> PResult<Vec<Report>> {
    let items: Vec<&Value> = match vp.get("verifiableCredential") {
        None => Vec::new(),
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single) => vec![single],
    };
    if items.len() > ctx.options.limits.max_embedded_credentials {
        return Err(Fail::malformed(ReasonCode::LimitExceeded, "too many credentials in the presentation"));
    }
    let mut reports = Vec::with_capacity(items.len());
    for item in items {
        let input = match item {
            Value::String(text) => CredentialInput::text(text.clone()),
            Value::Object(object) => {
                let enveloped = types(object).iter().any(|t| t == "EnvelopedVerifiableCredential");
                match object.get("id").and_then(Value::as_str) {
                    Some(id) if enveloped => {
                        let payload = ENVELOPED_JWT_PREFIXES.iter().find_map(|p| id.strip_prefix(p));
                        CredentialInput::text(payload.unwrap_or(id).to_string())
                    }
                    _ => CredentialInput::text(item.to_string()),
                }
            }
            _ => return Err(malformed("verifiableCredential contains an unexpected value")),
        };
        reports.push(ctx.embedded(&input));
    }
    Ok(reports)
}
