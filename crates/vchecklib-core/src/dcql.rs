//! DCQL, the Digital Credentials Query Language of OpenID4VP 1.0 (section 6).
//!
//! A query is parsed and validated here, written back as JSON for a request,
//! and compared with the report of a presented credential. Only what a
//! verifier needs is implemented. Of `trusted_authorities` the type `aki` is
//! evaluated, against the certificate path the trust store validated; other
//! types are kept as they were given and sent, and not evaluated. Whether an
//! issuer is trusted is always decided by the trust store, never by a query.

use serde_json::{json, Map, Value};

use crate::b64;
use crate::json;
use crate::report::{CheckId, CheckState, ReasonCode, Report};

pub(crate) const FORMAT_SD_JWT: &str = "dc+sd-jwt";
pub(crate) const FORMAT_MDOC: &str = "mso_mdoc";

/// Why a DCQL query was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DcqlError(pub(crate) String);

impl std::fmt::Display for DcqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DcqlError {}

fn error<T>(message: impl Into<String>) -> Result<T, DcqlError> {
    Err(DcqlError(message.into()))
}

/// One element of a claims path pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathElement {
    Key(String),
    Index(u64),
    /// `null`: every element of an array.
    All,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ClaimQuery {
    pub id: Option<String>,
    pub path: Vec<PathElement>,
    pub values: Option<Vec<Value>>,
    pub intent_to_retain: Option<bool>,
}

/// `trusted_authorities` type whose values are authority key identifiers.
pub(crate) const AUTHORITY_AKI: &str = "aki";

/// One entry of `trusted_authorities` (OpenID4VP 6.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustedAuthority {
    /// `aki`, or a type that is sent and not evaluated.
    pub kind: String,
    /// As given. For `aki`: base64url of a key identifier.
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CredentialQuery {
    pub id: String,
    pub format: String,
    pub multiple: bool,
    /// As given; `vct_values` or `doctype_value` are read from it.
    pub meta: Map<String, Value>,
    pub require_holder_binding: bool,
    pub claims: Vec<ClaimQuery>,
    pub claim_sets: Vec<Vec<String>>,
    /// Empty when the query does not restrict the issuer's authority.
    pub trusted_authorities: Vec<TrustedAuthority>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CredentialSet {
    pub options: Vec<Vec<String>>,
    pub required: bool,
}

/// A validated DCQL query.
#[derive(Debug, Clone, PartialEq)]
pub struct DcqlQuery {
    pub(crate) credentials: Vec<CredentialQuery>,
    pub(crate) credential_sets: Vec<CredentialSet>,
}

/// Bounds on a query, so that a stored transaction cannot make matching expensive.
const MAX_QUERY_BYTES: usize = 64 * 1024;
const MAX_ENTRIES: usize = 64;
const MAX_PATH: usize = 16;

/// Top-level members of an SD-JWT VC that the verifier evaluates itself and
/// that reports do not list as claims. A query cannot ask for them.
const SD_JWT_STRUCTURAL: [&str; 11] =
    ["iss", "iat", "nbf", "exp", "cnf", "vct", "vct#integrity", "status", "_sd_alg", "_sd", "aka_vcts"];

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn id_of(object: &Map<String, Value>, what: &str) -> Result<String, DcqlError> {
    match object.get("id").and_then(Value::as_str) {
        Some(id) if valid_id(id) => Ok(id.to_string()),
        Some(_) => error(format!("{what}: id must consist of letters, digits, '_' and '-'")),
        None => error(format!("{what}: id is missing")),
    }
}

fn boolean(object: &Map<String, Value>, key: &str, default: bool) -> Result<bool, DcqlError> {
    match object.get(key) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => error(format!("{key} must be a boolean")),
    }
}

/// A non-empty array of non-empty arrays of identifiers.
fn id_sets(value: &Value, what: &str) -> Result<Vec<Vec<String>>, DcqlError> {
    let invalid = || DcqlError(format!("{what} must be a non-empty array of non-empty arrays of identifiers"));
    let sets = value.as_array().filter(|sets| !sets.is_empty() && sets.len() <= MAX_ENTRIES).ok_or_else(invalid)?;
    sets.iter()
        .map(|set| {
            let ids = set.as_array().filter(|ids| !ids.is_empty() && ids.len() <= MAX_ENTRIES).ok_or_else(invalid)?;
            ids.iter().map(|id| id.as_str().map(str::to_string).ok_or_else(invalid)).collect()
        })
        .collect()
}

fn parse_claim(value: &Value, format: &str) -> Result<ClaimQuery, DcqlError> {
    let object = value.as_object().ok_or_else(|| DcqlError("a claims entry is not an object".into()))?;
    let id = match object.get("id") {
        None => None,
        Some(_) => Some(id_of(object, "claims")?),
    };
    let elements = object
        .get("path")
        .and_then(Value::as_array)
        .filter(|path| !path.is_empty() && path.len() <= MAX_PATH)
        .ok_or_else(|| DcqlError("claims: path must be a non-empty array".into()))?;
    let mut path = Vec::with_capacity(elements.len());
    for element in elements {
        path.push(match element {
            Value::String(key) => PathElement::Key(key.clone()),
            Value::Null => PathElement::All,
            Value::Number(n) if n.as_u64().is_some() => PathElement::Index(n.as_u64().unwrap_or_default()),
            _ => return error("claims: a path element must be a string, null or a non-negative integer"),
        });
    }
    if format == FORMAT_MDOC && !matches!(path.as_slice(), [PathElement::Key(_), PathElement::Key(_)]) {
        return error("claims: an mdoc path is a namespace and a data element identifier");
    }
    if format == FORMAT_SD_JWT {
        match path.first() {
            Some(PathElement::Key(key)) if SD_JWT_STRUCTURAL.contains(&key.as_str()) => {
                return error(format!(
                    "claims: {key} cannot be requested; the verifier evaluates it itself and it is always present"
                ));
            }
            Some(PathElement::Key(_)) => {}
            _ => return error("claims: a path into an SD-JWT VC starts with a claim name"),
        }
    }
    let values = match object.get("values") {
        None => None,
        Some(Value::Array(values)) if !values.is_empty() && values.len() <= MAX_ENTRIES => {
            if values.iter().any(|v| !(v.is_string() || v.is_boolean() || v.as_i64().is_some())) {
                return error("claims: values must be strings, integers or booleans");
            }
            Some(values.clone())
        }
        Some(_) => return error("claims: values must be a non-empty array"),
    };
    let intent_to_retain = match object.get("intent_to_retain") {
        None => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return error("claims: intent_to_retain must be a boolean"),
    };
    Ok(ClaimQuery { id, path, values, intent_to_retain })
}

fn parse_authorities(value: &Value, id: &str) -> Result<Vec<TrustedAuthority>, DcqlError> {
    let invalid = |what: &str| DcqlError(format!("credentials.{id}: trusted_authorities {what}"));
    let entries = value
        .as_array()
        .filter(|entries| !entries.is_empty() && entries.len() <= MAX_ENTRIES)
        .ok_or_else(|| invalid("must be a non-empty array"))?;
    let mut authorities = Vec::with_capacity(entries.len());
    for entry in entries {
        let object = entry.as_object().ok_or_else(|| invalid("must hold objects"))?;
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .filter(|kind| !kind.is_empty() && kind.len() <= 128)
            .ok_or_else(|| invalid("needs a type"))?;
        let values: Vec<String> = object
            .get("values")
            .and_then(Value::as_array)
            .filter(|values| !values.is_empty() && values.len() <= MAX_ENTRIES)
            .and_then(|values| values.iter().map(|v| v.as_str().map(str::to_string)).collect())
            .ok_or_else(|| invalid("needs values, a non-empty array of strings"))?;
        if kind == AUTHORITY_AKI && values.iter().any(|value| !b64::url_decode(value).is_ok_and(|id| !id.is_empty())) {
            return Err(invalid("of type aki holds base64url key identifiers"));
        }
        authorities.push(TrustedAuthority { kind: kind.to_string(), values });
    }
    Ok(authorities)
}

fn parse_credential(value: &Value) -> Result<CredentialQuery, DcqlError> {
    let object = value.as_object().ok_or_else(|| DcqlError("a credentials entry is not an object".into()))?;
    let id = id_of(object, "credentials")?;
    let format = match object.get("format").and_then(Value::as_str) {
        Some(format) if !format.is_empty() => format.to_string(),
        _ => return error(format!("credentials.{id}: format is missing")),
    };
    let meta = match object.get("meta") {
        Some(Value::Object(meta)) => meta.clone(),
        _ => return error(format!("credentials.{id}: meta is missing")),
    };
    match format.as_str() {
        FORMAT_SD_JWT => {
            let ok = meta
                .get("vct_values")
                .and_then(Value::as_array)
                .is_some_and(|values| !values.is_empty() && values.iter().all(Value::is_string));
            if !ok {
                return error(format!("credentials.{id}: meta.vct_values must be a non-empty array of strings"));
            }
        }
        FORMAT_MDOC if !meta.get("doctype_value").is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty())) => {
            return error(format!("credentials.{id}: meta.doctype_value must be a string"));
        }
        _ => {}
    }
    let mut claims = Vec::new();
    if let Some(value) = object.get("claims") {
        let entries = value
            .as_array()
            .filter(|entries| !entries.is_empty() && entries.len() <= MAX_ENTRIES)
            .ok_or_else(|| DcqlError(format!("credentials.{id}: claims must be a non-empty array")))?;
        for entry in entries {
            claims.push(parse_claim(entry, &format)?);
        }
    }
    let mut claim_sets = Vec::new();
    if let Some(value) = object.get("claim_sets") {
        claim_sets = id_sets(value, "claim_sets")?;
        if claims.iter().any(|claim| claim.id.is_none()) {
            return error(format!("credentials.{id}: every claim needs an id when claim_sets is present"));
        }
        for wanted in claim_sets.iter().flatten() {
            if !claims.iter().any(|claim| claim.id.as_deref() == Some(wanted)) {
                return error(format!("credentials.{id}: claim_sets names the unknown claim {wanted}"));
            }
        }
    }
    // OpenID4VP 6.1: the same claim is not pointed to twice.
    for (index, claim) in claims.iter().enumerate() {
        if claims[..index].iter().any(|earlier| earlier.path == claim.path) {
            return error(format!("credentials.{id}: two claims have the same path"));
        }
    }
    let mut seen: Vec<&str> = Vec::new();
    for claim_id in claims.iter().filter_map(|claim| claim.id.as_deref()) {
        if seen.contains(&claim_id) {
            return error(format!("credentials.{id}: the claim id {claim_id} is used twice"));
        }
        seen.push(claim_id);
    }
    Ok(CredentialQuery {
        multiple: boolean(object, "multiple", false)?,
        require_holder_binding: boolean(object, "require_cryptographic_holder_binding", true)?,
        trusted_authorities: match object.get("trusted_authorities") {
            None => Vec::new(),
            Some(value) => parse_authorities(value, &id)?,
        },
        id,
        format,
        meta,
        claims,
        claim_sets,
    })
}

impl DcqlQuery {
    /// Parse and validate the JSON text of a DCQL query.
    pub fn parse(text: &str) -> Result<Self, DcqlError> {
        if text.len() > MAX_QUERY_BYTES {
            return error("the query is too large");
        }
        let value = json::parse(text.as_bytes(), 16).map_err(|_| DcqlError("the query is not valid JSON".into()))?;
        Self::from_value(&value)
    }

    pub(crate) fn from_value(value: &Value) -> Result<Self, DcqlError> {
        let object = value.as_object().ok_or_else(|| DcqlError("the query is not a JSON object".into()))?;
        let entries = object
            .get("credentials")
            .and_then(Value::as_array)
            .filter(|entries| !entries.is_empty() && entries.len() <= MAX_ENTRIES)
            .ok_or_else(|| DcqlError("credentials must be a non-empty array".into()))?;
        let mut credentials: Vec<CredentialQuery> = Vec::with_capacity(entries.len());
        for entry in entries {
            let credential = parse_credential(entry)?;
            if credentials.iter().any(|c| c.id == credential.id) {
                return error(format!("the credential id {} is used twice", credential.id));
            }
            credentials.push(credential);
        }
        let mut credential_sets = Vec::new();
        if let Some(value) = object.get("credential_sets") {
            let sets = value
                .as_array()
                .filter(|sets| !sets.is_empty() && sets.len() <= MAX_ENTRIES)
                .ok_or_else(|| DcqlError("credential_sets must be a non-empty array".into()))?;
            for set in sets {
                let set =
                    set.as_object().ok_or_else(|| DcqlError("a credential_sets entry is not an object".into()))?;
                let options = id_sets(set.get("options").unwrap_or(&Value::Null), "credential_sets.options")?;
                for wanted in options.iter().flatten() {
                    if !credentials.iter().any(|c| &c.id == wanted) {
                        return error(format!("credential_sets names the unknown credential {wanted}"));
                    }
                }
                credential_sets.push(CredentialSet { options, required: boolean(set, "required", true)? });
            }
        }
        Ok(DcqlQuery { credentials, credential_sets })
    }

    /// The query as the JSON value of the `dcql_query` request parameter.
    pub fn to_json(&self) -> Value {
        let credentials: Vec<Value> = self
            .credentials
            .iter()
            .map(|c| {
                let mut m = Map::new();
                m.insert("id".into(), json!(c.id));
                m.insert("format".into(), json!(c.format));
                if c.multiple {
                    m.insert("multiple".into(), json!(true));
                }
                m.insert("meta".into(), Value::Object(c.meta.clone()));
                if !c.trusted_authorities.is_empty() {
                    let entries: Vec<Value> = c
                        .trusted_authorities
                        .iter()
                        .map(|authority| json!({"type": authority.kind, "values": authority.values}))
                        .collect();
                    m.insert("trusted_authorities".into(), Value::Array(entries));
                }
                if !c.require_holder_binding {
                    m.insert("require_cryptographic_holder_binding".into(), json!(false));
                }
                if !c.claims.is_empty() {
                    m.insert("claims".into(), Value::Array(c.claims.iter().map(claim_json).collect()));
                }
                if !c.claim_sets.is_empty() {
                    m.insert("claim_sets".into(), json!(c.claim_sets));
                }
                Value::Object(m)
            })
            .collect();
        let mut m = Map::new();
        m.insert("credentials".into(), Value::Array(credentials));
        if !self.credential_sets.is_empty() {
            let sets: Vec<Value> = self
                .credential_sets
                .iter()
                .map(|set| {
                    let mut m = Map::new();
                    m.insert("options".into(), json!(set.options));
                    if !set.required {
                        m.insert("required".into(), json!(false));
                    }
                    Value::Object(m)
                })
                .collect();
            m.insert("credential_sets".into(), Value::Array(sets));
        }
        Value::Object(m)
    }

    /// Compact JSON text of [`DcqlQuery::to_json`].
    pub fn to_json_string(&self) -> String {
        self.to_json().to_string()
    }

    /// Identifiers of the credential queries, in order.
    pub fn credential_ids(&self) -> Vec<&str> {
        self.credentials.iter().map(|c| c.id.as_str()).collect()
    }

    pub(crate) fn credential(&self, id: &str) -> Option<&CredentialQuery> {
        self.credentials.iter().find(|c| c.id == id)
    }

    /// Whether the credential queries in `satisfied` fulfil the query: every
    /// required credential set has an option whose credentials are all there,
    /// or, without credential sets, every credential is there.
    pub(crate) fn fulfilled_by(&self, satisfied: &[&str]) -> bool {
        if self.credential_sets.is_empty() {
            return self.credentials.iter().all(|c| satisfied.contains(&c.id.as_str()));
        }
        self.credential_sets
            .iter()
            .filter(|set| set.required)
            .all(|set| set.options.iter().any(|option| option.iter().all(|id| satisfied.contains(&id.as_str()))))
    }
}

fn claim_json(claim: &ClaimQuery) -> Value {
    let mut m = Map::new();
    if let Some(id) = &claim.id {
        m.insert("id".into(), json!(id));
    }
    let path: Vec<Value> = claim
        .path
        .iter()
        .map(|element| match element {
            PathElement::Key(key) => json!(key),
            PathElement::Index(index) => json!(index),
            PathElement::All => Value::Null,
        })
        .collect();
    m.insert("path".into(), Value::Array(path));
    if let Some(values) = &claim.values {
        m.insert("values".into(), Value::Array(values.clone()));
    }
    if let Some(retain) = claim.intent_to_retain {
        m.insert("intent_to_retain".into(), json!(retain));
    }
    Value::Object(m)
}

/// A path element met a value of the wrong type (OpenID4VP 7.1.1: processing
/// is aborted, which is different from a key or index that does not exist).
struct TypeMismatch;

/// The values a path selects below `value`.
fn select<'a>(value: &'a Value, path: &[PathElement], out: &mut Vec<&'a Value>) -> Result<(), TypeMismatch> {
    let Some((first, rest)) = path.split_first() else {
        out.push(value);
        return Ok(());
    };
    match (first, value) {
        (PathElement::Key(key), Value::Object(map)) => match map.get(key) {
            Some(child) => select(child, rest, out),
            None => Ok(()),
        },
        (PathElement::Index(index), Value::Array(items)) => {
            match usize::try_from(*index).ok().and_then(|i| items.get(i)) {
                Some(child) => select(child, rest, out),
                None => Ok(()),
            }
        }
        (PathElement::All, Value::Array(items)) => items.iter().try_for_each(|child| select(child, rest, out)),
        _ => Err(TypeMismatch),
    }
}

/// The disclosed values a claim query selects in a report. A report lists
/// the top-level claims of an SD-JWT VC under their name, with the whole
/// value, and the data elements of an mdoc under `namespace/element`. Path
/// elements are never joined: `["a", "b"]` is the member `b` of the claim
/// `a`, and `["a.b"]` is the claim named `a.b`.
fn disclosed<'a>(report: &'a Report, claim: &ClaimQuery, mdoc: bool) -> Vec<&'a Value> {
    let mut out = Vec::new();
    if mdoc {
        if let [PathElement::Key(namespace), PathElement::Key(element)] = claim.path.as_slice() {
            let id = format!("{namespace}/{element}");
            out.extend(report.claims.iter().filter(|c| c.disclosed && c.id == id).map(|c| &c.value));
        }
        return out;
    }
    if let Some((PathElement::Key(name), rest)) = claim.path.split_first() {
        if let Some(found) = report.claims.iter().find(|c| c.disclosed && &c.id == name) {
            if select(&found.value, rest, &mut out).is_err() {
                out.clear();
            }
        }
    }
    out
}

fn claim_satisfied(report: &Report, claim: &ClaimQuery, mdoc: bool) -> Result<(), ReasonCode> {
    let found = disclosed(report, claim, mdoc);
    if found.is_empty() {
        return Err(ReasonCode::DcqlClaimMissing);
    }
    match &claim.values {
        Some(values) if !found.iter().any(|value| values.contains(value)) => Err(ReasonCode::DcqlClaimValueMismatch),
        _ => Ok(()),
    }
}

/// Whether presentations of `format` are evaluated in a response by this build.
#[allow(clippy::match_like_matches_macro)]
pub(crate) fn format_supported(format: &str) -> bool {
    match format {
        FORMAT_SD_JWT => cfg!(feature = "sd-jwt"),
        FORMAT_MDOC => cfg!(feature = "mdoc"),
        _ => false,
    }
}

impl CredentialQuery {
    /// Whether this build can evaluate presentations of the format.
    pub(crate) fn supported(&self) -> bool {
        format_supported(&self.format)
    }

    /// Compare a presented credential with the query. `Err` carries the
    /// state (`Failed`: it is not what was asked for; `Unknown`: that could
    /// not be established), the reason and a detail that names no claim value.
    /// `Ok` carries a note when a part of the query was not evaluated.
    pub(crate) fn check(&self, report: &Report) -> Result<Option<String>, (CheckState, ReasonCode, String)> {
        self.check_content(report).map_err(|(code, detail)| (CheckState::Failed, code, detail))?;
        // A definite failure comes before something that could not be
        // established: an authority that is unknown must not hide a holder
        // proof that is missing.
        let authorities = self.check_authorities(report);
        if let Err(failed @ (CheckState::Failed, ..)) = authorities {
            return Err(failed);
        }
        // OpenID4VP 8.6: unless the request said a holder proof is not
        // needed, one that is bound to this request must have been verified,
        // whatever the policy would settle for.
        let passed = |id| report.check(id).state == CheckState::Passed;
        if self.require_holder_binding && !(passed(CheckId::HolderBinding) && passed(CheckId::PresentationBinding)) {
            // No proof at all is the wallet not doing what was asked. A proof
            // that could not be verified (an issuer that is not trusted, an
            // algorithm that is not supported) or that failed is already
            // reflected in the verdict of the credential.
            let absent = matches!(
                report.check(CheckId::HolderBinding).code,
                ReasonCode::HolderProofNotPresented | ReasonCode::NoHolderBinding
            );
            let holder = (
                if absent { CheckState::Failed } else { CheckState::Unknown },
                ReasonCode::DcqlHolderBindingNotVerified,
                "the request requires a holder proof bound to it, and none was verified".into(),
            );
            return Err(match authorities {
                Err(unknown) if !absent => unknown,
                _ => holder,
            });
        }
        authorities
    }

    /// `trusted_authorities` (6.1.1): the credential matches when it matches
    /// one of the entries. Only `aki` is evaluated, and only against the
    /// certificates of the path that was validated up to a trust anchor: a
    /// certificate nobody validated says nothing about who issued it.
    fn check_authorities(&self, report: &Report) -> Result<Option<String>, (CheckState, ReasonCode, String)> {
        if self.trusted_authorities.is_empty() {
            return Ok(None);
        }
        let (aki, other): (Vec<&TrustedAuthority>, Vec<&TrustedAuthority>) =
            self.trusted_authorities.iter().partition(|authority| authority.kind == AUTHORITY_AKI);
        let wanted = aki.iter().flat_map(|authority| &authority.values).filter_map(|value| b64::url_decode(value).ok());
        if wanted.into_iter().any(|id| report.authority_key_ids.contains(&id)) {
            return Ok(None);
        }
        if !other.is_empty() {
            // The credential may match an entry that is not evaluated here;
            // whether its issuer is trusted was decided by the trust store.
            let mut kinds: Vec<&str> = other.iter().map(|authority| authority.kind.as_str()).collect();
            kinds.sort_unstable();
            kinds.dedup();
            return Ok(Some(format!("trusted_authorities of type {} is not evaluated", kinds.join(", "))));
        }
        let code = ReasonCode::DcqlTrustedAuthorityNotMatched;
        if !cfg!(feature = "x509") {
            return Err((CheckState::Unknown, code, "this build does not read certificates".into()));
        }
        if report.check(CheckId::IssuerSignature).state != CheckState::Passed {
            return Err((
                CheckState::Unknown,
                code,
                "the issuer's certificate chain was not validated, so its authority is not established".into(),
            ));
        }
        Err((
            CheckState::Failed,
            code,
            "the credential was not verified through a certificate issued by a requested authority".into(),
        ))
    }

    fn check_content(&self, report: &Report) -> Result<(), (ReasonCode, String)> {
        if report.format.as_deref() != Some(self.format.as_str()) {
            return Err((ReasonCode::DcqlFormatMismatch, format!("the request asked for {}", self.format)));
        }
        let mdoc = self.format == FORMAT_MDOC;
        let type_ok = if mdoc {
            let wanted = self.meta.get("doctype_value").and_then(Value::as_str);
            report.credential_types.iter().any(|t| Some(t.as_str()) == wanted)
        } else {
            self.meta
                .get("vct_values")
                .and_then(Value::as_array)
                .is_some_and(|values| report.credential_types.iter().any(|t| values.iter().any(|v| v == t.as_str())))
        };
        if !type_ok {
            return Err((ReasonCode::DcqlTypeMismatch, "the credential is not of a requested type".into()));
        }
        self.check_claims(report, mdoc)
    }

    fn check_claims(&self, report: &Report, mdoc: bool) -> Result<(), (ReasonCode, String)> {
        if self.claims.is_empty() {
            return Ok(());
        }
        if self.claim_sets.is_empty() {
            for (index, claim) in self.claims.iter().enumerate() {
                claim_satisfied(report, claim, mdoc).map_err(|code| {
                    let name = claim.id.clone().unwrap_or_else(|| format!("#{index}"));
                    (code, format!("requested claim {name}"))
                })?;
            }
            return Ok(());
        }
        // One of the alternative sets must be disclosed in full.
        let mut first_problem = ReasonCode::DcqlClaimMissing;
        for (index, set) in self.claim_sets.iter().enumerate() {
            let outcome = set.iter().try_for_each(|id| {
                let claim = self.claims.iter().find(|c| c.id.as_deref() == Some(id));
                claim.map_or(Err(ReasonCode::DcqlClaimMissing), |claim| claim_satisfied(report, claim, mdoc))
            });
            match outcome {
                Ok(()) => return Ok(()),
                Err(code) if index == 0 => first_problem = code,
                Err(_) => {}
            }
        }
        Err((first_problem, "none of the requested claim sets is disclosed in full".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_round_trips() {
        let text = r#"{"credentials":[
            {"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["https://example.com/id"]},
             "claims":[{"id":"n","path":["name"]},{"id":"z","path":["address","zip"],"values":["1",2,true]}],
             "claim_sets":[["n","z"],["n"]]},
            {"id":"b","format":"mso_mdoc","multiple":true,"meta":{"doctype_value":"org.example.id"},
             "require_cryptographic_holder_binding":false,
             "trusted_authorities":[{"type":"aki","values":["s9tIpPmhxdiuNkHMEWNpYim8S8Y"]},
                                    {"type":"etsi_tl","values":["https://lotl.example.com"]}],
             "claims":[{"path":["org.example","name"],"intent_to_retain":false}]}],
          "credential_sets":[{"options":[["a"],["b"]]},{"options":[["b"]],"required":false}]}"#;
        let query = DcqlQuery::parse(text).unwrap();
        assert_eq!(query.credential_ids(), ["a", "b"]);
        assert_eq!(DcqlQuery::from_value(&query.to_json()).unwrap(), query);
        assert!(query.fulfilled_by(&["a"]) && query.fulfilled_by(&["b"]) && !query.fulfilled_by(&[]));
        let mut without_sets = query.clone();
        without_sets.credential_sets.clear();
        let all = DcqlQuery::from_value(&without_sets.to_json()).unwrap();
        assert!(all.fulfilled_by(&["a", "b"]) && !all.fulfilled_by(&["a"]));
    }

    #[test]
    fn rejects_invalid_queries() {
        let credential = |body: &str| format!(r#"{{"credentials":[{body}]}}"#);
        let sd = r#""format":"dc+sd-jwt","meta":{"vct_values":["v"]}"#;
        let bad = [
            "[]".to_string(),
            "{}".to_string(),
            r#"{"credentials":[]}"#.to_string(),
            credential(r#"{"format":"dc+sd-jwt","meta":{"vct_values":["v"]}}"#),
            credential(&format!(r#"{{"id":"a b",{sd}}}"#)),
            credential(r#"{"id":"a","meta":{}}"#),
            credential(r#"{"id":"a","format":"dc+sd-jwt"}"#),
            credential(r#"{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":[]}}"#),
            credential(r#"{"id":"a","format":"mso_mdoc","meta":{}}"#),
            credential(&format!(r#"{{"id":"a",{sd}}},{{"id":"a",{sd}}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"claims":[]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"claims":[{{"path":[]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"claims":[{{"path":[-1]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"claims":[{{"path":["x"],"values":[1.5]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"claims":[{{"path":["x"]}}],"claim_sets":[["x"]]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"claims":[{{"id":"x","path":["x"]}}],"claim_sets":[["y"]]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"multiple":"yes"}}"#)),
            credential(r#"{"id":"a","format":"mso_mdoc","meta":{"doctype_value":"d"},"claims":[{"path":["only"]}]}"#),
            format!(r#"{{"credentials":[{{"id":"a",{sd}}}],"credential_sets":[{{"options":[["b"]]}}]}}"#),
            format!(r#"{{"credentials":[{{"id":"a",{sd}}}],"credential_sets":[]}}"#),
            // The same claim twice, a claim the verifier evaluates itself, a path that starts in an array.
            credential(&format!(r#"{{"id":"a",{sd},"claims":[{{"path":["x","y"]}},{{"path":["x","y"]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"claims":[{{"path":["exp"]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"claims":[{{"path":[0]}}]}}"#)),
            // trusted_authorities: empty, no values, a value that is not a string, an aki that is not base64url.
            credential(&format!(r#"{{"id":"a",{sd},"trusted_authorities":[]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"trusted_authorities":{{"type":"aki","values":["AA"]}}}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"trusted_authorities":[{{"type":"aki"}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"trusted_authorities":[{{"type":"aki","values":[]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"trusted_authorities":[{{"values":["AA"]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"trusted_authorities":[{{"type":"etsi_tl","values":[1]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"trusted_authorities":[{{"type":"aki","values":["a+b="]}}]}}"#)),
            credential(&format!(r#"{{"id":"a",{sd},"trusted_authorities":[{{"type":"aki","values":[""]}}]}}"#)),
        ];
        for text in bad {
            assert!(DcqlQuery::parse(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn selects_nested_values() {
        let value = json!({"a": [{"b": 1}, {"b": 2}], "c": "x", "mixed": [{"b": 1}, "text"]});
        let path = |elements: &[PathElement]| {
            let mut out = Vec::new();
            match select(&value, elements, &mut out) {
                Ok(()) => out.into_iter().cloned().collect::<Vec<_>>(),
                Err(TypeMismatch) => vec![json!("type mismatch")],
            }
        };
        let key = |k: &str| PathElement::Key(k.to_string());
        assert_eq!(path(&[key("a"), PathElement::All, key("b")]), [json!(1), json!(2)]);
        assert_eq!(path(&[key("a"), PathElement::Index(1), key("b")]), [json!(2)]);
        // A missing key or index selects nothing; a wrong type aborts.
        assert!(path(&[key("missing")]).is_empty());
        assert!(path(&[key("a"), PathElement::Index(7)]).is_empty());
        assert_eq!(path(&[key("a"), key("b")]), [json!("type mismatch")]);
        assert_eq!(path(&[key("c"), PathElement::All]), [json!("type mismatch")]);
        assert_eq!(path(&[key("mixed"), PathElement::All, key("b")]), [json!("type mismatch")]);
    }
}
