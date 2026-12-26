//! `verify`: decide whether a credential satisfies a policy.
//!
//! `verify` runs `inspect` with the keys and certificates of the trust store
//! only, then evaluates issuer trust, credential status and the profile the
//! policy asks for. The verdict is `accepted` only when every check the
//! policy requires passed; a definite failure gives `rejected`, anything that
//! could not be established gives `incomplete`.

use crate::crypto::CryptoProvider;
use crate::inspect::{self, CredentialInput, FormatHint, InspectOptions};
use crate::limits::Limits;
use crate::presentation::PresentationContext;
use crate::report::{
    Attribute, CheckId, CheckState, ClaimIntegrity, IssuerInfo, KeySource, NameSource, ReasonCode, Report,
    ReportBuilder, Verdict,
};
use crate::time;
use crate::trust::{CredentialRule, Pack, Profile, TrustStore, TrustedIssuer};
use serde_json::Value;

/// Version of the built-in student policies.
pub const POLICY_VERSION: u32 = 1;

/// What a credential must satisfy to be accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub(crate) id: &'static str,
    pub(crate) institution: Option<String>,
    pub(crate) require_holder_binding: bool,
    pub(crate) require_identifying_attribute: bool,
    pub(crate) require_human_check: bool,
    pub(crate) status_max_age_secs: u32,
}

impl Policy {
    fn new(id: &'static str) -> Self {
        Policy {
            id,
            institution: None,
            require_holder_binding: true,
            require_identifying_attribute: false,
            require_human_check: false,
            status_max_age_secs: 24 * 60 * 60,
        }
    }

    /// `student.eligibility`: a trusted issuer states, in a credential that
    /// is valid, unrevoked and presented by its holder to this verifier, that
    /// the subject is a student.
    pub fn student_eligibility() -> Self {
        Policy::new("student.eligibility")
    }

    /// `student.institution`: as `student.eligibility`, and the issuer is the
    /// one registered in the trust store under `issuer_id`.
    pub fn student_institution(issuer_id: impl Into<String>) -> Self {
        Policy { institution: Some(issuer_id.into()), ..Policy::new("student.institution") }
    }

    /// `student.person`: as `student.eligibility`, and the credential
    /// discloses a name or portrait that a person compared with the
    /// presenter. The comparison is the caller's; see
    /// [`VerifyOptions::human_check_confirmed`].
    pub fn student_person() -> Self {
        Policy { require_identifying_attribute: true, require_human_check: true, ..Policy::new("student.person") }
    }

    /// Accept a credential that was not presented with a holder proof bound
    /// to this session, such as a static QR code. Holder and presentation
    /// binding are then no longer required; the report still shows them as
    /// `inspect` found them (`unknown` or `not_applicable`). Show the user
    /// that the presenter was not verified.
    pub fn allow_static_credential(mut self) -> Self {
        self.require_holder_binding = false;
        self
    }

    /// Accept status lists fetched at most this long ago. Default: one day.
    /// A shorter `ttl` stated by the list itself always applies.
    pub fn status_max_age_secs(mut self, seconds: u32) -> Self {
        self.status_max_age_secs = seconds;
        self
    }

    pub fn id(&self) -> &str {
        self.id
    }
}

/// A resource the host fetched for the verifier, such as a status list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    /// The URL exactly as the verifier asked for it.
    pub url: String,
    pub bytes: Vec<u8>,
    /// When the host fetched it, as Unix seconds.
    pub fetched_at: i64,
}

/// Inputs to `verify` other than the credential, the policy and the trust store.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// Verification time as Unix seconds, supplied by the host.
    pub now: i64,
    pub clock_skew_secs: u32,
    pub limits: Limits,
    pub format_hint: Option<FormatHint>,
    /// Session values a presentation must be bound to.
    pub presentation: Option<PresentationContext>,
    /// Resources fetched by the host. See [`required_resources`].
    pub resources: Vec<Resource>,
    /// A person compared the disclosed name or portrait with the presenter.
    /// Only consulted by policies that require a human check.
    pub human_check_confirmed: bool,
}

impl VerifyOptions {
    /// Default options for verification time `now` (Unix seconds).
    pub fn at(now: i64) -> Self {
        VerifyOptions {
            now,
            clock_skew_secs: 60,
            limits: Limits::default(),
            format_hint: None,
            presentation: None,
            resources: Vec::new(),
            human_check_confirmed: false,
        }
    }
}

/// The trust store flattened into `inspect` options, remembering which
/// registration each key and certificate belongs to.
pub(crate) struct Prepared<'a> {
    pub options: InspectOptions,
    key_owner: Vec<(&'a Pack, &'a TrustedIssuer)>,
    #[cfg_attr(not(feature = "x509"), allow(dead_code))]
    anchor_owner: Vec<(&'a Pack, &'a TrustedIssuer)>,
    usable: Vec<(&'a Pack, &'a TrustedIssuer)>,
    expired_pack: bool,
}

pub(crate) fn prepare<'a>(trust: &'a TrustStore, options: &VerifyOptions) -> Prepared<'a> {
    let mut inspect = InspectOptions::at(options.now);
    inspect.clock_skew_secs = options.clock_skew_secs;
    inspect.limits = options.limits.clone();
    inspect.format_hint = options.format_hint;
    inspect.presentation = options.presentation.clone();
    // A certificate the trust store does not vouch for establishes nothing.
    inspect.certificates_require_anchor = true;
    let mut prepared = Prepared {
        options: inspect,
        key_owner: Vec::new(),
        anchor_owner: Vec::new(),
        usable: Vec::new(),
        expired_pack: false,
    };
    for pack in &trust.packs {
        if !pack.usable_at(options.now, i64::from(options.clock_skew_secs)) {
            prepared.expired_pack = true;
            continue;
        }
        for issuer in &pack.issuers {
            prepared.usable.push((pack, issuer));
            for key in &issuer.keys {
                prepared.options.known_keys.push(key.clone());
                prepared.key_owner.push((pack, issuer));
            }
            #[cfg(feature = "x509")]
            for certificate in &issuer.certificates {
                prepared.options.trust_anchors.push(certificate.clone());
                prepared.anchor_owner.push((pack, issuer));
            }
        }
    }
    prepared
}

impl<'a> Prepared<'a> {
    /// The registration whose key, certificate or DID verified the issuer
    /// signature of `b`.
    pub(crate) fn owner(&self, b: &ReportBuilder) -> Option<(&'a Pack, &'a TrustedIssuer)> {
        if b.state(CheckId::IssuerSignature) != CheckState::Passed {
            return None;
        }
        let stated = b.report.issuer.as_ref().and_then(|i| i.id.as_deref());
        let owner = match (b.report.signature.key_source?, b.key_origin) {
            (KeySource::CallerSupplied, Some((KeySource::CallerSupplied, index))) => *self.key_owner.get(index)?,
            (KeySource::TrustedCertificate, Some((KeySource::TrustedCertificate, index))) => {
                return self.certificate_owner(index, stated, &b.report);
            }
            // The DID is the key: a registration naming that DID is enough.
            (KeySource::DidKey | KeySource::DidJwk, _) => {
                let did = stated?;
                *self.usable.iter().find(|(_, issuer)| issuer.credential_issuer.as_deref() == Some(did))?
            }
            _ => return None,
        };
        // A certificate registered for one issuer says nothing about a
        // credential that names another.
        match (&owner.1.credential_issuer, stated) {
            (Some(registered), Some(stated)) if registered != stated => None,
            _ => Some(owner),
        }
    }
}

impl<'a> Prepared<'a> {
    /// The registration a trusted certificate belongs to. Several
    /// registrations may hold the same certificate (a shared root): the one
    /// whose issuer identifier the credential states is chosen, and among
    /// those, one that is registered for this kind of credential.
    #[cfg(feature = "x509")]
    fn certificate_owner(
        &self,
        index: usize,
        stated: Option<&str>,
        report: &Report,
    ) -> Option<(&'a Pack, &'a TrustedIssuer)> {
        let anchor = self.options.trust_anchors.get(index)?;
        let mut holders = self
            .anchor_owner
            .iter()
            .zip(&self.options.trust_anchors)
            .filter(|(_, certificate)| *certificate == anchor)
            .map(|(owner, _)| *owner)
            // A certificate registered for one issuer says nothing about a
            // credential that names another.
            .filter(|(_, issuer)| match (&issuer.credential_issuer, stated) {
                (Some(registered), Some(stated)) => registered == stated,
                _ => true,
            });
        let first = holders.next()?;
        if rule_for(first.1, report).is_some() {
            return Some(first);
        }
        Some(holders.find(|(_, issuer)| rule_for(issuer, report).is_some()).unwrap_or(first))
    }

    #[cfg(not(feature = "x509"))]
    fn certificate_owner(&self, _: usize, _: Option<&str>, _: &Report) -> Option<(&'a Pack, &'a TrustedIssuer)> {
        None
    }
}

const PRESENTATION_FORMATS: [&str; 3] = ["jwt_vp_json", "vp+jwt", "ldp_vp"];

fn rule_for<'a>(issuer: &'a TrustedIssuer, report: &Report) -> Option<&'a CredentialRule> {
    issuer.credentials.iter().find(|rule| {
        report.format.as_deref() == Some(rule.format.as_str())
            && report.credential_types.iter().any(|t| t == &rule.credential_type)
    })
}

/// URLs of the resources `verify` needs for `input` and does not have yet.
/// Fetch them (HTTPS only) and pass them in [`VerifyOptions::resources`].
pub fn required_resources(
    input: &CredentialInput,
    trust: &TrustStore,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> Vec<String> {
    let prepared = prepare(trust, options);
    let b = inspect::inspect_detailed(input, &prepared.options, crypto);
    let mut urls: Vec<String> = Vec::new();
    // A status list is only evaluated for a trusted issuer, and never for a
    // credential that is rejected anyway.
    if prepared.owner(&b).is_none() || b.report.verdict == Verdict::Rejected {
        return urls;
    }
    for url in b.status.iter().flat_map(|status| status.urls()) {
        let wanted = url.starts_with("https://")
            && !options.resources.iter().any(|r| r.url == url)
            && !urls.iter().any(|u| u == url);
        if wanted {
            urls.push(url.to_string());
        }
    }
    urls
}

/// Verify a credential against `policy`.
///
/// This never fails: every outcome is a [`Report`]. The verdict is
/// `accepted`, `rejected`, `incomplete` or `unsupported`.
pub fn verify(
    input: &CredentialInput,
    policy: &Policy,
    trust: &TrustStore,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> Report {
    let prepared = prepare(trust, options);
    let mut b = inspect::inspect_detailed(input, &prepared.options, crypto);
    b.report.policy_id = policy.id.to_string();
    b.report.policy_version = POLICY_VERSION;
    if b.state(CheckId::Format) != CheckState::Passed {
        return b.report;
    }
    let is_presentation = b.report.format.as_deref().is_some_and(|f| PRESENTATION_FORMATS.contains(&f));
    if is_presentation || !b.report.embedded.is_empty() {
        b.set_detail(
            CheckId::ProfileMatch,
            CheckState::Unknown,
            ReasonCode::VerifyPresentationUnsupported,
            Some("verify evaluates one credential; hand over the credential itself, not a container of credentials"),
        );
        // A failure found on the way still outranks "not supported".
        if b.report.verdict != Verdict::Rejected {
            b.report.verdict = Verdict::Unsupported;
        }
        return b.report;
    }

    let owner = prepared.owner(&b);
    let rule = owner.and_then(|(_, issuer)| rule_for(issuer, &b.report));
    record_trust(&mut b, &prepared, trust, owner, rule);
    record_status(&mut b, owner, rule, policy, options, crypto);
    let profile = owner.zip(rule).and_then(|((pack, _), rule)| {
        let id = rule.profile.as_deref()?;
        pack.profiles.iter().find(|p| p.id == id)
    });
    record_profile(&mut b, owner, profile, policy, options);
    record_human_check(&mut b, policy, options);
    b.report.verdict = verdict(&b, policy);
    b.report
}

fn record_trust(
    b: &mut ReportBuilder,
    prepared: &Prepared<'_>,
    trust: &TrustStore,
    owner: Option<(&Pack, &TrustedIssuer)>,
    rule: Option<&CredentialRule>,
) {
    let id = CheckId::IssuerTrust;
    match (owner, rule) {
        (Some((pack, issuer)), Some(_)) => {
            let info = b.report.issuer.get_or_insert(IssuerInfo {
                id: None,
                display_name: None,
                name_source: NameSource::SelfAsserted,
            });
            info.display_name = Some(issuer.display_name.clone());
            info.name_source = NameSource::TrustedRegistry;
            let detail = format!(
                "registered as \"{}\" in trust pack {} version {} for this credential type",
                issuer.id, pack.info.pack_id, pack.info.version
            );
            b.set_detail(id, CheckState::Passed, ReasonCode::IssuerTrusted, Some(detail));
        }
        (Some((_, issuer)), None) => b.set_detail(
            id,
            CheckState::Failed,
            ReasonCode::IssuerNotAuthorizedForType,
            Some(format!("\"{}\" is registered, but not for this format and credential type", issuer.id)),
        ),
        (None, _) if b.state(CheckId::IssuerSignature) == CheckState::Failed => b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::TrustRequiresSignature,
            Some("issuer trust is only evaluated for a credential whose signature verifies"),
        ),
        (None, _) if trust.is_empty() => b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::TrustStoreRequired,
            Some("the verifier has no trust store, so no issuer is trusted"),
        ),
        (None, _) if prepared.usable.is_empty() && prepared.expired_pack => b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::TrustPackExpired,
            Some("every trust pack is expired or not yet valid at the verification time"),
        ),
        (None, _) => b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::IssuerNotTrusted,
            Some("no registered issuer's key, certificate or DID verifies this credential"),
        ),
    }
}

fn record_status(
    b: &mut ReportBuilder,
    owner: Option<(&Pack, &TrustedIssuer)>,
    rule: Option<&CredentialRule>,
    policy: &Policy,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) {
    let id = CheckId::CredentialStatus;
    let Some(reference) = b.status.clone() else {
        if rule.is_some_and(|rule| rule.status_required) {
            b.set_detail(
                id,
                CheckState::Failed,
                ReasonCode::StatusRequiredMissing,
                Some(
                    "the trust store requires a status reference for this credential type, and the credential has none",
                ),
            );
        }
        return;
    };
    let Some((_, issuer)) = owner else {
        b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::StatusRequiresTrustedIssuer,
            Some("a status list is only evaluated with the keys of a trusted issuer"),
        );
        return;
    };
    let outcome = crate::verify_status::evaluate(&reference, issuer, policy.status_max_age_secs, options, crypto);
    b.set_detail(id, outcome.state, outcome.code, Some(outcome.detail));
}

/// The verified, disclosed claim a profile attribute is read from.
fn attribute_value<'a>(report: &'a Report, claim: &str) -> Option<&'a Value> {
    report
        .claims
        .iter()
        .find(|c| c.id == claim && c.disclosed && c.integrity == ClaimIntegrity::Verified)
        .map(|c| &c.value)
}

/// End of the validity a `validUntil` attribute states: an RFC 3339 time, or
/// the last second of a full-date.
fn valid_until(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    time::parse_rfc3339(text).or_else(|| time::parse_full_date(text).map(|midnight| midnight + 86_399))
}

fn record_profile(
    b: &mut ReportBuilder,
    owner: Option<(&Pack, &TrustedIssuer)>,
    profile: Option<&Profile>,
    policy: &Policy,
    options: &VerifyOptions,
) {
    let id = CheckId::ProfileMatch;
    let set = |b: &mut ReportBuilder, state, code, detail: &str| b.set_detail(id, state, code, Some(detail));
    let Some((_, issuer)) = owner else {
        return set(
            b,
            CheckState::Unknown,
            ReasonCode::ProfileNotAvailable,
            "a profile is only applied to a credential from a trusted issuer",
        );
    };
    if policy.institution.as_deref().is_some_and(|wanted| wanted != issuer.id) {
        return set(
            b,
            CheckState::Failed,
            ReasonCode::InstitutionMismatch,
            "the credential comes from a trusted issuer other than the institution the policy asks for",
        );
    }
    let Some(profile) = profile else {
        return set(
            b,
            CheckState::Unknown,
            ReasonCode::ProfileNotAvailable,
            "the trust store defines no profile for this issuer and credential type",
        );
    };
    for rule in &profile.attributes {
        if let Some(value) = attribute_value(&b.report, &rule.claim) {
            b.report.attributes.push(Attribute {
                id: rule.id.clone(),
                value: value.clone(),
                claim: rule.claim.clone(),
            });
        }
    }
    let attribute =
        |b: &ReportBuilder, name: &str| b.report.attributes.iter().find(|a| a.id == name).map(|a| a.value.clone());

    let Some(eligibility_rule) = profile.attribute("studentEligibility") else {
        return set(
            b,
            CheckState::Unknown,
            ReasonCode::ProfileNotAvailable,
            "the profile does not say which claim states student eligibility",
        );
    };
    let Some(eligibility) = attribute(b, "studentEligibility") else {
        return set(
            b,
            CheckState::Unknown,
            ReasonCode::RequiredClaimNotDisclosed,
            "the claim that states student eligibility was not disclosed, or is not covered by a verified signature",
        );
    };
    let accepted = match &eligibility_rule.accepted {
        Some(values) => values.contains(&eligibility),
        None => eligibility == Value::Bool(true),
    };
    if !accepted {
        return set(
            b,
            CheckState::Failed,
            ReasonCode::QualificationMismatch,
            "the credential does not state a student status that the profile accepts",
        );
    }

    let skew = i64::from(options.clock_skew_secs);
    match attribute(b, "validUntil") {
        Some(value) => match valid_until(&value) {
            Some(end) if options.now.saturating_sub(skew) > end => {
                return set(b, CheckState::Failed, ReasonCode::QualificationExpired, "the student status has ended");
            }
            Some(_) => {}
            None => {
                return set(
                    b,
                    CheckState::Unknown,
                    ReasonCode::ValidityBasisMissing,
                    "the claim that states the end of the student status is not a date",
                );
            }
        },
        // Without a dedicated claim the credential's own expiry is the basis.
        None => match b.report.validity.expires_at {
            Some(end) if options.now.saturating_sub(skew) > end => {
                return set(b, CheckState::Failed, ReasonCode::QualificationExpired, "the credential has expired");
            }
            Some(_) => {}
            None => {
                return set(
                    b,
                    CheckState::Unknown,
                    ReasonCode::ValidityBasisMissing,
                    "neither the credential nor a disclosed claim says until when the student status holds",
                );
            }
        },
    }
    if policy.require_identifying_attribute && attribute(b, "fullName").is_none() && attribute(b, "portrait").is_none()
    {
        return set(
            b,
            CheckState::Unknown,
            ReasonCode::RequiredClaimNotDisclosed,
            "neither a name nor a portrait was disclosed to compare with the presenter",
        );
    }
    set(b, CheckState::Passed, ReasonCode::QualificationMatch, "the credential states an accepted student status");
}

fn record_human_check(b: &mut ReportBuilder, policy: &Policy, options: &VerifyOptions) {
    if !policy.require_human_check {
        return;
    }
    if options.human_check_confirmed {
        b.set_detail(
            CheckId::HumanCheck,
            CheckState::Passed,
            ReasonCode::HumanCheckConfirmed,
            Some("the caller states that a person compared the disclosed attributes with the presenter"),
        );
    } else {
        b.set_detail(
            CheckId::HumanCheck,
            CheckState::Unknown,
            ReasonCode::HumanCheckRequired,
            Some("the policy needs a person to compare the disclosed name or portrait with the presenter"),
        );
    }
}

fn verdict(b: &ReportBuilder, policy: &Policy) -> Verdict {
    if b.report.checks.iter().any(|c| c.state == CheckState::Failed) {
        return Verdict::Rejected;
    }
    if b.report.check(CheckId::IssuerSignature).code == ReasonCode::AlgorithmUnsupported {
        return Verdict::Unsupported;
    }
    let passed = |id| b.state(id) == CheckState::Passed;
    let mut required = vec![
        CheckId::Format,
        CheckId::IssuerSignature,
        CheckId::DisclosedClaimsIntegrity,
        CheckId::TimeValidity,
        CheckId::IssuerTrust,
        CheckId::ProfileMatch,
    ];
    if policy.require_holder_binding {
        required.extend([CheckId::HolderBinding, CheckId::PresentationBinding]);
    }
    if policy.require_human_check {
        required.push(CheckId::HumanCheck);
    }
    // A credential without a status reference is acceptable unless the trust
    // store requires one, in which case the check has failed above.
    let status = b.state(CheckId::CredentialStatus);
    let status_ok = status == CheckState::Passed || (status == CheckState::NotApplicable && b.status.is_none());
    if required.into_iter().all(passed) && status_ok {
        Verdict::Accepted
    } else {
        Verdict::Incomplete
    }
}
