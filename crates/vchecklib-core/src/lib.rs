//! # vchecklib-core
//!
//! The I/O-free verification core of vchecklib. It parses credentials,
//! builds the exact byte strings that signatures cover, decides which key and
//! algorithm are acceptable, and produces a typed [`Report`].
//!
//! The core has no clock, no network, no storage and no async runtime. The
//! host injects the verification time and a [`CryptoProvider`]; everything
//! else is a pure function of the input.
//!
//! Most applications should depend on the `vchecklib` facade crate instead.

#![forbid(unsafe_code)]
// Shared helpers are written once for all formats. With only some formats
// enabled, part of them is unused; that is expected, not a defect.
#![cfg_attr(
    not(all(feature = "sd-jwt", feature = "jwt-vc", feature = "mdoc", feature = "w3c-di", feature = "x509")),
    allow(dead_code, unused_imports, unused_variables)
)]

mod b64;
#[doc(hidden)]
pub mod conformance;
pub mod crypto;
mod dcql;
mod did;
mod error;
mod formats;
mod inspect;
#[cfg(feature = "w3c-di")]
mod jcs;
mod jose;
mod json;
mod keys;
mod limits;
mod openid4vp;
mod openid4vp_keys;
mod presentation;
pub mod report;
mod status;
pub mod time;
mod trust;
mod verify;
mod verify_status;
#[cfg(feature = "x509")]
mod x509;

pub use crypto::{CryptoError, CryptoProvider, HashAlgorithm, P256KeyPair, PublicKey, SignatureAlgorithm};
pub use dcql::{DcqlError, DcqlQuery};
pub use inspect::{inspect, CredentialInput, FormatHint, InspectOptions};
pub use keys::{KnownKey, KnownKeyError};
pub use limits::Limits;
pub use openid4vp::{
    query_for_policy, response_required_resources, verify_response, PresentedCredential, RequestError, RequestOptions,
    ResponseInput, ResponseReport, Transaction, DEFAULT_REQUEST_LIFETIME_SECS,
};
pub use openid4vp_keys::{EncryptionKey, RequestSigner};
pub use presentation::{PresentationContext, PresentationContextError};
pub use report::{
    Attribute, CertificateInfo, Check, CheckId, CheckState, Claim, ClaimIntegrity, IssuerInfo, KeySource, NameSource,
    ReasonCode, Report, SignatureInfo, Validity, Verdict, POLICY_INSPECT_GENERIC, REPORT_SCHEMA_VERSION,
};
pub use trust::{TrustPackError, TrustPackInfo, TrustStore, TRUST_PACK_SCHEMA_VERSION, TRUST_PACK_TYP};
pub use verify::{required_resources, verify, Policy, Resource, VerifyOptions, POLICY_VERSION};
#[cfg(feature = "x509")]
pub use x509::{TrustAnchor, TrustAnchorError};

/// Version of the verification core, reported in every [`Report`] and by
/// every language binding.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Format families compiled into this build.
pub fn enabled_formats() -> Vec<&'static str> {
    let mut formats = Vec::new();
    if cfg!(feature = "sd-jwt") {
        formats.push("sd-jwt");
    }
    if cfg!(feature = "jwt-vc") {
        formats.push("jwt-vc");
    }
    if cfg!(feature = "w3c-di") {
        formats.push("w3c-di");
    }
    if cfg!(feature = "mdoc") {
        formats.push("mdoc");
    }
    formats
}
