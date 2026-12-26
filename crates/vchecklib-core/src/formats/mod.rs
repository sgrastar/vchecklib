//! Format adapters. Each adapter owns the rules of one credential format and
//! fills in a report; none of them performs I/O.

pub(crate) mod common;

#[cfg(feature = "mdoc")]
pub(crate) mod cbor;
#[cfg(feature = "mdoc")]
pub(crate) mod cose;
#[cfg(feature = "w3c-di")]
pub(crate) mod data_integrity;
#[cfg(feature = "jwt-vc")]
pub(crate) mod jwt_vc;
#[cfg(feature = "mdoc")]
pub(crate) mod mdoc;
#[cfg(feature = "sd-jwt")]
pub(crate) mod sd_jwt;
#[cfg(any(feature = "jwt-vc", feature = "w3c-di"))]
pub(crate) mod w3c_model;
