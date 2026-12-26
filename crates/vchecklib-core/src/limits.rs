//! Resource limits applied to untrusted input (SEC-01).

/// Upper bounds enforced while parsing. The defaults are deliberately small;
/// raise them only for inputs you have a reason to expect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Maximum size of a directly supplied credential, in bytes.
    pub max_input_bytes: usize,
    /// Maximum nesting depth of JSON and CBOR structures.
    pub max_depth: usize,
    /// Maximum number of SD-JWT disclosures.
    pub max_disclosures: usize,
    /// Maximum number of CBOR data items in one decoding pass. Byte strings that
    /// embed further CBOR (tag 24) are decoded in passes of their own, each
    /// bounded by this limit and, in total, by `max_input_bytes`.
    pub max_cbor_items: usize,
    /// Maximum number of certificates in an embedded chain.
    pub max_certificates: usize,
    /// Maximum number of credentials inside a presentation or device response.
    pub max_embedded_credentials: usize,
    /// Maximum size of a decompressed status list, in bytes.
    pub max_status_list_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_input_bytes: 2 * 1024 * 1024,
            max_depth: 32,
            max_disclosures: 512,
            max_cbor_items: 100_000,
            max_certificates: 8,
            max_embedded_credentials: 16,
            max_status_list_bytes: 4 * 1024 * 1024,
        }
    }
}
