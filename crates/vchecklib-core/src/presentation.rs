//! What the verifier expects of a presentation it requested.
//!
//! A holder proof (Key Binding JWT, presentation signature, mdoc DeviceAuth)
//! shows possession of a key. Whether it was made *for this verifier, in this
//! session* can only be decided against values the verifier chose itself, so
//! they are passed in explicitly. Without them `presentation_binding` stays
//! `unknown`.

/// Expected session values for one presentation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PresentationContext {
    pub(crate) nonce: Option<String>,
    pub(crate) audience: Option<String>,
    pub(crate) max_age_secs: Option<u32>,
    /// Encoded `SessionTranscript` (not wrapped in tag 24).
    pub(crate) session_transcript: Option<Vec<u8>>,
    /// OpenID4VP: an mdoc presentation must be a successful `DeviceResponse`,
    /// not a bare document or `IssuerSigned`.
    pub(crate) device_response_only: bool,
}

/// Why a presentation context was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentationContextError {
    /// The SessionTranscript is not a well-formed CBOR array of three elements.
    MalformedSessionTranscript,
}

impl std::fmt::Display for PresentationContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the SessionTranscript is not a CBOR array of three elements")
    }
}

impl std::error::Error for PresentationContextError {}

impl PresentationContext {
    pub fn new() -> Self {
        Self::default()
    }

    /// The nonce (JWT `nonce`, Data Integrity `challenge`) the verifier put
    /// in its request.
    pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// The verifier's own identifier as the holder was asked to address it
    /// (JWT `aud`, Data Integrity `domain`).
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Reject holder proofs created more than this many seconds ago.
    pub fn max_age_secs(mut self, seconds: u32) -> Self {
        self.max_age_secs = Some(seconds);
        self
    }

    /// The ISO 18013-5 `SessionTranscript` of the session, CBOR-encoded.
    /// `SessionTranscriptBytes` (the same wrapped in tag 24) is accepted too.
    #[cfg(feature = "mdoc")]
    pub fn session_transcript_cbor(mut self, bytes: &[u8]) -> Result<Self, PresentationContextError> {
        use crate::formats::cbor;
        let limits = crate::limits::Limits::default();
        let error = PresentationContextError::MalformedSessionTranscript;
        if bytes.len() > limits.max_input_bytes {
            return Err(error);
        }
        let outer = cbor::decode(bytes, &limits).map_err(|_| error)?;
        let transcript = match outer.embedded_cbor() {
            Some(inner) => inner,
            None => bytes,
        };
        let node = cbor::decode(transcript, &limits).map_err(|_| error)?;
        if node.as_array().map(<[_]>::len) != Some(3) {
            return Err(error);
        }
        self.session_transcript = Some(transcript.to_vec());
        Ok(self)
    }

    /// Whether there is anything to compare a JWT or Data Integrity holder
    /// proof with.
    pub(crate) fn expects_binding(&self) -> bool {
        self.nonce.is_some() || self.audience.is_some() || self.max_age_secs.is_some()
    }
}

#[cfg(all(test, feature = "mdoc"))]
mod tests {
    use super::*;

    #[test]
    fn session_transcript_shapes() {
        // [null, null, "x"]
        let plain = [0x83, 0xf6, 0xf6, 0x61, 0x78];
        let context = PresentationContext::new().session_transcript_cbor(&plain).unwrap();
        assert_eq!(context.session_transcript.as_deref(), Some(&plain[..]));
        // 24(h'83f6f66178')
        let wrapped = [0xd8, 0x18, 0x45, 0x83, 0xf6, 0xf6, 0x61, 0x78];
        let context = PresentationContext::new().session_transcript_cbor(&wrapped).unwrap();
        assert_eq!(context.session_transcript.as_deref(), Some(&plain[..]));
        for bad in [&[0x82, 0xf6, 0xf6][..], &[0xa0], &[0x83, 0xf6], &[0x83, 0xf6, 0xf6, 0xf6, 0x00], &[]] {
            assert!(PresentationContext::new().session_transcript_cbor(bad).is_err());
        }
    }
}
