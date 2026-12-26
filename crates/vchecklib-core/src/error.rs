//! Internal failure type used while parsing. Failures become checks in a
//! report; they are not surfaced as `Err` to the caller.

use crate::report::ReasonCode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fail {
    pub code: ReasonCode,
    pub detail: String,
    /// `true` when the input is well-formed but outside what this build supports.
    pub unsupported: bool,
}

impl Fail {
    pub fn malformed(code: ReasonCode, detail: impl Into<String>) -> Self {
        Fail { code, detail: detail.into(), unsupported: false }
    }

    pub fn unsupported(code: ReasonCode, detail: impl Into<String>) -> Self {
        Fail { code, detail: detail.into(), unsupported: true }
    }
}

pub(crate) type PResult<T> = Result<T, Fail>;
