//! Format validators. **Owner: Task 3.**
//!
//! A validator is given a source, a start offset, and a maximum length. It
//! returns the validated length, rejects the candidate with a reason, or
//! propagates a read error. Validation is structural only and must never decode
//! or render untrusted image data (see `docs/ARCHITECTURE.md`).

mod jpeg;
mod png;
mod reader;

pub use jpeg::JpegValidator;
pub use png::PngValidator;

#[cfg(test)]
pub(crate) use png::chunk_crc;

use crate::error::Result;
use crate::source::Source;
use crate::types::Format;

/// The outcome of validating a single candidate, excluding read errors (which
/// are returned as `Err` from [`Validator::validate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Validation {
    /// The candidate is structurally valid with this exact byte length.
    Valid {
        /// Validated candidate length in bytes.
        length: u64,
    },
    /// The candidate was rejected for the given reason.
    Rejected(RejectReason),
}

/// Why a candidate failed structural validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// The leading signature did not match.
    Signature,
    /// The structure ran past the available bytes or the length limit.
    Truncated,
    /// The candidate would exceed the configured maximum length.
    Oversized,
    /// A chunk or segment length was out of bounds.
    BadStructure,
    /// A PNG chunk CRC did not match.
    BadCrc,
    /// A JPEG marker was invalid or out of order.
    BadMarker,
    /// A required header or segment was missing.
    MissingRequiredSegment,
    /// The expected terminator was absent or malformed.
    BadTerminator,
}

impl RejectReason {
    /// A short, stable identifier for the reason, safe to display.
    pub fn as_str(self) -> &'static str {
        match self {
            RejectReason::Signature => "signature mismatch",
            RejectReason::Truncated => "truncated",
            RejectReason::Oversized => "oversized",
            RejectReason::BadStructure => "bad structure",
            RejectReason::BadCrc => "bad crc",
            RejectReason::BadMarker => "bad marker",
            RejectReason::MissingRequiredSegment => "missing required segment",
            RejectReason::BadTerminator => "bad terminator",
        }
    }
}

/// Structural validator for one format.
pub trait Validator {
    /// The format this validator recognizes.
    fn format(&self) -> Format;

    /// Validate the candidate beginning at `offset`, reading at most `max_len`
    /// bytes from `source`. Returns the validated length, a rejection, or a
    /// propagated read error.
    fn validate(&self, source: &Source, offset: u64, max_len: u64) -> Result<Validation>;
}

/// The default validator set: one validator per supported format.
pub fn default_validators() -> Vec<Box<dyn Validator>> {
    vec![Box::new(PngValidator), Box::new(JpegValidator)]
}
