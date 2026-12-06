//! The crate's error contract and process exit-status mapping.
//!
//! The architecture requires three process exit codes and distinct reporting of
//! operational conditions (no matches, limit exhaustion, source changes,
//! destination collisions, partial success, uncertain durability). This module
//! freezes that contract. Per `SECURITY.md` (Privacy), error messages must not
//! embed source paths, image contents, or raw manifest text.

use std::fmt;

use crate::types::CandidateId;

/// Convenience alias for fallible operations in this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Process exit status, as defined by the CLI contract in the architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    /// The command completed successfully (exit `0`).
    Success,
    /// An operational failure, including incomplete recovery (exit `1`).
    Failure,
    /// Invalid CLI usage or invalid inputs (exit `2`).
    Usage,
}

impl ExitCode {
    /// The numeric exit code handed to the operating system.
    pub fn code(self) -> u8 {
        match self {
            ExitCode::Success => 0,
            ExitCode::Failure => 1,
            ExitCode::Usage => 2,
        }
    }
}

/// A bounded resource whose documented limit was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// Number of emitted candidates ([`crate::limits::MAX_CANDIDATES`]).
    Candidates,
    /// A single candidate's length ([`crate::limits::MAX_CANDIDATE_LEN`]).
    CandidateLength,
    /// A single manifest record's byte length ([`crate::limits::MAX_MANIFEST_LINE_LEN`]).
    ManifestLine,
    /// Number of IDs requested in one recover invocation ([`crate::limits::MAX_REQUESTED_IDS`]).
    RequestedIds,
    /// Total bytes exported in one recover invocation ([`crate::limits::MAX_EXPORT_BYTES`]).
    ExportBytes,
}

impl Limit {
    /// A short, stable identifier for the limit, safe to display.
    pub fn as_str(self) -> &'static str {
        match self {
            Limit::Candidates => "candidate count",
            Limit::CandidateLength => "candidate length",
            Limit::ManifestLine => "manifest record length",
            Limit::RequestedIds => "requested id count",
            Limit::ExportBytes => "export byte budget",
        }
    }
}

/// The crate's error type. Variants map to an [`ExitCode`] via [`Error::exit_code`].
#[derive(Debug)]
pub enum Error {
    /// Invalid command-line usage (unknown flag, missing argument, bad grammar).
    Usage(String),
    /// A supplied argument value was invalid (for example a non-canonical ID).
    InvalidInput(String),
    /// The input image is not an acceptable regular file, or failed input checks.
    InvalidImage(String),
    /// A manifest record was malformed or violated the versioned schema.
    InvalidManifest(String),
    /// A requested candidate ID is not present in the manifest.
    UnknownId(CandidateId),
    /// A candidate's byte range falls outside the current source.
    OutOfRange(CandidateId),
    /// The source size or fingerprint no longer matches the manifest header.
    SourceChanged,
    /// An existing destination entry collides with an export name.
    DestinationCollision(String),
    /// Staged bytes did not match the candidate hash before publication.
    ExportVerificationFailed(CandidateId),
    /// A file was published but its durability could not be confirmed.
    DurabilityUncertain(String),
    /// A documented resource limit was reached.
    LimitExceeded(Limit),
    /// The operation was interrupted; no further exports were accepted.
    Interrupted,
    /// An underlying I/O error. Its `Display` does not include file paths.
    Io(std::io::Error),
}

impl Error {
    /// Map this error to the process exit status defined by the CLI contract.
    ///
    /// Usage errors and invalid inputs surface as [`ExitCode::Usage`] (`2`);
    /// everything else is an operational [`ExitCode::Failure`] (`1`).
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Error::Usage(_)
            | Error::InvalidInput(_)
            | Error::InvalidImage(_)
            | Error::InvalidManifest(_)
            | Error::UnknownId(_)
            | Error::OutOfRange(_) => ExitCode::Usage,
            Error::SourceChanged
            | Error::DestinationCollision(_)
            | Error::ExportVerificationFailed(_)
            | Error::DurabilityUncertain(_)
            | Error::LimitExceeded(_)
            | Error::Interrupted
            | Error::Io(_) => ExitCode::Failure,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(msg) => write!(f, "usage error: {msg}"),
            Error::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Error::InvalidImage(msg) => write!(f, "invalid image: {msg}"),
            Error::InvalidManifest(msg) => write!(f, "invalid manifest: {msg}"),
            Error::UnknownId(id) => write!(f, "unknown candidate id: {id}"),
            Error::OutOfRange(id) => write!(f, "candidate out of range: {id}"),
            Error::SourceChanged => {
                write!(
                    f,
                    "source changed: size or fingerprint does not match the manifest"
                )
            }
            Error::DestinationCollision(name) => {
                write!(f, "destination already contains an entry named {name}")
            }
            Error::ExportVerificationFailed(id) => {
                write!(f, "export verification failed for {id}")
            }
            Error::DurabilityUncertain(name) => write!(
                f,
                "{name} may be visible but its durability is uncertain; inspect it before retrying"
            ),
            Error::LimitExceeded(limit) => write!(f, "limit exceeded: {}", limit.as_str()),
            Error::Interrupted => write!(f, "interrupted; no further exports were accepted"),
            Error::Io(err) => write!(f, "i/o error: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_stable() {
        assert_eq!(ExitCode::Success.code(), 0);
        assert_eq!(ExitCode::Failure.code(), 1);
        assert_eq!(ExitCode::Usage.code(), 2);
    }

    #[test]
    fn usage_class_errors_map_to_exit_two() {
        assert_eq!(Error::Usage("x".into()).exit_code(), ExitCode::Usage);
        assert_eq!(
            Error::InvalidManifest("x".into()).exit_code(),
            ExitCode::Usage
        );
    }

    #[test]
    fn operational_errors_map_to_exit_one() {
        assert_eq!(Error::SourceChanged.exit_code(), ExitCode::Failure);
        assert_eq!(Error::Interrupted.exit_code(), ExitCode::Failure);
    }
}
