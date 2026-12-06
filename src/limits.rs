//! Documented resource limits and scan geometry.
//!
//! These constants freeze the bounds required by `SECURITY.md` (Resource
//! limits) and the architecture. Reaching a bound is reported via
//! [`crate::error::Limit`]; values may be reconfirmed before the interface is
//! frozen for release, but their presence and meaning are part of the contract.

/// Manifest schema version written in, and required by, the header record.
pub const MANIFEST_VERSION: u32 = 1;

/// Length in bytes of the longest format signature ([`crate::Format::signature`]).
pub const MAX_SIGNATURE_LEN: usize = 8;

/// Overlap carried between consecutive scan chunks so a signature split across a
/// chunk boundary is still found exactly once.
pub const SCAN_OVERLAP: usize = MAX_SIGNATURE_LEN - 1;

/// Size of each scan chunk read from the source (1 MiB).
pub const SCAN_CHUNK_SIZE: usize = 1 << 20;

/// Maximum length of a single candidate (64 MiB). Longer matches are skipped and
/// counted in the scan summary rather than emitted.
pub const MAX_CANDIDATE_LEN: u64 = 64 << 20;

/// Maximum number of candidates emitted by a single scan.
pub const MAX_CANDIDATES: usize = 1_000_000;

/// Maximum byte length of a single manifest record line.
pub const MAX_MANIFEST_LINE_LEN: usize = 64 * 1024;

/// Maximum number of IDs accepted in one `recover` invocation.
pub const MAX_REQUESTED_IDS: usize = 10_000;

/// Maximum total bytes exported by one `recover` invocation (64 GiB).
pub const MAX_EXPORT_BYTES: u64 = 64 << 30;
