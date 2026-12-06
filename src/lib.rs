//! `data-recovery`: a local, unprivileged Linux CLI that carves intact PNG and
//! JPEG files out of an existing raw disk image without modifying the image.
//!
//! The command and manifest contracts are documented in
//! `docs/ARCHITECTURE.md`.
//!
//! Module ownership (per the playbook):
//!
//! | Module | Task |
//! | --- | --- |
//! | [`source`], [`scanner`] | Task 2 (read and scan) |
//! | [`format`] | Task 3 (format validators) |
//! | [`manifest`], [`exporter`] | Task 4 (manifest and export) |
//! | [`cli`] | Task 6 (wire CLI and integrate) |
//!
//! Apply `SECURITY.md` to input opening, destination handling, resource limits,
//! and diagnostics throughout.

pub mod cli;
pub mod error;
pub mod exporter;
pub mod format;
pub mod limits;
pub mod manifest;
pub mod scanner;
pub mod source;
pub mod types;

// Crate-internal SHA-256 (added in Task 2). Not part of the public API; used by
// `source` for the image fingerprint and by `scanner`/`exporter` for digests.
mod hash;

// Centralized filesystem policy (added in Task 4): hardened opening shared by
// `source` and `manifest`, and descriptor-anchored publication used by
// `exporter`. Not part of the public API.
mod fsutil;

pub use error::{Error, ExitCode, Limit, Result};
pub use types::{Candidate, CandidateId, Format, Sha256};
