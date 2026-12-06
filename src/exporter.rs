//! Verified, no-overwrite export of selected candidates. **Owner: Task 4.**
//!
//! `recover` resolves every requested ID against the manifest *before*
//! publishing anything, verifying first that the source still matches the
//! manifest header (size and fingerprint). Each export is then, per
//! `SECURITY.md` (Destination, File publication, Integrity): structurally
//! re-validated and range-checked against the source, streamed into a private
//! `0600` staging file anchored to a verified directory descriptor, flushed,
//! verified byte-for-byte against the candidate digest, and published with an
//! atomic no-replace link. An existing entry is treated as a collision. A failed
//! export leaves earlier successful exports in place; every requested ID gets an
//! outcome so a partial run is clear.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::error::{Error, ExitCode, Limit, Result};
use crate::format::{default_validators, Validation, Validator};
use crate::hash::Sha256Hasher;
use crate::source::Source;
use crate::types::{Candidate, CandidateId, Sha256};
use crate::{fsutil, limits, manifest};

/// Buffer size for streaming candidate bytes during export.
const EXPORT_BUF_LEN: usize = 64 * 1024;

/// Export bounds. Defaults come from [`crate::limits`].
#[derive(Debug, Clone)]
pub struct ExportConfig {
    /// Maximum total bytes published in one invocation.
    pub max_export_bytes: u64,
    /// Maximum number of IDs accepted in one invocation.
    pub max_requested_ids: usize,
}

impl Default for ExportConfig {
    fn default() -> Self {
        ExportConfig {
            max_export_bytes: limits::MAX_EXPORT_BYTES,
            max_requested_ids: limits::MAX_REQUESTED_IDS,
        }
    }
}

/// The disposition of a single requested export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportStatus {
    /// The file was published and its durability confirmed.
    Published,
    /// The file may be visible but its durability could not be confirmed.
    DurabilityUncertain,
    /// The export did not publish a file.
    Failed,
}

/// The reported result of one requested export.
#[derive(Debug, Clone)]
pub struct ExportOutcome {
    /// The requested candidate ID.
    pub id: CandidateId,
    /// The export file name within the destination.
    pub name: String,
    /// What happened to this export.
    pub status: ExportStatus,
    /// The verified digest of the published bytes, when published.
    pub sha256: Option<Sha256>,
    /// A short, path-free explanation for a non-published outcome.
    pub message: Option<String>,
}

/// The aggregate result of a `recover` invocation.
#[derive(Debug, Clone, Default)]
pub struct RecoverReport {
    /// One outcome per requested ID, in request order.
    pub outcomes: Vec<ExportOutcome>,
}

impl RecoverReport {
    /// Whether any requested export failed to publish.
    pub fn any_failed(&self) -> bool {
        self.outcomes
            .iter()
            .any(|outcome| outcome.status == ExportStatus::Failed)
    }

    /// The process exit status for this report: [`ExitCode::Failure`] if any
    /// export failed (incomplete recovery), otherwise [`ExitCode::Success`].
    pub fn exit_code(&self) -> ExitCode {
        if self.any_failed() {
            ExitCode::Failure
        } else {
            ExitCode::Success
        }
    }
}

/// Recover the `requested` candidate IDs described by `manifest` from `source`,
/// publishing verified files into `out_dir` (which must already exist) without
/// overwriting existing entries.
pub fn recover(
    source: &Source,
    manifest: &Path,
    out_dir: &Path,
    requested: &[CandidateId],
    config: &ExportConfig,
) -> Result<RecoverReport> {
    if requested.len() > config.max_requested_ids {
        return Err(Error::LimitExceeded(Limit::RequestedIds));
    }
    let mut requested_set = HashSet::with_capacity(requested.len());
    for id in requested {
        if !requested_set.insert(*id) {
            return Err(Error::InvalidInput(
                "a candidate id was requested more than once".to_string(),
            ));
        }
    }

    // Verify and anchor to the destination directory before touching inputs.
    let dir = open_destination(out_dir)?;

    // Read the manifest header and confirm the source still matches it.
    let manifest_file = fsutil::open_regular_readonly(manifest)
        .map_err(|err| Error::InvalidInput(format!("cannot open manifest: {err}")))?;
    let mut reader = BufReader::new(manifest_file);
    let header = manifest::read_header(&mut reader)?;
    if source.size() != header.image_size || source.sha256()? != header.image_sha256 {
        return Err(Error::SourceChanged);
    }

    // Phase A: resolve requested candidates, enforcing stream invariants
    // (strictly ascending offsets imply unique IDs; bounded candidate count).
    let mut matched: HashMap<CandidateId, Candidate> = HashMap::new();
    let mut count = 0usize;
    let mut last_offset: Option<u64> = None;
    while let Some(candidate) = manifest::read_candidate(&mut reader, &header)? {
        count += 1;
        if count > limits::MAX_CANDIDATES {
            return Err(Error::LimitExceeded(Limit::Candidates));
        }
        if let Some(prev) = last_offset {
            if candidate.offset() <= prev {
                return Err(Error::InvalidManifest(
                    "candidate offsets must be strictly ascending".to_string(),
                ));
            }
        }
        last_offset = Some(candidate.offset());
        if requested_set.contains(&candidate.id) {
            matched.insert(candidate.id, candidate);
        }
    }

    // Every requested ID must exist; fail before publishing anything.
    let mut ordered = Vec::with_capacity(requested.len());
    for id in requested {
        match matched.get(id) {
            Some(candidate) => ordered.push(candidate.clone()),
            None => return Err(Error::UnknownId(*id)),
        }
    }

    // Phase B: verify and publish each candidate in request order.
    let validators = default_validators();
    let mut report = RecoverReport::default();
    let mut remaining_budget = config.max_export_bytes;
    for candidate in &ordered {
        if candidate.length > remaining_budget {
            report.outcomes.push(failed(
                candidate.id,
                candidate.export_name(),
                "export byte budget exhausted",
            ));
            continue;
        }
        let outcome = export_one(source, &dir, candidate, &validators)?;
        if matches!(
            outcome.status,
            ExportStatus::Published | ExportStatus::DurabilityUncertain
        ) {
            remaining_budget -= candidate.length;
        }
        report.outcomes.push(outcome);
    }
    Ok(report)
}

/// Open and verify the destination directory: an existing directory, reached
/// without following a symlinked final component, owned by the current user and
/// not writable by other users (`SECURITY.md`, Destination).
fn open_destination(path: &Path) -> Result<File> {
    let dir = fsutil::open_directory(path)
        .map_err(|err| Error::InvalidInput(format!("cannot open destination directory: {err}")))?;
    let metadata = dir
        .metadata()
        .map_err(|err| Error::InvalidInput(format!("cannot stat destination directory: {err}")))?;
    if metadata.uid() != fsutil::euid() {
        return Err(Error::InvalidInput(
            "destination directory is not owned by the current user".to_string(),
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(Error::InvalidInput(
            "destination directory is writable by other users".to_string(),
        ));
    }
    Ok(dir)
}

fn export_one(
    source: &Source,
    dir: &File,
    candidate: &Candidate,
    validators: &[Box<dyn Validator>],
) -> Result<ExportOutcome> {
    let name = candidate.export_name();

    // (a) Re-validate structure and range against the fingerprint-verified source.
    let validator = match validators.iter().find(|v| v.format() == candidate.format()) {
        Some(validator) => validator,
        None => {
            return Ok(failed(
                candidate.id,
                name,
                "no validator for candidate format",
            ))
        }
    };
    match validator.validate(source, candidate.offset(), candidate.length)? {
        Validation::Valid { length } if length == candidate.length => {}
        _ => {
            return Ok(failed(
                candidate.id,
                name,
                "candidate failed structural re-validation",
            ))
        }
    }

    // (b) Create a private staging file anchored to the destination descriptor.
    let (mut staging, staging_name) = fsutil::create_staging_unique(dir).map_err(Error::Io)?;
    let mut guard = fsutil::StagingGuard::new(dir, staging_name.clone());

    // (c) Copy the candidate bytes from the source into staging.
    let mut pos = candidate.offset();
    let mut remaining = candidate.length;
    let mut buf = vec![0u8; EXPORT_BUF_LEN];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let got = source.read_at(pos, &mut buf[..want])?;
        if got == 0 {
            return Ok(failed(
                candidate.id,
                name,
                "source range ended before the candidate length",
            ));
        }
        staging.write_all(&buf[..got])?;
        pos += got as u64;
        remaining -= got as u64;
    }

    // (d) Flush, then verify the staged bytes against the candidate digest.
    staging.sync_all()?;
    staging.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256Hasher::new();
    loop {
        let got = staging.read(&mut buf)?;
        if got == 0 {
            break;
        }
        hasher.update(&buf[..got]);
    }
    let digest = Sha256::from_bytes(hasher.finish());
    if digest != candidate.sha256 {
        return Ok(failed(
            candidate.id,
            name,
            "staged bytes did not match the expected digest",
        ));
    }

    // (e) Publish atomically without replacing an existing entry.
    match fsutil::publish_no_replace(dir, &staging_name, &name) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            return Ok(failed(
                candidate.id,
                name,
                "destination already contains an entry with this name",
            ));
        }
        Err(err) => return Err(Error::Io(err)),
    }

    // (f) Make the new entry durable, then drop the staging name.
    let durable = fsutil::fsync_dir(dir).is_ok();
    let _ = fsutil::remove_staging(dir, &staging_name);
    guard.disarm();

    if durable {
        Ok(ExportOutcome {
            id: candidate.id,
            name,
            status: ExportStatus::Published,
            sha256: Some(digest),
            message: None,
        })
    } else {
        Ok(ExportOutcome {
            id: candidate.id,
            name,
            status: ExportStatus::DurabilityUncertain,
            sha256: Some(digest),
            message: Some(
                "file is visible but its durability is uncertain; inspect it before retrying"
                    .to_string(),
            ),
        })
    }
}

fn failed(id: CandidateId, name: String, message: &str) -> ExportOutcome {
    ExportOutcome {
        id,
        name,
        status: ExportStatus::Failed,
        sha256: None,
        message: Some(message.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{scan, ScanConfig};
    use crate::source::test_support::image_source;
    use crate::types::Format;
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "data-recovery-out-{}-{nanos}-{n}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
            TempDir(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct ManifestFile(PathBuf);
    impl Drop for ManifestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn png_bytes() -> Vec<u8> {
        fn chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
            // CRC via the same table-based routine used by the validator.
            let mut out = Vec::new();
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(ctype);
            out.extend_from_slice(data);
            out.extend_from_slice(&crate::format::chunk_crc(ctype, data));
            out
        }
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend(chunk(b"IHDR", &[0u8; 13]));
        png.extend(chunk(b"IDAT", &[1, 2, 3, 4, 5]));
        png.extend(chunk(b"IEND", &[]));
        png
    }

    fn jpeg_bytes() -> Vec<u8> {
        fn segment(code: u8, payload: &[u8]) -> Vec<u8> {
            let len = (payload.len() + 2) as u16;
            let mut out = vec![0xff, code];
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        let mut jpeg = vec![0xff, 0xd8];
        jpeg.extend(segment(0xc0, &[0x08, 0x00, 0x01, 0x00, 0x01, 0x01]));
        jpeg.extend(segment(0xda, &[0x01, 0x01, 0x00]));
        jpeg.extend_from_slice(&[0x12, 0x34, 0xff, 0x00, 0x56, 0xff, 0xd9]);
        jpeg
    }

    struct Fixture {
        image: Vec<u8>,
        png_off: u64,
        jpeg_off: u64,
        png: Vec<u8>,
        jpeg: Vec<u8>,
    }

    fn fixture() -> Fixture {
        let png = png_bytes();
        let jpeg = jpeg_bytes();
        let mut image = vec![0u8; 32];
        let png_off = image.len() as u64;
        image.extend_from_slice(&png);
        image.extend(vec![0u8; 16]);
        let jpeg_off = image.len() as u64;
        image.extend_from_slice(&jpeg);
        image.extend(vec![0u8; 16]);
        Fixture {
            image,
            png_off,
            jpeg_off,
            png,
            jpeg,
        }
    }

    fn write_manifest(source: &Source) -> ManifestFile {
        let mut buf = Vec::new();
        manifest::write_header(
            &mut buf,
            &manifest::Header::new(source.size(), source.sha256().unwrap()),
        )
        .unwrap();
        scan(
            source,
            &default_validators(),
            &ScanConfig::default(),
            &mut |c| manifest::write_candidate(&mut buf, c),
        )
        .unwrap();

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "data-recovery-manifest-{}-{nanos}",
            std::process::id()
        ));
        std::fs::write(&path, &buf).unwrap();
        ManifestFile(path)
    }

    #[test]
    fn recovers_selected_candidates_and_preserves_the_image() {
        let fx = fixture();
        let (src, _img) = image_source(&fx.image);
        let image_before = src.sha256().unwrap();
        let mani = write_manifest(&src);
        let out = TempDir::new();

        let requested = vec![
            CandidateId::new(Format::Png, fx.png_off),
            CandidateId::new(Format::Jpeg, fx.jpeg_off),
        ];
        let report = recover(
            &src,
            &mani.0,
            out.path(),
            &requested,
            &ExportConfig::default(),
        )
        .unwrap();

        assert_eq!(report.outcomes.len(), 2);
        assert!(!report.any_failed());
        assert_eq!(report.exit_code(), ExitCode::Success);
        assert!(report
            .outcomes
            .iter()
            .all(|o| o.status == ExportStatus::Published));

        let png_path = out.path().join(format!("png-{}.png", fx.png_off));
        let jpeg_path = out.path().join(format!("jpeg-{}.jpg", fx.jpeg_off));
        assert_eq!(std::fs::read(&png_path).unwrap(), fx.png);
        assert_eq!(std::fs::read(&jpeg_path).unwrap(), fx.jpeg);

        // The source image is unchanged.
        assert_eq!(src.sha256().unwrap(), image_before);
    }

    #[test]
    fn existing_destination_is_a_collision_and_does_not_overwrite() {
        let fx = fixture();
        let (src, _img) = image_source(&fx.image);
        let mani = write_manifest(&src);
        let out = TempDir::new();

        let png_path = out.path().join(format!("png-{}.png", fx.png_off));
        std::fs::write(&png_path, b"precious").unwrap();

        let requested = vec![
            CandidateId::new(Format::Png, fx.png_off),
            CandidateId::new(Format::Jpeg, fx.jpeg_off),
        ];
        let report = recover(
            &src,
            &mani.0,
            out.path(),
            &requested,
            &ExportConfig::default(),
        )
        .unwrap();

        assert_eq!(report.outcomes[0].status, ExportStatus::Failed);
        assert_eq!(report.outcomes[1].status, ExportStatus::Published);
        // The pre-existing file was not overwritten.
        assert_eq!(std::fs::read(&png_path).unwrap(), b"precious");
    }

    #[test]
    fn unknown_requested_id_fails_before_publishing() {
        let fx = fixture();
        let (src, _img) = image_source(&fx.image);
        let mani = write_manifest(&src);
        let out = TempDir::new();

        let requested = vec![CandidateId::new(Format::Png, 999_999)];
        let err = recover(
            &src,
            &mani.0,
            out.path(),
            &requested,
            &ExportConfig::default(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::UnknownId(_)));
        // Nothing was written.
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);
    }

    #[test]
    fn changed_source_fails() {
        let fx = fixture();
        let (src, _img) = image_source(&fx.image);
        let mani = write_manifest(&src);
        let out = TempDir::new();

        // A different image whose fingerprint will not match the manifest header.
        let mut other = fx.image.clone();
        other[0] ^= 0xff;
        let (other_src, _other_img) = image_source(&other);

        let requested = vec![CandidateId::new(Format::Png, fx.png_off)];
        let err = recover(
            &other_src,
            &mani.0,
            out.path(),
            &requested,
            &ExportConfig::default(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::SourceChanged));
    }

    #[test]
    fn duplicate_requested_id_is_rejected() {
        let fx = fixture();
        let (src, _img) = image_source(&fx.image);
        let mani = write_manifest(&src);
        let out = TempDir::new();

        let id = CandidateId::new(Format::Png, fx.png_off);
        let err = recover(
            &src,
            &mani.0,
            out.path(),
            &[id, id],
            &ExportConfig::default(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
    }
}
