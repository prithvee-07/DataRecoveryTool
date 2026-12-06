//! Signature scanning over the source in bounded, overlapping chunks.
//! **Owner: Task 2.**
//!
//! The scanner reads fixed-size chunks and, at each offset, checks the leading
//! signature of every supplied validator's format. A signature match triggers a
//! bounded validation call; a valid result is hashed over its exact bytes and
//! streamed to the sink. Consecutive chunks re-read a small overlap so a
//! signature straddling a chunk boundary is examined exactly once, giving
//! candidates in ascending offset order without duplicates. Memory stays bounded
//! by the chunk size regardless of image size.

use std::cmp::max;

use crate::error::{Error, Limit, Result};
use crate::format::{Validation, Validator};
use crate::limits;
use crate::source::Source;
use crate::types::{Candidate, CandidateId};

/// Scan geometry and bounds. Defaults come from [`crate::limits`].
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Size of each chunk read from the source. Must be at least the lookahead
    /// (the longest signature, and at least `overlap + 1`).
    pub chunk_size: usize,
    /// Bytes carried over between consecutive chunks.
    pub overlap: usize,
    /// Maximum accepted candidate length; longer matches are skipped.
    pub max_candidate_len: u64,
    /// Maximum number of candidates to emit before failing.
    pub max_candidates: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            chunk_size: limits::SCAN_CHUNK_SIZE,
            overlap: limits::SCAN_OVERLAP,
            max_candidate_len: limits::MAX_CANDIDATE_LEN,
            max_candidates: limits::MAX_CANDIDATES,
        }
    }
}

/// Summary statistics for a completed scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSummary {
    /// Number of candidates emitted to the sink.
    pub emitted: usize,
    /// Number of signature matches skipped for exceeding the length limit.
    pub skipped_oversized: usize,
}

/// Scan `source` for candidate files using `validators`, invoking `sink` once
/// for each validated candidate in ascending offset order, without duplicates.
///
/// Returning `Err` from `sink` aborts the scan and propagates the error, so the
/// caller can stream candidates (for example into a manifest writer) and stop on
/// a write failure. Emitting more than `config.max_candidates` candidates fails
/// with [`Error::LimitExceeded`].
pub fn scan(
    source: &Source,
    validators: &[Box<dyn Validator>],
    config: &ScanConfig,
    sink: &mut dyn FnMut(&Candidate) -> Result<()>,
) -> Result<ScanSummary> {
    let max_sig_len = validators
        .iter()
        .map(|v| v.format().signature().len())
        .max()
        .unwrap_or(0);

    // Lookahead: the window that must be fully present to examine every
    // validator's signature at an offset. Deriving it from the signatures keeps
    // scanning correct even if `overlap` is configured smaller.
    let lookahead = max(config.overlap + 1, max_sig_len);
    if config.chunk_size < lookahead {
        return Err(Error::InvalidInput(
            "scan chunk_size is smaller than the signature lookahead".to_string(),
        ));
    }

    let size = source.size();
    let mut summary = ScanSummary::default();
    if size == 0 || max_sig_len == 0 {
        return Ok(summary);
    }

    let mut buf = vec![0u8; config.chunk_size];
    let mut cursor = 0u64;

    while cursor < size {
        let n = source.read_at(cursor, &mut buf)?;
        if n == 0 {
            break; // Defensive: source shrank to the cursor.
        }
        let is_eof = cursor + n as u64 >= size;

        let mut rel = 0usize;
        while rel < n {
            let remaining = n - rel;
            // Stop before any offset whose signatures are not fully present;
            // the next chunk re-reads from here (the overlap).
            if !is_eof && remaining < lookahead {
                break;
            }
            let abs = cursor + rel as u64;

            for validator in validators {
                let sig = validator.format().signature();
                if sig.len() > remaining || &buf[rel..rel + sig.len()] != sig {
                    continue;
                }
                let max_len = (size - abs).min(config.max_candidate_len);
                match validator.validate(source, abs, max_len)? {
                    Validation::Valid { length } => {
                        // Guard the validator's contract before trusting it.
                        if length == 0 || length > max_len {
                            continue;
                        }
                        if summary.emitted >= config.max_candidates {
                            return Err(Error::LimitExceeded(Limit::Candidates));
                        }
                        let sha256 = source.hash_range(abs, length)?;
                        let candidate = Candidate::new(
                            CandidateId::new(validator.format(), abs),
                            length,
                            sha256,
                        );
                        sink(&candidate)?;
                        summary.emitted += 1;
                    }
                    Validation::Rejected(crate::format::RejectReason::Oversized) => {
                        summary.skipped_oversized += 1;
                    }
                    Validation::Rejected(_) => {}
                }
            }

            rel += 1;
        }

        if is_eof {
            break;
        }
        // Advance to where we stopped; `max(1)` guarantees progress even if a
        // non-EOF short read left fewer than `lookahead` bytes.
        cursor += max(rel, 1) as u64;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::RejectReason;
    use crate::types::{Format, Sha256};
    use std::fs::File;
    use std::io::Write;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempImage(std::path::PathBuf);

    impl TempImage {
        fn new(bytes: &[u8]) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let name = format!("data-recovery-scan-{}-{nanos}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
            let mut f = File::create(&path).unwrap();
            f.write_all(bytes).unwrap();
            f.sync_all().unwrap();
            TempImage(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempImage {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Test validator: matches its format's real signature and reports a fixed
    /// length, with optional per-offset rejection and oversized behavior.
    struct FakeValidator {
        format: Format,
        length: u64,
        reject_at: Vec<u64>,
        oversized_at: Vec<u64>,
    }

    impl FakeValidator {
        fn valid(format: Format, length: u64) -> Self {
            FakeValidator {
                format,
                length,
                reject_at: Vec::new(),
                oversized_at: Vec::new(),
            }
        }
    }

    impl Validator for FakeValidator {
        fn format(&self) -> Format {
            self.format
        }

        fn validate(&self, _source: &Source, offset: u64, max_len: u64) -> Result<Validation> {
            if self.reject_at.contains(&offset) {
                return Ok(Validation::Rejected(RejectReason::BadStructure));
            }
            if self.oversized_at.contains(&offset) {
                return Ok(Validation::Rejected(RejectReason::Oversized));
            }
            Ok(Validation::Valid {
                length: self.length.min(max_len).max(1),
            })
        }
    }

    fn reference_sha256(bytes: &[u8]) -> Sha256 {
        let mut h = crate::hash::Sha256Hasher::new();
        h.update(bytes);
        Sha256::from_bytes(h.finish())
    }

    fn collect(
        source: &Source,
        validators: &[Box<dyn Validator>],
        config: &ScanConfig,
    ) -> (Vec<Candidate>, ScanSummary) {
        let mut found = Vec::new();
        let summary = scan(source, validators, config, &mut |c| {
            found.push(c.clone());
            Ok(())
        })
        .unwrap();
        (found, summary)
    }

    fn small_config() -> ScanConfig {
        ScanConfig {
            chunk_size: 64,
            overlap: limits::SCAN_OVERLAP,
            max_candidate_len: 1 << 20,
            max_candidates: 1000,
        }
    }

    #[test]
    fn finds_signatures_in_order_without_duplicates_across_chunks() {
        let png = Format::Png.signature();
        let jpeg = Format::Jpeg.signature();

        let mut data = vec![0xAAu8; 300];
        data[10..10 + png.len()].copy_from_slice(png); // PNG at 10
        data[63..63 + jpeg.len()].copy_from_slice(jpeg); // JPEG straddling the 64 boundary
        data[200..200 + png.len()].copy_from_slice(png); // PNG at 200

        let img = TempImage::new(&data);
        let src = Source::open(img.path()).unwrap();
        let validators: Vec<Box<dyn Validator>> = vec![
            Box::new(FakeValidator::valid(Format::Png, 16)),
            Box::new(FakeValidator::valid(Format::Jpeg, 8)),
        ];

        let (found, summary) = collect(&src, &validators, &small_config());

        let ids: Vec<String> = found.iter().map(|c| c.id.to_string()).collect();
        assert_eq!(ids, vec!["png-10", "jpeg-63", "png-200"]);
        assert_eq!(summary.emitted, 3);
        assert_eq!(summary.skipped_oversized, 0);

        // Candidate digests cover the exact candidate byte ranges.
        assert_eq!(found[0].length, 16);
        assert_eq!(found[0].sha256, reference_sha256(&data[10..26]));
        assert_eq!(found[1].sha256, reference_sha256(&data[63..71]));
    }

    #[test]
    fn empty_image_emits_nothing() {
        let img = TempImage::new(&[]);
        let src = Source::open(img.path()).unwrap();
        let validators = crate::format::default_validators();
        let (found, summary) = collect(&src, &validators, &small_config());
        assert!(found.is_empty());
        assert_eq!(summary, ScanSummary::default());
    }

    #[test]
    fn no_signatures_emits_nothing() {
        let data = vec![0x00u8; 500];
        let img = TempImage::new(&data);
        let src = Source::open(img.path()).unwrap();
        let validators: Vec<Box<dyn Validator>> =
            vec![Box::new(FakeValidator::valid(Format::Png, 16))];
        let (found, summary) = collect(&src, &validators, &small_config());
        assert!(found.is_empty());
        assert_eq!(summary.emitted, 0);
    }

    #[test]
    fn rejected_and_oversized_are_handled() {
        let png = Format::Png.signature();
        let mut data = vec![0x11u8; 200];
        data[8..16].copy_from_slice(png); // emitted
        data[80..88].copy_from_slice(png); // rejected
        data[150..158].copy_from_slice(png); // oversized

        let img = TempImage::new(&data);
        let src = Source::open(img.path()).unwrap();
        let validators: Vec<Box<dyn Validator>> = vec![Box::new(FakeValidator {
            format: Format::Png,
            length: 16,
            reject_at: vec![80],
            oversized_at: vec![150],
        })];

        let (found, summary) = collect(&src, &validators, &small_config());
        let ids: Vec<String> = found.iter().map(|c| c.id.to_string()).collect();
        assert_eq!(ids, vec!["png-8"]);
        assert_eq!(summary.emitted, 1);
        assert_eq!(summary.skipped_oversized, 1);
    }

    #[test]
    fn exceeding_candidate_limit_fails() {
        let png = Format::Png.signature();
        let mut data = vec![0x22u8; 200];
        for &off in &[8usize, 40, 90] {
            data[off..off + png.len()].copy_from_slice(png);
        }
        let img = TempImage::new(&data);
        let src = Source::open(img.path()).unwrap();
        let validators: Vec<Box<dyn Validator>> =
            vec![Box::new(FakeValidator::valid(Format::Png, 16))];
        let config = ScanConfig {
            max_candidates: 2,
            ..small_config()
        };

        let err = scan(&src, &validators, &config, &mut |_| Ok(())).unwrap_err();
        assert!(matches!(err, Error::LimitExceeded(Limit::Candidates)));
    }

    #[test]
    fn sink_error_aborts_scan() {
        let png = Format::Png.signature();
        let mut data = vec![0x33u8; 100];
        data[8..16].copy_from_slice(png);
        let img = TempImage::new(&data);
        let src = Source::open(img.path()).unwrap();
        let validators: Vec<Box<dyn Validator>> =
            vec![Box::new(FakeValidator::valid(Format::Png, 16))];

        let err = scan(&src, &validators, &small_config(), &mut |_| {
            Err(Error::Interrupted)
        })
        .unwrap_err();
        assert!(matches!(err, Error::Interrupted));
    }
}
