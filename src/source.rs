//! Read-only, bounds-checked access to a source raw image. **Owner: Task 2.**
//!
//! `SECURITY.md` (Source boundary) requires resolving and opening the image
//! read-only, rejecting symlinks and non-regular files through descriptor-based
//! checks *before* any read, avoiding blocking on a FIFO during opening, and
//! using the same descriptor for all reads and fingerprinting.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

use crate::error::{Error, Result};
use crate::hash::Sha256Hasher;
use crate::types::Sha256;

/// Buffer size for streaming whole-image and candidate-range hashing.
const HASH_BUF_LEN: usize = 64 * 1024;

/// A read-only handle to a validated source image. Owns the descriptor used for
/// every read and for fingerprinting.
#[derive(Debug)]
pub struct Source {
    file: File,
    size: u64,
}

impl Source {
    /// Open `path` read-only and verify it is a regular file via the opened
    /// descriptor, rejecting symlinks (final component), directories, devices,
    /// and pipes before any read.
    ///
    /// Opening and the regular-file check are centralized in
    /// [`crate::fsutil::open_regular_readonly`], which uses `O_NOFOLLOW` (reject
    /// a symlinked final component), `O_NONBLOCK` (do not block on a FIFO), and a
    /// descriptor-based `fstat` type check before any read.
    pub fn open(path: &Path) -> Result<Source> {
        let file = crate::fsutil::open_regular_readonly(path)
            .map_err(|err| Error::InvalidImage(format!("cannot open image read-only: {err}")))?;
        let size = file
            .metadata()
            .map_err(|err| Error::InvalidImage(format!("cannot stat image: {err}")))?
            .len();
        Ok(Source { file, size })
    }

    /// Total size of the opened image in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Read into `buf` starting at `offset`, returning the number of bytes read.
    /// A return value smaller than the clamped request means end of image. The
    /// request is clamped to the image size, so reads never run past the end.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let remaining = self.size - offset;
        let want = remaining.min(buf.len() as u64) as usize;

        let mut total = 0usize;
        while total < want {
            let read_offset = offset
                .checked_add(total as u64)
                .ok_or_else(|| Error::InvalidInput("read offset overflow".to_string()))?;
            let n = self.file.read_at(&mut buf[total..want], read_offset)?;
            if n == 0 {
                break; // Short read: the source may have shrunk since opening.
            }
            total += n;
        }
        Ok(total)
    }

    /// Compute the SHA-256 of the entire image using the same open descriptor.
    pub fn sha256(&self) -> Result<Sha256> {
        self.hash_range(0, self.size)
    }

    /// Compute the SHA-256 of the byte range `[offset, offset + length)`.
    ///
    /// Returns [`Error::SourceChanged`] if the range cannot be fully read (for
    /// example because the source shrank). The range is read in bounded blocks,
    /// so memory stays constant regardless of `length`.
    pub(crate) fn hash_range(&self, offset: u64, length: u64) -> Result<Sha256> {
        let end = offset
            .checked_add(length)
            .ok_or_else(|| Error::InvalidInput("hash range overflow".to_string()))?;
        if end > self.size {
            return Err(Error::InvalidInput(
                "hash range exceeds image size".to_string(),
            ));
        }

        let mut hasher = Sha256Hasher::new();
        let mut buf = vec![0u8; HASH_BUF_LEN];
        let mut pos = offset;
        let mut remaining = length;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = self.read_at(pos, &mut buf[..want])?;
            if n == 0 {
                return Err(Error::SourceChanged);
            }
            hasher.update(&buf[..n]);
            pos += n as u64;
            remaining -= n as u64;
        }
        Ok(Sha256::from_bytes(hasher.finish()))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::Source;
    use std::fs::File;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Keeps a fixture image file alive; removes it on drop.
    pub(crate) struct TempImage(PathBuf);

    impl Drop for TempImage {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Write `bytes` to a unique temp file and open a [`Source`] over it. Keep
    /// the returned guard alive for the duration of the test.
    pub(crate) fn image_source(bytes: &[u8]) -> (Source, TempImage) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("data-recovery-fixture-{}-{nanos}-{n}", std::process::id());
        let path = std::env::temp_dir().join(name);
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(bytes).unwrap();
            f.sync_all().unwrap();
        }
        let src = Source::open(&path).unwrap();
        (src, TempImage(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A temporary path under the system temp dir, removed on drop.
    struct TempPath(std::path::PathBuf);

    impl TempPath {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let name = format!(
                "data-recovery-test-{}-{tag}-{nanos}-{n}",
                std::process::id()
            );
            TempPath(std::env::temp_dir().join(name))
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write_file(tag: &str, bytes: &[u8]) -> Self {
            let tp = TempPath::new(tag);
            let mut f = File::create(&tp.0).unwrap();
            f.write_all(bytes).unwrap();
            f.sync_all().unwrap();
            tp
        }
    }

    impl Drop for TempPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn reference_sha256(bytes: &[u8]) -> Sha256 {
        let mut h = Sha256Hasher::new();
        h.update(bytes);
        Sha256::from_bytes(h.finish())
    }

    #[test]
    fn opens_regular_file_and_reports_size() {
        let data: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let tp = TempPath::write_file("regular", &data);
        let src = Source::open(tp.path()).unwrap();
        assert_eq!(src.size(), 300);
    }

    #[test]
    fn rejects_directory() {
        let tp = TempPath::new("dir");
        std::fs::create_dir(tp.path()).unwrap();
        let err = Source::open(tp.path()).unwrap_err();
        assert!(matches!(err, Error::InvalidImage(_)));
    }

    #[test]
    fn rejects_symlink() {
        let data = vec![1u8, 2, 3, 4];
        let target = TempPath::write_file("symtarget", &data);
        let link = TempPath::new("symlink");
        std::os::unix::fs::symlink(target.path(), link.path()).unwrap();
        let err = Source::open(link.path()).unwrap_err();
        assert!(matches!(err, Error::InvalidImage(_)));
    }

    #[test]
    fn read_at_is_bounded_and_reports_eof() {
        let data: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
        let tp = TempPath::write_file("read", &data);
        let src = Source::open(tp.path()).unwrap();

        let mut buf = [0u8; 10];
        assert_eq!(src.read_at(0, &mut buf).unwrap(), 10);
        assert_eq!(&buf, &data[0..10]);

        // Near the end: the request is clamped to the remaining bytes.
        let mut big = [0u8; 50];
        assert_eq!(src.read_at(90, &mut big).unwrap(), 10);
        assert_eq!(&big[..10], &data[90..100]);

        // At or past the end: zero bytes.
        assert_eq!(src.read_at(100, &mut buf).unwrap(), 0);
        assert_eq!(src.read_at(1000, &mut buf).unwrap(), 0);
    }

    #[test]
    fn whole_image_and_range_hashes_match_reference() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
        let tp = TempPath::write_file("hash", &data);
        let src = Source::open(tp.path()).unwrap();

        assert_eq!(src.sha256().unwrap(), reference_sha256(&data));
        assert_eq!(
            src.hash_range(100, 256).unwrap(),
            reference_sha256(&data[100..356])
        );
    }

    #[test]
    fn hash_range_rejects_out_of_bounds() {
        let data = vec![0u8; 64];
        let tp = TempPath::write_file("oob", &data);
        let src = Source::open(tp.path()).unwrap();
        assert!(matches!(
            src.hash_range(32, 64).unwrap_err(),
            Error::InvalidInput(_)
        ));
    }
}
