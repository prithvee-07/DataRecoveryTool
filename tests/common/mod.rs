//! Shared fixtures and a CLI harness for the integration tests. **Owner: Task 5.**
//!
//! Fixtures are deterministic synthetic byte sequences (never real images, per
//! AGENTS.md): small valid and invalid PNG/JPEG candidates embedded in zero
//! filler at recorded offsets. The harness drives the built `data-recovery`
//! binary as a black box, so these builders deliberately re-implement PNG CRC-32
//! and the marker structure rather than reusing crate internals.
#![allow(dead_code)] // Not every test uses every helper.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Standard reflected CRC-32 (ISO 3309 / zlib), as used for PNG chunk CRCs.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn png_chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let mut crc_input = ctype.to_vec();
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    out
}

/// A structurally valid PNG with the given IDAT payload.
pub fn make_png(idat: &[u8]) -> Vec<u8> {
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    png.extend(png_chunk(b"IHDR", &[0u8; 13]));
    png.extend(png_chunk(b"IDAT", idat));
    png.extend(png_chunk(b"IEND", &[]));
    png
}

/// A PNG whose IDAT data has been corrupted after its CRC was computed.
pub fn make_png_bad_crc() -> Vec<u8> {
    let mut png = make_png(&[1, 2, 3, 4]);
    // signature(8) + IHDR(4+4+13+4=25) + IDAT header(4+4) => first IDAT data byte.
    png[8 + 25 + 8] ^= 0xff;
    png
}

fn jpeg_segment(code: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 2) as u16;
    let mut out = vec![0xff, code];
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A structurally valid JPEG (SOI, SOF0, SOS, entropy with a stuffed byte and a
/// restart marker, EOI).
pub fn make_jpeg() -> Vec<u8> {
    let mut jpeg = vec![0xff, 0xd8];
    jpeg.extend(jpeg_segment(0xc0, &[0x08, 0x00, 0x01, 0x00, 0x01, 0x01]));
    jpeg.extend(jpeg_segment(0xda, &[0x01, 0x01, 0x00]));
    jpeg.extend_from_slice(&[0x12, 0x34, 0xff, 0x00, 0x56, 0xff, 0xd0, 0x78]);
    jpeg.extend_from_slice(&[0xff, 0xd9]);
    jpeg
}

/// A JPEG that begins a scan before any frame header, which must be rejected.
pub fn make_jpeg_scan_before_frame() -> Vec<u8> {
    let mut jpeg = vec![0xff, 0xd8];
    jpeg.extend(jpeg_segment(0xda, &[0x01, 0x01, 0x00]));
    jpeg.extend_from_slice(&[0x12, 0x34, 0xff, 0xd9]);
    jpeg
}

/// Assembles an image from `(bytes)` placements separated by zero filler,
/// returning the image and the chosen start offset of each placement.
pub struct ImageBuilder {
    data: Vec<u8>,
}

impl ImageBuilder {
    pub fn new(leading_filler: usize) -> Self {
        ImageBuilder {
            data: vec![0u8; leading_filler],
        }
    }

    /// Append `bytes` and return its start offset.
    pub fn place(&mut self, bytes: &[u8]) -> u64 {
        let offset = self.data.len() as u64;
        self.data.extend_from_slice(bytes);
        offset
    }

    /// Append `n` bytes of zero filler.
    pub fn filler(&mut self, n: usize) {
        self.data.extend(std::iter::repeat(0u8).take(n));
    }

    /// Grow with zero filler until the length reaches `target`.
    pub fn pad_to(&mut self, target: usize) {
        if self.data.len() < target {
            self.filler(target - self.data.len());
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.data
    }
}

/// A unique, self-cleaning working directory (mode `0700`, owned by the tester).
pub struct Work {
    dir: PathBuf,
}

impl Work {
    pub fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "data-recovery-it-{}-{nanos}-{n}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Work { dir }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Write `bytes` to `name` and return its path.
    pub fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    /// Create a subdirectory (mode `0700`) and return its path.
    pub fn make_dir(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Absolute path to the built CLI binary (provided by Cargo for integration tests).
pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_data-recovery")
}

pub fn scan(image: &Path, manifest: &Path) -> Output {
    Command::new(bin())
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--manifest")
        .arg(manifest)
        .output()
        .expect("failed to run data-recovery scan")
}

pub fn recover(image: &Path, manifest: &Path, out_dir: &Path, ids: &[&str]) -> Output {
    let mut command = Command::new(bin());
    command
        .arg("recover")
        .arg("--image")
        .arg(image)
        .arg("--manifest")
        .arg(manifest)
        .arg("--out-dir")
        .arg(out_dir);
    for id in ids {
        command.arg("--id").arg(OsStr::new(id));
    }
    command
        .output()
        .expect("failed to run data-recovery recover")
}

pub fn exit_code(output: &Output) -> i32 {
    output.status.code().expect("process terminated by signal")
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}
