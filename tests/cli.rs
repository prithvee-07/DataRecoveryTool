//! End-to-end integration tests driving the built `data-recovery` binary
//! against deterministic synthetic fixtures. **Owner: Task 5.**
//!
//! Each test maps to one or more rows of the scenario table in
//! `docs/TESTING.md`. Correctness of recovered bytes is checked by comparing to
//! the exact embedded fixture bytes (equivalent to, and stronger than, matching
//! recorded hashes).

mod common;

use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

/// Mixed valid images and noise: scan records stable candidates, and recover
/// reproduces the exact bytes while leaving the image untouched.
#[test]
fn scan_and_recover_roundtrip() {
    let png = make_png(&[10, 20, 30, 40, 50]);
    let jpeg = make_jpeg();

    let mut img = ImageBuilder::new(48);
    let png_off = img.place(&png);
    img.filler(32);
    let jpeg_off = img.place(&jpeg);
    img.filler(16);
    let image = img.finish();

    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let manifest_path = work.path("scan.jsonl");
    let out = work.make_dir("out");

    let scan_out = scan(&image_path, &manifest_path);
    assert_eq!(exit_code(&scan_out), 0, "stderr: {}", stderr(&scan_out));

    let manifest = fs::read_to_string(&manifest_path).unwrap();
    assert!(manifest.contains(r#""type":"header""#));
    assert!(manifest.contains(&format!(r#""id":"png-{png_off}""#)));
    assert!(manifest.contains(&format!(r#""id":"jpeg-{jpeg_off}""#)));

    let png_id = format!("png-{png_off}");
    let jpeg_id = format!("jpeg-{jpeg_off}");
    let rec = recover(&image_path, &manifest_path, &out, &[&png_id, &jpeg_id]);
    assert_eq!(exit_code(&rec), 0, "stderr: {}", stderr(&rec));

    let png_file = out.join(format!("{png_id}.png"));
    let jpeg_file = out.join(format!("{jpeg_id}.jpg"));
    assert_eq!(fs::read(&png_file).unwrap(), png);
    assert_eq!(fs::read(&jpeg_file).unwrap(), jpeg);

    // Exported files are private (at most 0600).
    assert_eq!(
        fs::metadata(&png_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // The source image is byte-for-byte unchanged.
    assert_eq!(fs::read(&image_path).unwrap(), image);
}

/// Identical input and options produce a byte-identical manifest.
#[test]
fn scan_is_deterministic() {
    let mut img = ImageBuilder::new(16);
    img.place(&make_png(&[1, 2, 3]));
    img.filler(20);
    img.place(&make_jpeg());
    let image = img.finish();

    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let m1 = work.path("a.jsonl");
    let m2 = work.path("b.jsonl");

    assert_eq!(exit_code(&scan(&image_path, &m1)), 0);
    assert_eq!(exit_code(&scan(&image_path, &m2)), 0);
    assert_eq!(fs::read(&m1).unwrap(), fs::read(&m2).unwrap());
}

/// Corrupt (bad CRC), structurally broken, and truncated candidates are skipped
/// while the scan continues and still records the valid candidate.
#[test]
fn corrupt_candidates_are_skipped_and_scan_continues() {
    let good = make_png(&[9, 9, 9, 9]);

    let mut img = ImageBuilder::new(16);
    img.place(&make_png_bad_crc()); // rejected: CRC mismatch
    img.filler(16);
    img.place(&make_jpeg_scan_before_frame()); // rejected: scan before frame
    img.filler(16);
    let good_off = img.place(&good); // the only valid candidate
    img.filler(8);
    // A truncated PNG at the very end (no IEND within the image).
    let mut truncated = make_png(&[5, 5, 5, 5]);
    truncated.truncate(truncated.len() - 6);
    img.place(&truncated);
    let image = img.finish();

    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let manifest_path = work.path("scan.jsonl");
    assert_eq!(exit_code(&scan(&image_path, &manifest_path)), 0);

    let manifest = fs::read_to_string(&manifest_path).unwrap();
    let candidate_lines = manifest
        .lines()
        .filter(|l| l.contains(r#""type":"candidate""#))
        .count();
    assert_eq!(candidate_lines, 1, "manifest:\n{manifest}");
    assert!(manifest.contains(&format!(r#""id":"png-{good_off}""#)));
}

/// An image with no recognized files yields a header-only manifest and success.
#[test]
fn no_recognized_files_is_header_only() {
    // Filler with no PNG/JPEG signatures.
    let image = vec![0x5au8; 4096];
    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let manifest_path = work.path("scan.jsonl");

    let scan_out = scan(&image_path, &manifest_path);
    assert_eq!(exit_code(&scan_out), 0);
    let manifest = fs::read_to_string(&manifest_path).unwrap();
    assert_eq!(manifest.lines().count(), 1); // header only
    assert!(manifest.contains(r#""type":"header""#));
}

/// A signature straddling the real 1 MiB scan-chunk boundary is found exactly
/// once, and its bytes recover correctly (also exercises a large sparse image).
#[test]
fn signature_across_chunk_boundary_is_recovered() {
    const MIB: usize = 1 << 20;
    let png = make_png(&[7, 7, 7, 7, 7, 7]);

    let mut img = ImageBuilder::new(0);
    img.filler(64);
    let early_off = img.place(&png); // a candidate in the first chunk
    img.pad_to(MIB - 4); // next PNG signature straddles the 1 MiB boundary
    let straddle_off = img.place(&png);
    img.filler(32);
    let image = img.finish();

    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let manifest_path = work.path("scan.jsonl");
    assert_eq!(exit_code(&scan(&image_path, &manifest_path)), 0);

    let manifest = fs::read_to_string(&manifest_path).unwrap();
    let straddle_id = format!("png-{straddle_off}");
    // The straddling candidate appears exactly once.
    assert_eq!(
        manifest
            .matches(&format!(r#""id":"{straddle_id}""#))
            .count(),
        1
    );
    assert!(manifest.contains(&format!(r#""id":"png-{early_off}""#)));

    let out = work.make_dir("out");
    let rec = recover(&image_path, &manifest_path, &out, &[&straddle_id]);
    assert_eq!(exit_code(&rec), 0, "stderr: {}", stderr(&rec));
    assert_eq!(
        fs::read(out.join(format!("{straddle_id}.png"))).unwrap(),
        png
    );
}

/// Device, directory, and symlink inputs are rejected before scanning (exit 2),
/// and a FIFO is rejected without blocking when `mkfifo` is available.
#[test]
fn rejects_non_regular_inputs() {
    let work = Work::new();
    let manifest = work.path("scan.jsonl");

    // Character device.
    let dev = scan(std::path::Path::new("/dev/null"), &manifest);
    assert_eq!(exit_code(&dev), 2, "stderr: {}", stderr(&dev));

    // Directory.
    let dir = work.make_dir("adir");
    assert_eq!(exit_code(&scan(&dir, &manifest)), 2);

    // Symlink to a real image.
    let target = work.write("real.img", &make_png(&[1, 2, 3]));
    let link = work.path("link.img");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(exit_code(&scan(&link, &manifest)), 2);

    // FIFO (best effort; requires the `mkfifo` utility).
    let fifo = work.path("pipe.img");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if made {
        assert_eq!(exit_code(&scan(&fifo, &manifest)), 2);
    }

    // None of the rejected scans created a manifest.
    assert!(!manifest.exists());
}

/// An existing destination entry is a collision: it is preserved, that export
/// fails (partial run, exit 1), and retrying the remaining ID succeeds.
#[test]
fn existing_output_collision_then_retry() {
    let png = make_png(&[4, 5, 6]);
    let jpeg = make_jpeg();
    let mut img = ImageBuilder::new(16);
    let png_off = img.place(&png);
    img.filler(16);
    let jpeg_off = img.place(&jpeg);
    let image = img.finish();

    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let manifest_path = work.path("scan.jsonl");
    assert_eq!(exit_code(&scan(&image_path, &manifest_path)), 0);
    let out = work.make_dir("out");

    let png_id = format!("png-{png_off}");
    let jpeg_id = format!("jpeg-{jpeg_off}");

    // Pre-create the PNG target with content that must not be overwritten.
    let png_file = out.join(format!("{png_id}.png"));
    fs::write(&png_file, b"PRECIOUS").unwrap();

    let rec = recover(&image_path, &manifest_path, &out, &[&png_id, &jpeg_id]);
    assert_eq!(exit_code(&rec), 1, "stderr: {}", stderr(&rec));
    assert!(stderr(&rec).contains(&format!("failed {png_id}")));
    assert!(stderr(&rec).contains(&format!("recovered {jpeg_id}")));
    assert_eq!(fs::read(&png_file).unwrap(), b"PRECIOUS"); // preserved
    assert_eq!(fs::read(out.join(format!("{jpeg_id}.jpg"))).unwrap(), jpeg);

    // Resolve the collision and retry only the remaining ID.
    fs::remove_file(&png_file).unwrap();
    let retry = recover(&image_path, &manifest_path, &out, &[&png_id]);
    assert_eq!(exit_code(&retry), 0, "stderr: {}", stderr(&retry));
    assert_eq!(fs::read(&png_file).unwrap(), png);
}

/// Recovery fails before publishing when the source no longer matches the
/// manifest fingerprint.
#[test]
fn changed_source_fails_without_publishing() {
    let png = make_png(&[1, 1, 1, 1]);
    let mut img = ImageBuilder::new(16);
    let png_off = img.place(&png);
    let image = img.finish();

    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let manifest_path = work.path("scan.jsonl");
    assert_eq!(exit_code(&scan(&image_path, &manifest_path)), 0);
    let out = work.make_dir("out");

    // Change the image after scanning (same size, different bytes).
    let mut changed = image.clone();
    changed[0] ^= 0xff;
    fs::write(&image_path, &changed).unwrap();

    let png_id = format!("png-{png_off}");
    let rec = recover(&image_path, &manifest_path, &out, &[&png_id]);
    assert_eq!(exit_code(&rec), 1, "stderr: {}", stderr(&rec));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0); // nothing published
}

/// An unknown requested ID fails as invalid input (exit 2) with nothing written.
#[test]
fn unknown_id_fails() {
    let mut img = ImageBuilder::new(16);
    img.place(&make_png(&[1, 2, 3]));
    let image = img.finish();

    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let manifest_path = work.path("scan.jsonl");
    assert_eq!(exit_code(&scan(&image_path, &manifest_path)), 0);
    let out = work.make_dir("out");

    let rec = recover(&image_path, &manifest_path, &out, &["png-777"]);
    assert_eq!(exit_code(&rec), 2, "stderr: {}", stderr(&rec));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}

/// A malformed manifest, and a manifest whose candidate range overflows the
/// image, both fail before publishing.
#[test]
fn malformed_manifest_and_range_overflow_fail() {
    let image = make_png(&[1, 2, 3, 4]);
    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let out = work.make_dir("out");
    let size = image.len();

    // Garbage manifest.
    let bad = work.write("bad.jsonl", b"this is not a manifest\n");
    let rec = recover(&image_path, &bad, &out, &["png-0"]);
    assert_eq!(exit_code(&rec), 2, "stderr: {}", stderr(&rec));

    // A real header (matching the image fingerprint) followed by a candidate
    // whose range runs past the image. Take the header from a genuine scan so
    // the source-fingerprint check passes and the range check is reached.
    let real_manifest = work.path("real.jsonl");
    assert_eq!(exit_code(&scan(&image_path, &real_manifest)), 0);
    let header_line = fs::read_to_string(&real_manifest)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_string();
    let overflow = format!(
        "{header_line}\n{}\n",
        format_args!(
            r#"{{"type":"candidate","id":"png-0","format":"png","offset":0,"length":{},"sha256":"{}"}}"#,
            size as u64 + 1,
            "0".repeat(64)
        ),
    );
    let overflow_path = work.write("overflow.jsonl", overflow.as_bytes());
    let rec = recover(&image_path, &overflow_path, &out, &["png-0"]);
    assert_eq!(exit_code(&rec), 2, "stderr: {}", stderr(&rec));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}

/// An export that cannot create its staging file (read-only destination) fails
/// cleanly with no partial output.
#[test]
fn export_write_failure_is_clean() {
    let png = make_png(&[2, 2, 2, 2]);
    let mut img = ImageBuilder::new(16);
    let png_off = img.place(&png);
    let image = img.finish();

    let work = Work::new();
    let image_path = work.write("disk.img", &image);
    let manifest_path = work.path("scan.jsonl");
    assert_eq!(exit_code(&scan(&image_path, &manifest_path)), 0);

    // A destination we own but cannot write to (owner r-x only).
    let out = work.make_dir("out");
    fs::set_permissions(&out, fs::Permissions::from_mode(0o500)).unwrap();

    let png_id = format!("png-{png_off}");
    let rec = recover(&image_path, &manifest_path, &out, &[&png_id]);
    assert_eq!(exit_code(&rec), 1, "stderr: {}", stderr(&rec));

    // Restore permissions so cleanup can remove the directory, and confirm it is
    // empty (no partial or staging files left behind).
    fs::set_permissions(&out, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}

#[test]
fn rejects_symlinked_parent_directories() {
    let work = Work::new();
    let real = work.make_dir("real");
    let link = work.path("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let image = work.write("real/source.img", &make_png(&[1]));
    let manifest = work.path("real/manifest.jsonl");
    assert_eq!(exit_code(&scan(&image, &manifest)), 0);

    assert_ne!(
        exit_code(&scan(&link.join("source.img"), &work.path("new.jsonl"))),
        0
    );
    assert_ne!(exit_code(&scan(&image, &link.join("new.jsonl"))), 0);
    assert_ne!(
        exit_code(&recover(
            &image,
            &link.join("manifest.jsonl"),
            &real,
            &["png-0"]
        )),
        0
    );
    let nested = work.make_dir("real/nested");
    assert_ne!(
        exit_code(&recover(
            &image,
            &manifest,
            &link.join("nested"),
            &["png-0"]
        )),
        0
    );
    assert!(!work.path("new.jsonl").exists());
    assert!(!real.join("new.jsonl").exists());
    assert!(!real.join("png-0.png").exists());
    assert!(!nested.join("png-0.png").exists());
}

#[test]
fn concurrent_exports_publish_once() {
    let work = Work::new();
    let png = make_png(&[1, 2, 3]);
    let image = work.write("source.img", &png);
    let manifest = work.path("manifest.jsonl");
    let out = work.make_dir("out");
    assert_eq!(exit_code(&scan(&image, &manifest)), 0);
    let start = std::sync::Barrier::new(2);
    let mut outcomes = std::thread::scope(|scope| {
        let run = || {
            start.wait();
            exit_code(&recover(&image, &manifest, &out, &["png-0"]))
        };
        let first = scope.spawn(run);
        let second = run();
        [first.join().unwrap(), second]
    });
    outcomes.sort_unstable();
    assert_eq!(outcomes, [0, 1]);
    assert_eq!(fs::read(out.join("png-0.png")).unwrap(), png);
    assert_eq!(fs::read(&image).unwrap(), png);
    assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
}
