//! Command-line parsing and dispatch. **Owner: Task 6.**
//!
//! Commands (see `docs/ARCHITECTURE.md`):
//!
//! ```text
//! data-recovery scan --image IMAGE --manifest MANIFEST
//! data-recovery recover --image IMAGE --manifest MANIFEST --out-dir DIR --id ID [--id ID ...]
//! ```
//!
//! A repeated `--id` within one invocation is invalid. Progress and diagnostics
//! go to stderr; results map to exit codes `0`/`1`/`2` per [`ExitCode`].
//! Diagnostics never include the input or output paths, only synthetic
//! candidate IDs and export names (`SECURITY.md`, Privacy).

use std::ffi::{OsStr, OsString};
use std::io::{BufWriter, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use crate::error::{Error, ExitCode, Result};
use crate::exporter::{self, ExportConfig, ExportStatus};
use crate::format::default_validators;
use crate::manifest::{self, Header};
use crate::scanner::{self, ScanConfig};
use crate::source::Source;
use crate::types::CandidateId;

const USAGE: &str = "\
data-recovery - recover intact PNG and JPEG files from a raw disk image

USAGE:
    data-recovery scan --image IMAGE --manifest MANIFEST
    data-recovery recover --image IMAGE --manifest MANIFEST --out-dir DIR --id ID [--id ID ...]

Exit codes: 0 success, 1 operational failure (including incomplete recovery),
2 invalid usage or inputs. The destination directory must already exist.";

/// A fully parsed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Scan an image and write a manifest.
    Scan {
        /// Path to the input raw image.
        image: PathBuf,
        /// Path to write the JSON Lines manifest.
        manifest: PathBuf,
    },
    /// Recover selected candidates described by a manifest.
    Recover {
        /// Path to the input raw image.
        image: PathBuf,
        /// Path to the manifest produced by a prior scan.
        manifest: PathBuf,
        /// Existing destination directory for exported files.
        out_dir: PathBuf,
        /// The selected candidate IDs, in request order, without duplicates.
        ids: Vec<CandidateId>,
    },
}

/// Parse CLI arguments (excluding the program name) into a [`Command`].
pub fn parse<I>(args: I) -> Result<Command>
where
    I: IntoIterator<Item = OsString>,
{
    let mut it = args.into_iter();
    let sub = it.next().ok_or_else(|| {
        Error::Usage("missing subcommand; expected 'scan' or 'recover'".to_string())
    })?;
    match sub.to_str() {
        Some("scan") => parse_scan(it),
        Some("recover") => parse_recover(it),
        _ => Err(Error::Usage(
            "unknown subcommand; expected 'scan' or 'recover'".to_string(),
        )),
    }
}

fn parse_scan<I: Iterator<Item = OsString>>(mut it: I) -> Result<Command> {
    let mut image = None;
    let mut manifest = None;
    while let Some(token) = it.next() {
        let (flag, inline) = split_flag(&token)?;
        match flag.as_str() {
            "image" => set_once(&mut image, take_value(inline, &mut it, "image")?, "image")?,
            "manifest" => set_once(
                &mut manifest,
                take_value(inline, &mut it, "manifest")?,
                "manifest",
            )?,
            other => return Err(Error::Usage(format!("unknown option --{other} for 'scan'"))),
        }
    }
    Ok(Command::Scan {
        image: require(image, "scan", "image")?.into(),
        manifest: require(manifest, "scan", "manifest")?.into(),
    })
}

fn parse_recover<I: Iterator<Item = OsString>>(mut it: I) -> Result<Command> {
    let mut image = None;
    let mut manifest = None;
    let mut out_dir = None;
    let mut ids = Vec::new();
    let mut seen = std::collections::HashSet::new();

    while let Some(token) = it.next() {
        let (flag, inline) = split_flag(&token)?;
        match flag.as_str() {
            "image" => set_once(&mut image, take_value(inline, &mut it, "image")?, "image")?,
            "manifest" => set_once(
                &mut manifest,
                take_value(inline, &mut it, "manifest")?,
                "manifest",
            )?,
            "out-dir" => set_once(
                &mut out_dir,
                take_value(inline, &mut it, "out-dir")?,
                "out-dir",
            )?,
            "id" => {
                let value = take_value(inline, &mut it, "id")?;
                let text = value
                    .to_str()
                    .ok_or_else(|| Error::Usage("--id value is not valid UTF-8".to_string()))?;
                let id = CandidateId::parse(text)
                    .ok_or_else(|| Error::Usage(format!("invalid --id value '{text}'")))?;
                if !seen.insert(id) {
                    return Err(Error::Usage(format!(
                        "--id '{text}' was given more than once"
                    )));
                }
                ids.push(id);
            }
            other => {
                return Err(Error::Usage(format!(
                    "unknown option --{other} for 'recover'"
                )))
            }
        }
    }

    if ids.is_empty() {
        return Err(Error::Usage(
            "recover requires at least one --id".to_string(),
        ));
    }
    Ok(Command::Recover {
        image: require(image, "recover", "image")?.into(),
        manifest: require(manifest, "recover", "manifest")?.into(),
        out_dir: require(out_dir, "recover", "out-dir")?.into(),
        ids,
    })
}

/// Split a `--flag` or `--flag=value` token into its name and optional inline
/// value. The value is kept as an `OsString` so non-UTF-8 paths survive.
fn split_flag(token: &OsStr) -> Result<(String, Option<OsString>)> {
    let bytes = token.as_bytes();
    if !bytes.starts_with(b"--") || bytes.len() == 2 {
        return Err(Error::Usage(
            "expected an option starting with '--'".to_string(),
        ));
    }
    let rest = &bytes[2..];
    match rest.iter().position(|&b| b == b'=') {
        Some(eq) => {
            let name = flag_name(&rest[..eq])?;
            let value = OsString::from_vec(rest[eq + 1..].to_vec());
            Ok((name, Some(value)))
        }
        None => Ok((flag_name(rest)?, None)),
    }
}

fn flag_name(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| Error::Usage("option name is not valid UTF-8".to_string()))
}

fn take_value<I: Iterator<Item = OsString>>(
    inline: Option<OsString>,
    it: &mut I,
    flag: &str,
) -> Result<OsString> {
    if let Some(value) = inline {
        return Ok(value);
    }
    match it.next() {
        Some(value) if !value.as_bytes().starts_with(b"--") => Ok(value),
        _ => Err(Error::Usage(format!("option --{flag} requires a value"))),
    }
}

fn set_once(slot: &mut Option<OsString>, value: OsString, flag: &str) -> Result<()> {
    if slot.is_some() {
        return Err(Error::Usage(format!(
            "option --{flag} was given more than once"
        )));
    }
    *slot = Some(value);
    Ok(())
}

fn require(value: Option<OsString>, command: &str, flag: &str) -> Result<OsString> {
    value.ok_or_else(|| Error::Usage(format!("{command} requires --{flag}")))
}

/// Execute a parsed command, returning its process exit status.
pub fn run(command: &Command) -> Result<ExitCode> {
    match command {
        Command::Scan { image, manifest } => run_scan(image, manifest),
        Command::Recover {
            image,
            manifest,
            out_dir,
            ids,
        } => run_recover(image, manifest, out_dir, ids),
    }
}

fn run_scan(image: &Path, manifest_path: &Path) -> Result<ExitCode> {
    let source = Source::open(image)?;

    // Write the manifest into a private staging file in its target directory,
    // then publish atomically without overwriting an existing file, so an
    // interrupted scan never leaves an incomplete manifest behind.
    let (dir_path, file_name) = split_output_path(manifest_path)?;
    let dir = crate::fsutil::open_directory(dir_path)
        .map_err(|err| Error::InvalidInput(format!("cannot open manifest directory: {err}")))?;
    let (mut staging, staging_name) =
        crate::fsutil::create_staging_unique(&dir).map_err(Error::Io)?;
    let mut guard = crate::fsutil::StagingGuard::new(&dir, staging_name.clone());

    let header = Header::new(source.size(), source.sha256()?);
    let summary = {
        let mut writer = BufWriter::new(&mut staging);
        manifest::write_header(&mut writer, &header)?;
        let summary = scanner::scan(
            &source,
            &default_validators(),
            &ScanConfig::default(),
            &mut |candidate| manifest::write_candidate(&mut writer, candidate),
        )?;
        writer.flush()?;
        summary
    };
    staging.sync_all()?;

    match crate::fsutil::publish_no_replace(&dir, &staging_name, &file_name) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(Error::DestinationCollision(file_name))
        }
        Err(err) => return Err(Error::Io(err)),
    }
    crate::fsutil::fsync_dir(&dir)?;
    let _ = crate::fsutil::remove_staging(&dir, &staging_name);
    guard.disarm();

    eprintln!(
        "scan complete: {} candidate(s) recorded, {} oversized match(es) skipped",
        summary.emitted, summary.skipped_oversized
    );
    Ok(ExitCode::Success)
}

fn run_recover(
    image: &Path,
    manifest_path: &Path,
    out_dir: &Path,
    ids: &[CandidateId],
) -> Result<ExitCode> {
    let source = Source::open(image)?;
    let report = exporter::recover(
        &source,
        manifest_path,
        out_dir,
        ids,
        &ExportConfig::default(),
    )?;

    for outcome in &report.outcomes {
        match outcome.status {
            ExportStatus::Published => {
                eprintln!("recovered {} -> {}", outcome.id, outcome.name)
            }
            ExportStatus::DurabilityUncertain => eprintln!(
                "recovered {} -> {} (durability uncertain)",
                outcome.id, outcome.name
            ),
            ExportStatus::Failed => eprintln!(
                "failed {} -> {}: {}",
                outcome.id,
                outcome.name,
                outcome.message.as_deref().unwrap_or("unknown error")
            ),
        }
    }
    Ok(report.exit_code())
}

/// Split an output file path into its parent directory and final file name,
/// defaulting the directory to the current directory.
fn split_output_path(path: &Path) -> Result<(&Path, String)> {
    let file_name = path
        .file_name()
        .ok_or_else(|| Error::InvalidInput("output path has no file name".to_string()))?
        .to_str()
        .ok_or_else(|| Error::InvalidInput("output file name is not valid UTF-8".to_string()))?
        .to_string();
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok((dir, file_name))
}

/// Top-level entry point: parse `args` (including the program name), dispatch,
/// write any error to stderr, and return the process exit status.
pub fn main_with<I>(args: I) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
{
    let mut it = args.into_iter();
    let _program = it.next();
    let rest: Vec<OsString> = it.collect();

    match rest.first().and_then(|a| a.to_str()) {
        _ if rest.is_empty() => {
            eprintln!("{USAGE}");
            return ExitCode::Usage;
        }
        Some("--help") | Some("-h") => {
            println!("{USAGE}");
            return ExitCode::Success;
        }
        Some("--version") | Some("-V") => {
            println!("data-recovery {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::Success;
        }
        _ => {}
    }

    match parse(rest) {
        Ok(command) => match run(&command) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err}");
                err.exit_code()
            }
        },
        Err(err) => {
            eprintln!("error: {err}\n");
            eprintln!("{USAGE}");
            err.exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Format;
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn args(parts: &[&str]) -> Vec<OsString> {
        parts.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_scan() {
        let cmd = parse(args(&["scan", "--image", "a.img", "--manifest", "m.jsonl"])).unwrap();
        assert_eq!(
            cmd,
            Command::Scan {
                image: PathBuf::from("a.img"),
                manifest: PathBuf::from("m.jsonl"),
            }
        );
    }

    #[test]
    fn parses_scan_with_equals_form() {
        let cmd = parse(args(&["scan", "--image=a.img", "--manifest=m.jsonl"])).unwrap();
        assert!(matches!(cmd, Command::Scan { .. }));
    }

    #[test]
    fn parses_recover_with_multiple_ids() {
        let cmd = parse(args(&[
            "recover",
            "--image",
            "a.img",
            "--manifest",
            "m.jsonl",
            "--out-dir",
            "out",
            "--id",
            "png-4096",
            "--id",
            "jpeg-9000",
        ]))
        .unwrap();
        match cmd {
            Command::Recover { ids, .. } => assert_eq!(
                ids,
                vec![
                    CandidateId::new(Format::Png, 4096),
                    CandidateId::new(Format::Jpeg, 9000),
                ]
            ),
            other => panic!("expected recover, got {other:?}"),
        }
    }

    #[test]
    fn rejects_usage_errors() {
        assert!(matches!(parse(args(&[])), Err(Error::Usage(_)))); // no subcommand
        assert!(matches!(parse(args(&["frobnicate"])), Err(Error::Usage(_))));
        assert!(matches!(
            parse(args(&["scan", "--image", "a"])),
            Err(Error::Usage(_)) // missing --manifest
        ));
        assert!(matches!(
            parse(args(&[
                "scan",
                "--image",
                "a",
                "--bogus",
                "x",
                "--manifest",
                "m"
            ])),
            Err(Error::Usage(_)) // unknown flag
        ));
        assert!(matches!(
            parse(args(&["scan", "--image", "--manifest", "m"])),
            Err(Error::Usage(_)) // --image missing a value
        ));
        assert!(matches!(
            parse(args(&[
                "recover",
                "--image",
                "a",
                "--manifest",
                "m",
                "--out-dir",
                "o",
                "--id",
                "png-1",
                "--id",
                "png-1",
            ])),
            Err(Error::Usage(_)) // duplicate id
        ));
        assert!(matches!(
            parse(args(&[
                "recover",
                "--image",
                "a",
                "--manifest",
                "m",
                "--out-dir",
                "o",
                "--id",
                "not-an-id",
            ])),
            Err(Error::Usage(_)) // invalid id
        ));
        assert!(matches!(
            parse(args(&[
                "recover",
                "--image",
                "a",
                "--manifest",
                "m",
                "--out-dir",
                "o"
            ])),
            Err(Error::Usage(_)) // no ids
        ));
    }

    // --- end-to-end flow ---

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn temp_path(tag: &str) -> Temp {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        Temp(std::env::temp_dir().join(format!(
            "data-recovery-cli-{}-{tag}-{nanos}-{n}",
            std::process::id()
        )))
    }

    fn png_bytes() -> Vec<u8> {
        fn chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(ctype);
            out.extend_from_slice(data);
            out.extend_from_slice(&crate::format::chunk_crc(ctype, data));
            out
        }
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend(chunk(b"IHDR", &[0u8; 13]));
        png.extend(chunk(b"IDAT", &[7, 8, 9]));
        png.extend(chunk(b"IEND", &[]));
        png
    }

    #[test]
    fn scan_then_recover_end_to_end() {
        // Build an image with a valid PNG at a known offset.
        let png = png_bytes();
        let png_off = 32u64;
        let mut image = vec![0u8; png_off as usize];
        image.extend_from_slice(&png);
        image.extend(vec![0u8; 16]);

        // Write the image to a real file so the CLI can open it by path.
        let img = temp_path("img");
        std::fs::write(&img.0, &image).unwrap();

        let manifest = temp_path("manifest");
        let out = temp_path("out");
        std::fs::create_dir(&out.0).unwrap();
        std::fs::set_permissions(&out.0, Permissions::from_mode(0o700)).unwrap();

        // scan
        let code = main_with(args(&[
            "data-recovery",
            "scan",
            "--image",
            img.0.to_str().unwrap(),
            "--manifest",
            manifest.0.to_str().unwrap(),
        ]));
        assert_eq!(code, ExitCode::Success);
        assert!(manifest.0.exists());

        // recover the PNG candidate
        let id = format!("png-{png_off}");
        let code = main_with(args(&[
            "data-recovery",
            "recover",
            "--image",
            img.0.to_str().unwrap(),
            "--manifest",
            manifest.0.to_str().unwrap(),
            "--out-dir",
            out.0.to_str().unwrap(),
            "--id",
            &id,
        ]));
        assert_eq!(code, ExitCode::Success);

        let recovered = out.0.join(format!("{id}.png"));
        assert_eq!(std::fs::read(&recovered).unwrap(), png);
    }

    #[test]
    fn scan_refuses_to_overwrite_existing_manifest() {
        let image = vec![0u8; 64];
        let img = temp_path("img2");
        std::fs::write(&img.0, &image).unwrap();
        let manifest = temp_path("manifest2");
        std::fs::write(&manifest.0, b"existing").unwrap();

        let code = main_with(args(&[
            "data-recovery",
            "scan",
            "--image",
            img.0.to_str().unwrap(),
            "--manifest",
            manifest.0.to_str().unwrap(),
        ]));
        assert_eq!(code, ExitCode::Failure);
        // The pre-existing manifest is untouched.
        assert_eq!(std::fs::read(&manifest.0).unwrap(), b"existing");
    }

    #[test]
    fn invalid_usage_returns_exit_two() {
        let code = main_with(args(&["data-recovery", "scan", "--image", "only"]));
        assert_eq!(code, ExitCode::Usage);
    }
}
