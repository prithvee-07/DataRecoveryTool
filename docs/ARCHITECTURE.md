# Architecture and CLI contract

Apply the [security policy](../SECURITY.md) to input opening, destination handling, resource limits, and diagnostics. Use the [production requirements](PRODUCTION.md) for publication durability and interrupted runs.

## Commands

```text
data-recovery scan --image IMAGE --manifest MANIFEST
data-recovery recover --image IMAGE --manifest MANIFEST --out-dir DIR --id ID [--id ID ...]
```

The destination directory must already exist. A repeated ID within one invocation is invalid. An empty scan succeeds and produces a header-only manifest. Exit codes are 0 for success, 1 for operational failure (including incomplete recovery) and 2 for invalid CLI usage or inputs. Send progress and diagnostics to stderr. Report the outcome of each requested export so a partial run is clear.

## Components

| Component | Responsibility |
| --- | --- |
| Source | Open a regular file read-only and provide bounded reads by byte offset. |
| Scanner | Search fixed-size chunks with overlap for signatures. Validate candidate ranges and emit them in ascending offset order without duplicate entries. |
| Format validators | Given a source, offset and maximum length, return the validated length, reject the candidate, or propagate a read error. |
| Manifest | Stream candidate records and enforce the versioned schema. |
| Exporter | Check selected records against the source and publish verified files without overwriting destinations. |
| CLI | Parse arguments and map library results to command output and exit codes. |

Use 64-bit byte offsets and lengths. Start with 1 MiB scan chunks and a 64 MiB maximum candidate length. Include enough overlap for the longest signature, and apply the candidate limit during parsing. Track skipped oversized candidates in the scan summary. Bound individual manifest record sizes and stream both scanning and export.

PNG validation checks the signature, chunk bounds and CRCs, IHDR first, at least one IDAT, and a zero-length IEND. JPEG validation walks marker segments and scan data, handles stuffed bytes and restart markers, requires frame and scan headers, and ends at EOI. Structural validation can still admit files that fail to render. The QA fixtures must exercise these rules without decoding untrusted images.

## Manifest v1

UTF-8 JSON Lines. The first record has `type: "header"`, `version: 1`, `image_size` in bytes and `image_sha256` as lowercase hex. Each later record has `type: "candidate"`, `id`, `format` (`png` or `jpeg`), `offset`, `length` and `sha256` of the exact candidate bytes. Integers are nonnegative and lengths are positive. IDs use the format and decimal offset, such as `png-4096`. The export name is the ID with `.png` or `.jpg` appended. Reject malformed records, inconsistent IDs, duplicate IDs and out-of-bounds ranges. The manifest carries no input path or user-controlled output name.

Hash the image during scan and verify its size and fingerprint before recovery. Use the same open handle for fingerprinting and reads. The user must keep the image stable during operations. Before publishing an export, verify the staged bytes against the candidate hash and validate the candidate format and range. Stage the manifest and exports in the destination directory, publish completed files atomically with a no-replace operation, and clean up staging files on handled failures. A failed export may leave earlier successful exports in place. A retry can select the remaining IDs.

## Frozen interfaces (Task 1)

The `data-recovery` crate (library name `data_recovery`, binary `data-recovery`, Rust edition 2021) freezes these names. Tasks 2–6 implement the bodies without changing the signatures; any contract change goes through the integration owner first.

| Module | Frozen items |
| --- | --- |
| `types` | `Format` (`Png`, `Jpeg`; `as_str`, `extension`, `signature`, `parse_str`), `Sha256` (`from_bytes`, `as_bytes`, `to_hex`, `parse_hex`), `CandidateId { format, offset }` (`new`, `export_name`, `parse`), `Candidate { id, length, sha256 }` |
| `error` | `Result<T>`, `Error` (variants incl. `SourceChanged`, `DestinationCollision`, `ExportVerificationFailed`, `DurabilityUncertain`, `LimitExceeded`, `Interrupted`), `ExitCode` (`Success`/`Failure`/`Usage` → `0`/`1`/`2`, `code`), `Limit` |
| `limits` | `MANIFEST_VERSION`, `MAX_SIGNATURE_LEN`, `SCAN_OVERLAP`, `SCAN_CHUNK_SIZE`, `MAX_CANDIDATE_LEN`, `MAX_CANDIDATES`, `MAX_MANIFEST_LINE_LEN`, `MAX_REQUESTED_IDS`, `MAX_EXPORT_BYTES` |
| `source` | `Source` (`open(&Path)`, `size`, `read_at(offset, buf)`, `sha256`) |
| `scanner` | `ScanConfig`, `ScanSummary`, `scan(&Source, &[Box<dyn Validator>], &ScanConfig, &mut dyn FnMut(&Candidate) -> Result<()>) -> Result<ScanSummary>` |
| `format` | `Validator` trait (`format`, `validate(&Source, offset, max_len) -> Result<Validation>`), `Validation`, `RejectReason`, `PngValidator`, `JpegValidator`, `default_validators()` |
| `manifest` | `Header { version, image_size, image_sha256 }` (`new`), `write_header`, `write_candidate`, `read_header`, `read_candidate` (streaming, generic over `Write`/`BufRead`) |
| `exporter` | `ExportConfig`, `ExportStatus`, `ExportOutcome`, `RecoverReport` (`any_failed`, `exit_code`), `recover(&Source, manifest: &Path, out_dir: &Path, &[CandidateId], &ExportConfig) -> Result<RecoverReport>` |
| `cli` | `Command` (`Scan`, `Recover`), `parse`, `run`, `main_with` |

Shared handles are passed by reference so a single read-only `Source` (one open descriptor) serves scanning, validation, and export. Scanning and manifest writing stream through the `scan` sink; manifest reading and export stream record by record.
