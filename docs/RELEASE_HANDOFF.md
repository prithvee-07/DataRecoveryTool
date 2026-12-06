# Release handoff

This records the state of the `data-recovery` crate at integration, the evidence
gathered so far, and the open issues each release-gate owner must close before a
public release. It follows [Production readiness](PRODUCTION.md); gate owners are
named there. Treat every "Open issue" as blocking per that document until closed.

## 1. Summary

A local, unprivileged Linux CLI that carves intact PNG and JPEG files from an
existing raw disk image and exports selected candidates without modifying the
image. All six tasks of the [agent playbook](AGENT_PLAYBOOK.md) plus the
integration test suite are implemented and pass the standard checks. The crate
has **no third-party dependencies**. The code has **not** yet had the security
review or the QA fault-injection and measurement passes required for release.

Status: **ready for security review and QA**; **not releasable** yet.

## Follow-up verification

The file opener now walks path components through directory descriptors and refuses symlinks throughout the path. Two new CLI tests cover symlinked parent directories and concurrent exports of the same ID. The concurrent test yielded one complete output, one collision, and no temporary files.

On Linux x86_64, `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `cargo test --release --locked`, and `cargo build --release --locked` passed. The debug and release suites each ran 77 tests.

The release binary scanned and recovered a synthetic PNG at the end of a sparse 128 MiB image on tmpfs. The scan took 1.49 seconds (86 MiB/s) on an Intel Core i5-12450HX. The test driver recorded 19,684 KiB peak child RSS, which may include inherited test-driver memory. Independent hashes matched the manifest and original source after recovery. The export matched the fixture byte-for-byte and had mode `0600`. This single sparse-image run does not establish physical-disk performance or a filesystem support matrix.

## 2. Revision and environment

| Item | Value |
| --- | --- |
| Date of this handoff | 2026-12-06 |
| Version control | git; pushed to `github.com/prithvee-07/DataRecoveryTool` (branch `main`). |
| Revision identifier | `bff7dd23e914db2f5031047bc5f1851811271dbe` (initial import; `Cargo.lock` committed). |
| Package / version | `data-recovery` 0.1.0 |
| Rust edition / MSRV | 2021 / `rust-version = "1.75"` |
| Toolchain used here | rustc 1.100.1 (2026-11-25), cargo 1.100.1; `rust-toolchain.toml` pins channel `stable` + `rustfmt`, `clippy` |
| Target | Linux only (x86_64 host used here); see Open issue SEC-2 on hardcoded flag values |
| Dependencies | None. `Cargo.lock` contains only this crate (1 package). |
| Artifact digests | Not yet produced; release maintainer generates these from a pinned revision (REL-1). |

## 3. What is implemented

Entry docs: [AGENTS.md](../AGENTS.md), [SECURITY.md](../SECURITY.md),
[ARCHITECTURE.md](ARCHITECTURE.md) (frozen interface names are recorded there).

| Module | Lines | Responsibility |
| --- | --- | --- |
| `types` | 244 | `Format`, `Sha256` (hex), `CandidateId` (canonical parse), `Candidate` |
| `error` | 193 | `Error`, `ExitCode` (0/1/2), `Limit`; stable error→exit mapping |
| `limits` | 35 | Scan geometry and resource bounds (values provisional — SEC-4) |
| `source` | 274 | Read-only image handle: hardened open, bounded `read_at`, fingerprint |
| `scanner` | 374 | Chunked, overlapping signature scan with bounded validation calls |
| `format` (`mod`/`png`/`jpeg`/`reader`) | 86+302+320+128 | Structural PNG/JPEG validators over a bounded streaming cursor |
| `manifest` | 471 | Streaming JSON Lines v1 reader/writer with closed-schema checks |
| `exporter` | 601 | Verified, no-overwrite publication; per-ID outcome reporting |
| `cli` | 604 | Argument parsing, dispatch, stderr diagnostics, exit codes |
| `hash` | 224 | Internal SHA-256 (not public API) |
| `fsutil` | 205 | Centralized hardened open + descriptor-anchored publication (**all `unsafe` lives here**) |
| `main` | 9 | Binary entry point |

Internal modules added during implementation and flagged for review: `hash`
(Task 2), `format::reader` (Task 3), `fsutil` (Task 4). None are public API.

## 4. Verification performed

From the working tree, with the toolchain above:

```
cargo fmt --check                            # clean
cargo clippy --all-targets -- -D warnings    # clean (no warnings)
cargo test                                   # 64 unit + 11 integration passed; 0 failed
cargo build --release                        # builds
```

Test inventory: 64 unit tests (in-module) and 11 black-box integration tests in
[tests/cli.rs](../tests/cli.rs) that drive the built binary against deterministic
synthetic fixtures ([tests/common/mod.rs](../tests/common/mod.rs)). The
integration tests cover every row of the [verification plan](TESTING.md) table
that is reachable through the CLI; the chunk-boundary case uses a real 1 MiB
scan chunk. Development and CI use synthetic images only (no real images).

### 4.1 Manual CLI evidence (built debug binary, synthetic 174-byte image)

A synthetic image with a valid PNG at offset 40 and a valid JPEG at offset 129
was generated and both documented commands were run:

| Command / scenario | Exit | Observed |
| --- | --- | --- |
| `scan --image … --manifest …` | 0 | header + 2 candidate records; offsets 40/129; candidate hashes match the generator |
| `recover --id png-40 --id jpeg-129` | 0 | files written mode `0600`; bytes identical to embedded fixtures; **image SHA-256 unchanged** |
| recover with a pre-existing target (collision) | 1 | that ID `failed`, the other `recovered`; pre-existing file left intact |
| retry the failed ID after removing the blocker | 0 | file recovered; bytes correct |
| recover an unknown `--id` | 2 | error on stderr; nothing written |
| `scan` a directory as the image | 2 | "not a regular file"; no manifest created |
| `scan` over an existing manifest | 1 | refused (no overwrite) |
| missing `--id` | 2 | usage error + usage text |

Diagnostics on stderr are path-free (synthetic candidate IDs and export names
only), per the Privacy control.

## 5. Security-relevant implementation notes (for the security reviewer)

These are the areas the [SECURITY.md](../SECURITY.md) controls depend on and the
items most needing review.

- **`unsafe` FFI — all in `fsutil`** (5 sites: `geteuid`, `openat`, `linkat`,
  `unlinkat`, `File::from_raw_fd`). Declared via `extern "C"` against the C
  runtime to avoid a dependency. Each block carries a `// SAFETY:` note. Review
  descriptor lifetimes and the `openat` variadic mode argument.
- **Descriptor-anchored destination operations.** Staging creation, publication,
  and cleanup go through a verified directory descriptor (`openat`/`linkat`/
  `unlinkat`), so they are not subject to path-component swaps after the checks.
  Publication is an atomic no-replace `linkat` (fails on any existing entry,
  including a symlink or hard link). Staging files are `O_EXCL`, `O_NOFOLLOW`,
  mode `0600`; a `StagingGuard` removes them on handled failure.
- **Input opening** (`fsutil::open_regular_readonly`, used by `source` and the
  manifest reader) uses `O_NOFOLLOW | O_NONBLOCK` and a descriptor-based
  `fstat` regular-file check before any read. `source::read_at` is `pread`-based
  and clamped to the image size; all offset/length arithmetic is checked.
- **Destination controls** (`exporter::open_destination`): existing directory,
  `O_NOFOLLOW | O_DIRECTORY`, owner must equal the effective UID, and no
  group/other write bits.
- **Integrity before publish**: source size+SHA-256 verified against the manifest
  header; each candidate is structurally re-validated and range-checked against
  the source, and the staged bytes are read back and hashed against the
  candidate digest before the no-replace publish.
- **Untrusted manifest**: a purpose-built flat-schema JSON Lines parser (not a
  general JSON library) with a per-line length bound, closed schema (unknown and
  duplicate keys rejected), no string escapes, nonnegative leading-zero-free
  integers, canonical IDs, positive lengths, and in-image ranges. Cross-record
  invariants (strictly ascending offsets ⇒ unique IDs; candidate count bound)
  are enforced by the streaming consumer in `exporter`.
- **Hand-rolled crypto/CRC**: `hash::Sha256Hasher` (pinned to FIPS 180-4 vectors)
  and the PNG CRC-32 in `format::png` (pinned to the standard check value). See
  Open issue SEC-1.
- **Privacy**: processing is local; no telemetry; error messages and progress
  exclude image contents, source paths, and raw manifest text.

## 6. Gate status and open issues

### Integration
- Clean-tree build, format, lint, tests, and release build pass (Section 4).
- **INT-1 (resolved):** the tree is now under git and pushed to
  `github.com/prithvee-07/DataRecoveryTool` (`main`). The revision to anchor
  review and release is recorded in Section 2
  (`bff7dd23e914db2f5031047bc5f1851811271dbe`); `Cargo.lock` is committed.
  Remaining: the security reviewer and QA passes below still gate release.

### Security reviewer
- **SEC-1:** Review (or replace) the hand-rolled `hash::Sha256Hasher` and PNG
  CRC-32. A vetted crate (`sha2`) is the likely replacement; the `Sha256Hasher`
  API can stay the same. Any new dependency must come in through the integration
  owner so the lockfile stays reviewed.
- **SEC-2:** The Linux open flags (`O_NOFOLLOW`, `O_NONBLOCK`, `O_DIRECTORY`,
  `O_EXCL`, `O_CLOEXEC`, `O_RDWR`) and the `extern "C"` syscall declarations in
  `fsutil` are hardcoded asm-generic values. Confirm against the supported
  targets or source them from a vetted crate (`libc`/`rustix`).
- **SEC-3:** Independently review `unsafe` and descriptor lifetimes in
  `fsutil` and consider the collision and concurrency tests in that review.
- **SEC-4:** Confirm the provisional limit values in `limits.rs` before the
  interface is frozen (`MAX_CANDIDATE_LEN` 64 MiB, `MAX_CANDIDATES` 1,000,000,
  `MAX_MANIFEST_LINE_LEN` 64 KiB, `MAX_REQUESTED_IDS` 10,000, `MAX_EXPORT_BYTES`
  64 GiB). Record the result in `ARCHITECTURE.md`.
- **SEC-5:** Run parser fuzzing (image parsers and the manifest reader) on
  synthetic inputs; retain the fixture or seed and command for every actionable
  finding.

### QA
- Both documented commands run against a synthetic image at the unit, integration,
  and manual levels (Sections 4 and 4.1). **Still required with the packaged
  binary:** supported-filesystem behavior and a published support matrix;
  representative nonsparse large-input measurements, limit exhaustion, low disk
  space, and interruption before and after publication.
- **QA-1:** The durability-uncertain path (directory sync failure) exists but is
  not fault-injected; add a test that forces a directory-sync failure and
  confirms the file is preserved and reported with its name.
- **QA-2:** The FIFO-rejection integration case is best-effort (skipped when
  `mkfifo` is unavailable); ensure CI provides `mkfifo` or add an equivalent.

### Release maintainer
- **REL-1:** Build from a pinned revision (after INT-1); publish artifact hashes
  and verifiable signatures or provenance; retain an SBOM (trivial today — no
  dependencies — but establish the process). Protect release credentials and
  keep them unavailable to untrusted contribution builds.
- **REL-2:** Publish the support matrix, installation and artifact-verification
  instructions, retry and staging-cleanup guidance, known limitations, and the
  private security reporting channel (required before first public release;
  currently unpublished).
- **REL-3:** After installing the published package, verify a recovery run.

## 7. Known limitations (carried into release notes)

- First release is image carving only: contiguous PNG and JPEG, no filesystem
  metadata, so original names, paths, and deletion status are unknown. Fragmented
  files are not recovered. Structural validation can admit files that fail to
  render.
- Linux, unprivileged CLI only. No GUI, filesystem repair, encrypted containers,
  network services, or live device acquisition.
- The user must keep the source image stable for the duration of each operation.
