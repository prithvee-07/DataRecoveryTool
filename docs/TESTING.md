# Verification plan

Build deterministic fixtures from known small PNG and JPEG byte sequences and seeded filler. Record expected offsets, lengths and SHA-256 values from the original fixture bytes. Generate larger inputs during tests as needed.

| Scenario | Required result |
| --- | --- |
| Mixed valid images and noise | Stable candidate IDs, ranges and hashes |
| Signature split across scan chunks | Candidate appears exactly once |
| Truncated, corrupt or oversized candidate | No candidate emitted and scan continues |
| PNG CRC failure and JPEG marker or segment failure | Invalid candidate rejected |
| Image contains no recognized files | Header-only manifest and successful exit |
| Changed source, malformed manifest, unknown ID or range overflow | Recovery fails before publishing an invalid file |
| Device, directory, pipe or symlink input | Rejected without scanning |
| Existing output, symlink or concurrent writers | Existing destination preserved and at most one writer publishes |
| Export write failure | No partial final file and useful failure status |
| Scan and selected export | Original image hash unchanged and recovered hashes match fixture hashes |
| Large synthetic image with sparse matches | Memory usage remains bounded as input size grows |

After the crate exists, run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test`. From a clean checkout, build the CLI and execute both documented commands against a synthetic image. Check stderr, exit statuses, output names and bytes. Exercise one partial export failure and retry only the remaining IDs.

Record the OS, toolchain, commands, results and any limitations in the integration handoff. Development and CI use synthetic images only.

For [production verification](PRODUCTION.md), add tests for symlinked path components, source and output permission failures, manifest and export budget exhaustion, publication followed by a directory-sync failure, and interruption before and after publication. Confirm private output permissions, safe terminal output, and intact existing files. Use parser fuzzing with synthetic inputs and retain the fixture or seed and command for every actionable failure.
