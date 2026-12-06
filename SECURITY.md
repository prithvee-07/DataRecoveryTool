# Security policy

This policy defines requirements for the proposed unprivileged Linux CLI. It covers image opening, parsing and hashing, manifests, export publication, logs, dependencies, and distributed binaries. The current repository contains design documents. Each control requires implementation and verification before release.

## Trust boundaries

- Treat all image bytes, filenames, paths, manifest records, and existing output entries as untrusted. A supplied manifest can contain hashes chosen by its author.
- The invoking user supplies an authorized image and a destination directory they control. The source must stay stable for each operation. Use a stable snapshot or a completed acquisition when another process may be writing the image.
- Files recovered from an image can contain malicious or private content. Export bytes without executing them, opening them in viewers, decoding them for previews, or sending them off the machine.
- Build inputs, release credentials, and artifacts cross a separate supply-chain boundary. Treat contributions and CI jobs that process them as untrusted.

## Required invariants

| Boundary | Required control |
| --- | --- |
| Source | Resolve and open read-only. Reject symlinks and nonregular files through descriptor-based checks before reading. Avoid blocking on a FIFO during input opening. Use the same descriptor for all reads and checks. Apply equivalent input rules to manifests. |
| Destination | Anchor operations to a verified directory descriptor through staging, publication, and cleanup. Reject symlink components for image, manifest, and output paths. Reject destination directories the caller does not control or that permit writes by unrelated users. |
| File publication | Use private staging files with permissions at most `0600`. Publish complete files with an atomic no-replace operation. Treat existing entries, including symlinks and hard links, as collisions. Never delete by a path that can resolve to another invocation's file. |
| Resource limits | Check offset and length arithmetic before reads. Bound parser buffers, manifest line length, candidate count, requested IDs, and total export bytes. Document exact limits and the CLI result for reaching each. Check output write failures even after preflight. |
| Integrity | Verify the source fingerprint for recovery and validate selected ranges, formats, and exact staged bytes before publishing. A digest checks byte consistency. Manifest authenticity and the safety of recovered content remain separate concerns. |
| Privacy | Process locally without telemetry. Keep image contents, source paths, raw manifest text, and credentials out of default diagnostics. Escape control characters in any untrusted text intentionally displayed. |

## Review and reporting

Report source mutation, arbitrary file access or writes outside the destination, overwrite or symlink bypasses, execution of recovered content, private-data leakage, resource exhaustion, and release artifact tampering. Prioritize unauthorized writes, source corruption, code execution, and compromised releases. Triage crashes and resource exhaustion by reachability, practical limits, and impact on the user's work.

Use a private vulnerability reporting channel designated by the maintainer. Provide the release version, affected command, impact, and a synthetic fixture if available. Keep real images, recovered files, and sensitive paths out of public reports. The maintainer must publish the private reporting channel before the first public release.
