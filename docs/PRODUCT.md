# Product brief

## Intended use

A user with an existing raw image of storage they are authorized to access can locate intact files and export the ones they want. The tool runs locally and preserves the original image.

## Proposed first release

| Decision | Proposed default |
| --- | --- |
| Platform | Linux, unprivileged CLI |
| Implementation | Rust with Cargo |
| Input | One existing regular raw image file, such as an IMG or DD file |
| Recovery | Contiguous PNG and JPEG carving using format validation |
| Output | JSON Lines scan manifest and explicitly selected recovered files |

The user scans the image, reviews candidate IDs and sizes, then selects one or more candidates for export. Candidates have generated names and report byte ranges. Carving can locate intact bytes without filesystem metadata, so original names, paths and deletion status are unknown.

## Approaches considered

- Image carving keeps the first release independent of filesystem metadata and makes fixture-based verification straightforward. It can miss fragmented files and find intact files that were never deleted.
- Filesystem-aware undelete can use surviving directory and allocation metadata to recover names and fragmented contents. It requires choosing and testing a specific filesystem and its failure modes.
- Live device acquisition adds hardware access, permission handling and read-error recovery. It is a separate workflow from recovering files in an existing image.

The documentation uses image carving as the working assumption. If preserving names, reading a specific filesystem, acquiring a live disk, or supporting another OS is central to the product, revise the scope and acceptance criteria before assigning implementation.

## Release acceptance

- Scan synthetic images containing valid and invalid examples of both formats. Report only candidates that pass the defined structural checks.
- Export selected candidates byte-for-byte and verify their hashes. Leave the image and existing destinations intact.
- Return a clear result for an empty scan, invalid input, over-limit candidates and export failures.
- Use bounded memory with large images and produce repeatable results for identical input and options.

GUI, filesystem repair, fragmented recovery, encrypted containers, network services and physical drive access are outside the first release.
