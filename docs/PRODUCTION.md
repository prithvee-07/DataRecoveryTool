# Production readiness

## Implementation requirements

- Centralize safe file opening and publication so scan, manifest handling, and export share the same filesystem policy. Where required primitives or directory durability guarantees are unavailable, fail with a clear diagnostic. Publish a support matrix for the filesystems and platforms actually tested.
- Flush and sync staged data before publication and sync the destination directory before reporting durable success. If publication succeeded and the directory sync failed, report that the file may already be visible and its durability is uncertain. Preserve it and report its name so the user can inspect it before retrying.
- Stop accepting new exports on handled interruption, clean up the invocation's staging files, and report already published exports. Abrupt termination can leave private staging files. Document how the operator can identify and remove them after confirming the process has stopped.
- Define a bounded export budget and a stable error contract before freezing the interface. Report no matches, limit exhaustion, source changes, destination collisions, partial success, and uncertain durability distinctly. Keep secrets and file contents out of CI artifacts.

## Release gates

| Owner | Required evidence |
| --- | --- |
| Integration | Clean checkout builds with the documented Rust toolchain and committed lockfile. Formatting, linting, tests, and release build pass with the locked dependency set where supported. |
| Security reviewer | Review descriptor lifetimes, unsafe code and dependency boundaries. Confirm the source and existing destinations survive failure and concurrency tests. Review fuzzing results for image parsers and manifest reader using synthetic inputs. |
| QA | Run both commands with the packaged binary. Test supported filesystem behavior, large input, limit exhaustion, low disk space, interruptions, and concurrent publication. Record peak memory and the measured scan rate with hardware and fixture details. |
| Release maintainer | Review dependency advisories and licenses, retain an SBOM, build from the release revision, and publish hashes and verifiable signatures or provenance with the binaries. Protect release credentials and keep them unavailable to untrusted contribution builds. |
| Release maintainer | Publish the support matrix, installation and artifact verification instructions, retry and staging cleanup guidance, known limitations, and a private security reporting channel. Verify a recovery run after installing the published package. |

Record the revision, artifact digests, commands, results, reviewer and open issues in the release handoff. Block release when a required invariant fails or its verification is missing. If a release is compromised, suspend distribution of the affected artifact, identify its versions and digests, and publish a verified replacement and an advisory.
