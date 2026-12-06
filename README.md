# Data Recovery

Data Recovery is a local Rust CLI for Linux. It scans raw disk images for contiguous PNG and JPEG files and exports selected candidates.

```sh
cargo build --release --locked
mkdir -m 700 recovered
target/release/data-recovery scan --image disk.img --manifest scan.jsonl
target/release/data-recovery recover --image disk.img --manifest scan.jsonl --out-dir recovered --id png-4096
```

Use an ID from your scan manifest in the recovery command. Keep the source image stable during both commands and use a destination directory you control. After an abrupt termination, check for published results before retrying. Once all recovery processes for that directory have stopped, you can remove their leftover `.data-recovery.tmp.*` staging files.

1. Read [the product brief](docs/PRODUCT.md) to confirm the first release fits your use case.
2. Read [the architecture and CLI contract](docs/ARCHITECTURE.md) and [the verification plan](docs/TESTING.md) before implementation.
3. Give each coding agent one task from [the agent playbook](docs/AGENT_PLAYBOOK.md). Every agent should read [AGENTS.md](AGENTS.md).
4. Apply the [security policy](SECURITY.md) during implementation and collect the evidence listed in [Production readiness](docs/PRODUCTION.md) before release.

