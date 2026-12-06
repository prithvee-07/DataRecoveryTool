# Multi-agent coding playbook

Use one branch or worktree per coding agent where the Git setup allows it. Assign a single integration owner to merge changes and maintain the CLI contract. Share the integration commit with every agent before starting parallel tasks.

| Task | Agent owns | Depends on | Deliverable |
| --- | --- | --- | --- |
| 1. Scaffold and freeze interfaces | Cargo setup, public module interfaces and shared types | Product scope | Buildable crate and interface names recorded in the architecture |
| 2. Read and scan | Source and scanner modules | Task 1 | Read-only image access, chunk overlap and bounded validation calls |
| 3. Validate formats | PNG and JPEG validator modules | Task 1 | Validated candidate lengths and unit tests for malformed data |
| 4. Manifest and export | Manifest and exporter modules | Task 1 | Streaming schema checks and verified, no-overwrite publication |
| 5. Build fixtures and integration tests | Test fixture builders and integration tests | CLI and manifest contract | Deterministic fixtures with expected offsets and hashes |
| 6. Wire CLI and integrate | CLI entry point, shared files and end-to-end verification | Tasks 2–5 | Working scan-and-recover flow |

After task 1, tasks 2–5 can proceed concurrently against shared interfaces. The integration agent owns changes to Cargo files and module declarations during that phase. Agents should bring interface problems to that owner before changing a contract. Merge and run the full suite before starting any release work.

Assign a security reviewer and release maintainer to collect the [production gate evidence](PRODUCTION.md). The reviewer checks the integrated filesystem and parser controls against [the security policy](../SECURITY.md).

## Copyable assignment

```text
Implement Task [number and name] from docs/AGENT_PLAYBOOK.md.
Start from [integration commit or branch]. Read AGENTS.md and its linked docs.
Your owned paths are [paths]. Coordinate any shared-file or contract change
with [integration owner] before editing it. Use synthetic fixtures.
Run the checks relevant to your task. Hand back changed paths, interface
changes, exact verification commands and results, and any open blocker.
```

In a tool that does not automatically load repository instructions, attach or paste AGENTS.md with the assignment and give the agent access to the linked documents.
