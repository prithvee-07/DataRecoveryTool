# Instructions for coding agents

- Apply [the security policy](SECURITY.md) to every task. The integration owner tracks [production release gates](docs/PRODUCTION.md) and assigns reviewers before packaging.

- Read [the product brief](docs/PRODUCT.md), [architecture](docs/ARCHITECTURE.md), [testing plan](docs/TESTING.md), and [agent playbook](docs/AGENT_PLAYBOOK.md). The architecture owns the shared interfaces and CLI contract.
- Work only on the assigned task and agree on ownership before editing a shared file. Report contract changes to the integration agent before dependent work begins.
- Open input images read-only. Accept regular image files only and reject device files, directories, pipes, and symlinks. Check the opened file before reading. Use synthetic fixtures in development and CI.
- Never overwrite an existing file or modify the input. Use generated output names and exclusive creation. Keep incomplete files out of the final results.
- Treat image bytes and manifests as untrusted. Check arithmetic, bounds, lengths and resource limits. Avoid reading entire images into memory or executing anything recovered.
- Keep file contents and identifying paths out of logs. Keep processing local.
- Hand off changed paths, interface changes, verification commands and results, and any unresolved blocker. Completion requires evidence from the actual CLI when the task affects the user workflow.
