# PQC Discovery — v0.x spec

A cryptographic inventory for the post-quantum migration: where quantum-vulnerable cryptography lives, as a CycloneDX CBOM and a register.
Python 3.9+, one script, plus the pinned pqcheck CLI. Observation only. macOS tested; Linux in CI.

## Interface
- `python3 src/pqc_discover.py scan | certscan | codescan | cloudscan | pqcheck | cbom | register` (see docs/reference/cli.md).
- `./install.sh` — builds the pinned pqcheck into `bin/`.
- `.claude/skills/pqc-discovery` — the same steps as a Claude Code skill.

## Discovery
- Network: TLS and SSH on common ports; protocol, cipher, implied key exchange, certificate key and signature, SSH banner.
- Files: certificates under a path.
- Source: regex over crypto API and algorithm names, one finding per (file, algorithm).
- Cloud: AWS KMS and ACM, Azure Key Vault, via the provider CLI.
- pqcheck: probe, ssh, certs, terraform, deps, cloud-aws, workstation, server; verdicts kept as `pq_*` fields.

## Outputs
- `findings.json` — one shape for every source (docs/reference/findings-format.md).
- `cbom.json` — CycloneDX 1.7: one crypto-asset per distinct algorithm (with NIST quantum level) and one protocol asset per TLS version and SSH.
- `register.csv` — the 24 columns of the register template (ending `ID`, `Observed`, `Mosca slack (yrs)`, `Mosca verdict`); the scan fills what it can observe. Re-running updates the file and keeps the people's columns.
- Mosca's inequality: X and Y are the people's answers, Z is `--z` (default 10, an assumption); slack and verdict are derived per register row and per CBOM component.
- Stable finding `id` (hash of the asset) shared by findings, register and CBOM; `cbom --register` attaches X, Y, tier, owner and priority to components.

## Surveys
- Hardware and OT questionnaire and CSV template (docs/how-to/survey-hardware-and-ot.md); rows share the register's columns.

## Documents
- Design plan, target surface, network profile (NBOM) draft and schema, audit/attestation scaffold, dashboards.

## Not in scope
- Attacking or weakening anything; key and certificate generation; re-implementing pqcheck's probes.

## Next
- Tests for the scan, certscan and codescan passes.
- Mark register rows whose asset has stopped appearing in scans.
- Importers for the network profile: `nbom:exposure` from scans, tunnels and BGP sessions from IaC.
- Decide whether `pqcheck probe` replaces our own `scan`.
