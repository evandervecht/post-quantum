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
- `cbom.json` — CycloneDX 1.6, one crypto-asset per distinct algorithm.
- `register.csv` — the 20 columns of the register template; the scan fills what it can observe.

## Documents
- Design plan, target surface, NBOM draft spec and schema, audit/attestation scaffold, dashboards.

## Not in scope
- Attacking or weakening anything; key and certificate generation; re-implementing pqcheck's probes.

## Next
- Tests for the scan, certscan and codescan passes.
- Decide whether `pqcheck probe` replaces our own `scan`.
