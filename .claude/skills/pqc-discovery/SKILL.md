---
name: pqc-discovery
description: Discover quantum-vulnerable cryptography on a network you are authorized to scan, and turn it into a CycloneDX CBOM and a fill-in register. Use for post-quantum (PQC) readiness, cryptographic inventory, CBOM generation, or finding RSA/ECC/weak-TLS/SSH spots across hosts. Only for networks the operator owns or is explicitly authorized to test.
---

# PQC discovery

Find where a network still relies on quantum-vulnerable public-key cryptography (RSA, DSA,
Diffie-Hellman, ECDSA/ECDH, Ed25519/Ed448), record it as a CycloneDX CBOM, and produce rows
for a cryptographic-inventory register. This is the "Discover" and "Inventory" front of a PQC
migration: it locates the assets so a human can prioritise them by secrecy lifetime, migration
time and blast radius.

## Authorization — read first

Active scanning touches other people's systems. Before running anything:

- Only scan hosts/subnets the operator **owns or is explicitly authorized in writing to test**.
- Expect it to trigger IDS/EDR/firewall alerts. Tell the network owner it is running.
- If authorization is unclear, stop and ask the operator to confirm scope before scanning.

This skill only *observes* what cryptography is in use. It does not attack, exploit, crack, or
weaken anything. If asked to do any of that, refuse.

## What it does and does not cover

Covered by four passes:

- `scan` (network) — what is negotiated on the wire for TLS services (HTTPS, IMAPS, POP3S, SMTPS, LDAPS, etc.), the server certificate's public-key and signature algorithm, the key-exchange implied by the cipher suite, and SSH banners.
- `certscan` (certificate stores) — public-key and signature algorithms, sizes and expiry of certificate files (.pem/.crt/.cer/.der) on disk or in a trust store.
- `codescan` (source) — cryptographic API and algorithm usage in a source tree (RSA, ECDSA, ECDH, Ed25519, DH/DSA, AES, legacy, and PQC), with file and line evidence.
- `cloudscan` (managed keys) — queries a cloud provider's KMS/cert APIs (AWS KMS + ACM, Azure Key Vault) for the key algorithms of your managed keys, and tags each with its provider.

All four write the same `findings.json` shape and can be merged, then turned into one CBOM and
one register. The register output carries a Provider column, so cloud findings say who to ask.

Remaining blind spots: binary-only applications (no source), the provider's HSM/secure-element
backend (a vendor attestation, not a scan), whether a hardware key is fuse-bound or updatable,
STARTTLS services that need protocol negotiation first (25/143/587 often won't wrap directly),
and secrets never written to a cert file, source or managed key. Say so in the findings rather
than implying the scan is the whole picture.

## Prerequisites

- Python 3.9+.
- Recommended: `pip install cryptography` — without it, protocol and cipher are still captured,
  but certificate key sizes and signature algorithms are reported as unknown.
- The script uses only the Python standard library otherwise. No external scanner is required,
  though you may enrich results with `nmap`, `sslyze` or `testssl.sh` if present.

## Steps

Run from the repo root as `python3 src/pqc_discover.py`. Collect findings with any of the three scans (use `--merge` to combine
them into one `findings.json`), then produce the CBOM and register from that file.

1. **Scan** (network) — probe hosts and ports:

   ```
   python3 src/pqc_discover.py scan --targets 10.0.0.0/24,example.internal --out findings.json
   ```

   Options: `--ports` (comma list; defaults cover common TLS/SSH/DB ports), `--timeout`
   (seconds, default 4), `--threads` (default 100). Progress prints to stderr.

1b. **Certscan** (certificate stores) — parse cert files on disk, merging into the same file:

   ```
   python3 src/pqc_discover.py certscan --paths /etc/ssl/certs,/opt/app/certs --out findings.json --merge
   ```

   Needs the `cryptography` package. Records key algorithm, size, signature and expiry per cert.

1c. **Codescan** (source) — scan a source tree for crypto usage, merging in:

   ```
   python3 src/pqc_discover.py codescan --paths /srv/repo --out findings.json --merge
   ```

   Options: `--max-bytes` (skip larger files, default 2 MB). Reports one finding per
   (file, algorithm) with the first line of evidence.

1d. **Cloudscan** (managed keys) — query a cloud provider for the algorithms of your keys:

   ```
   python3 src/pqc_discover.py cloudscan --provider aws --out findings.json --merge
   python3 src/pqc_discover.py cloudscan --provider azure --vault my-key-vault --out findings.json --merge
   ```

   Needs the provider CLI on PATH, authenticated to your account (`aws`, or `az`). AWS reads KMS
   (customer-managed keys) + ACM; Azure reads Key Vault keys. Each finding is tagged with its
   provider. The backend HSM stays invisible — pair this with a provider support ticket (see the
   doc's Cloud & VPS section) for what the scan can't reach.

1e. **Pqcheck** (PQ-aware probes) — external dependency, the [pqcheck](https://github.com/jverhoeks/postquantum)
   CLI, run read-only and imported into the same findings file. It adds what our own `scan` lacks:
   per-group ML-KEM probing, TLS 1.0/1.1/SHA-1/static-RSA downgrade tests, SSH KEXINIT, STARTTLS
   (SMTP/IMAP/LDAP/Postgres/MySQL, `mx://`), lockfile dependency grading, Terraform, AWS resources.

   ```
   ./install.sh                         # one-off: builds the pinned commit into bin/ (Go 1.27+)
   python3 src/pqc_discover.py pqcheck probe --targets example.com,ssh://bastion.internal,mx://example.com --out findings.json --merge
   python3 src/pqc_discover.py pqcheck deps --targets /srv/repo --out findings.json --merge
   python3 src/pqc_discover.py pqcheck terraform --targets /srv/infra --out findings.json --merge
   python3 src/pqc_discover.py pqcheck cloud-aws --region eu-west-1 --out findings.json --merge
   ```

   Modes: probe, ssh, certs, terraform, deps, cloud-aws, workstation, server. Each finding keeps
   pqcheck's verdict (`pq_family`, `pq_points`, `pq_alarm`, reasons, actions) and flows into the CBOM
   (`pqc:pqcheckVerdict`) and register (Observed). Binary lookup: `--pqcheck`, `$PQCHECK`, `bin/`, PATH.
   Same authorization rules apply: `probe` and `cloud-aws` touch other systems with your credentials.
   Pinned commit lives in `install.sh`; review the upstream diff before bumping it.

2. **CBOM** — convert the merged findings to a CycloneDX 1.7 Cryptographic Bill of Materials:

   ```
   python3 src/pqc_discover.py cbom --in findings.json --out cbom.json
   ```

   The CBOM is intentionally simple (one `cryptographic-asset` component per distinct
   algorithm, with where-observed and a `pqc:quantumVulnerable` property). It is compatible
   with the CycloneDX schema and can be fed to the PQCA CBOM Kit or other CBOM tooling.

3. **Register** — convert findings to a CSV matching the cryptographic-inventory register:

   ```
   python3 src/pqc_discover.py register --in findings.json --out register.csv
   ```

   Columns match the CBOM register sheet, plus `ID` and `Observed` at the end. The human fills
   Tier, X, Y, Agility, Owner, Priority, Status and Notes; the scan fills Asset, Algorithm,
   Purpose, Quantum-vulnerable?, Ports and Observed. Every finding has a stable `id` (hash of the
   asset, not its algorithm or line), written to findings.json, the register and the CBOM.
   **Re-running `register` on an existing file updates it** (matching on ID) and keeps the
   human columns; rows the scan didn't see are kept; `--fresh` overwrites instead.
   Once X and Y are filled in it also derives `Mosca slack (yrs)` and `Mosca verdict` (X + Y vs Z,
   `--z`, default 10 years: a planning assumption, ask the user for theirs).
   Pass the filled register to the CBOM to attach X, Y, tier, owner and priority to it:

   ```
   python3 src/pqc_discover.py cbom --in findings.json --register register.csv --out cbom.json
   ```

## How to classify

The script labels each algorithm using `docs/reference/algorithm-map.md`:

- Public-key (RSA, DSA, DH/DHE, ECDSA, ECDH/ECDHE, Ed25519/Ed448, X25519/X448) → **quantum-vulnerable** (Shor).
- Symmetric (AES, ChaCha20) and hashes (SHA-256/384/512, SHA3) → **not primarily at risk**; note to use 256-bit / SHA-256+ (Grover only halves strength). Legacy (3DES, RC4, MD5, SHA-1) flagged to replace regardless of quantum.
- PQC (ML-KEM, ML-DSA, SLH-DSA, and their submission names) → **safe**.

## After discovery

- Prioritise vulnerable findings by Mosca (secrecy lifetime X + migration time Y vs time-to-quantum Z) and by blast radius — trust roots (code-signing, CA, KMS) first.
- Re-run on a schedule: cryptography changes as systems change, so discovery is continuous, not one-off.
- Fill the register's blind-spot gaps with source-code, binary, cloud and certificate-store scans.

## Extending

`pqc_discover.py` is a single file with a `classify_algorithm()` function and per-pass workers
(`scan_target`, `cmd_certscan`, `cmd_codescan`). To add SSH key-exchange enumeration, call
`nmap --script ssh2-enum-algos` and merge its output into a finding's fields. To add STARTTLS,
negotiate the protocol before wrapping the socket. For binaries, add a pass that greps strings
or disassembles for crypto constants. For cloud, query the provider KMS/ACM APIs. Keep every
addition observation-only, and write the same `findings.json` shape so `cbom` and `register`
keep working.
