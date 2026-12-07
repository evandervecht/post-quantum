# Findings format

`findings.json` is `{"generated": "<UTC time>", "findings": [ ... ]}`. Every scan writes the same shape, so they merge.

## Fields

| Field | Set by | Meaning |
|---|---|---|
| `id` | all | stable key, `pqc-` plus 10 hex digits: a hash of the asset (service and location), not its algorithm or line number, so a migrated asset keeps its ID. Two findings with the same key get `-2`, `-3`. Set when the file is written, kept if already present. |
| `location` | all | `host:port`, a file path, `path:line`, or a cloud resource id |
| `service` | all | what it is: `HTTPS`, `SSH`, `Certificate`, `source code`, `Key Vault key`, `Terraform` and so on |
| `host`, `port`, `open` | scan, pqcheck | the endpoint |
| `tls_version`, `cipher` | scan, pqcheck | the negotiated session |
| `key_exchange` | scan, pqcheck | `ECDHE`, `RSA (key transport)`, `X25519MLKEM768`, `mlkem768x25519-sha256`, … |
| `key_algorithm`, `key_size` | all | the certificate, host or managed key |
| `sig_algorithm`, `not_valid_after` | scan, certscan, pqcheck | certificate signature and expiry |
| `provider` | cloudscan, pqcheck | `AWS` or `Azure`, so you know whom to ask |
| `classification` | all | `{category, quantum_vulnerable: Yes/No/Unknown, note}` |
| `evidence` | codescan | the matching line |

## pqcheck fields

Added to a finding by the `pqcheck` command:

| Field | Meaning |
|---|---|
| `source` | `pqcheck <version>` |
| `pq_family` | `pq-hybrid`, `pq-pure`, `elliptic`, `rsa` or `old` |
| `pq_points`, `pq_band` | score 0 to 100 and `good`, `mixed` or `alarm` |
| `pq_alarm` | true when the negotiated crypto is old or the peer still accepts old protocols |
| `pq_reasons`, `pq_actions`, `pq_parts` | why, what to do, and the key exchange / certificate / old-crypto split |
| `pq_groups`, `accepts_old`, `accepts_tls12`, `pq_engine` | probe details (TLS and SSH only) |
| `ssh_server_algos` | the server's offered SSH algorithms |

## CBOM

`cbom` writes CycloneDX 1.7. Each `cryptographic-asset` has `pqc:quantumVulnerable` (`yes`, `no` or `unknown`), `pqc:category`, `pqc:note`, `pqc:observedAt` and, when known, `pqc:providedBy` and `pqc:pqcheckVerdict` (`location=family/points`). A hybrid key exchange is `no` and a classical certificate on the same host is `yes`: the first protects recorded traffic, the second only matters once a quantum computer can forge an identity live.

Each algorithm also carries `primitive` (a post-quantum key exchange is `kem`, not `key-agree`) and `nistQuantumSecurityLevel`: 1 to 5 when the name carries a parameter set (ML-KEM-768 is 3), `0` for quantum-vulnerable public-key algorithms, and omitted when we can't tell. Each distinct TLS version and SSH gets a `protocol` asset with its cipher suites and a `cryptoRefArray` pointing at the algorithms observed with it.

`bom-ref`s are stable too: `algo-<hash of name>`, `proto-<type>-<version>` and `lib-<hash of name>`, so two CBOMs of the same network diff cleanly. Components also carry `pqc:findingIds`, the IDs of the findings behind them.

With `cbom --register register.csv`, the people's answers for those findings are aggregated onto each component:

| Property | From the register |
|---|---|
| `pqc:secrecyYearsMax` | the largest Secrecy yrs (X) |
| `pqc:migrateYearsMax` | the largest Migrate yrs (Y) |
| `pqc:tierLowest` | the lowest Tier number |
| `pqc:priorityHighest` | the first Priority in sort order (`P1` beats `P2`) |
| `pqc:owners` | every distinct Owner |
| `pqc:moscaSlackMin` | the smallest `Z − (X + Y)` among the findings |
| `pqc:moscaVerdict` | the worst verdict among the findings (`Migrate now`, `Tight`, `OK`, `Not at risk`); always `Not at risk` for an algorithm that isn't quantum-vulnerable |
| `pqc:moscaZYears` | the Z used (`--z`) |

## Register

Columns are the [register template](cryptographic-inventory-register.csv)'s, ending with `ID`, `Observed`, `Mosca slack (yrs)` and `Mosca verdict`. The two Mosca columns are derived from Secrecy yrs (X), Migrate yrs (Y) and `--z`, and recomputed on every run. The scan owns `Asset / system`, `Algorithm`, `Purpose`, `Quantum-vulnerable?`, `Ports` and `Observed`, and fills `Dependencies` and `Provider` only when blank. Everything else, including `Notes` and `Status`, is yours.

`register` updates an existing file: rows match on `ID` (an older register without IDs matches on the `Asset / system` text and gets IDs), the scan's columns are refreshed, yours are kept, rows the scan didn't see are kept untouched, and new findings are appended. Rows with no ID that no finding matches, such as [survey](../how-to/survey-hardware-and-ot.md) rows, get `pqc-m-` plus a hash of the asset name. `--fresh` overwrites instead.
