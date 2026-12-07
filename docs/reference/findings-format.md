# Findings format

`findings.json` is `{"generated": "<UTC time>", "findings": [ ... ]}`. Every scan writes the same shape, so they merge.

## Fields

| Field | Set by | Meaning |
|---|---|---|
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
