# Scan a network

Only scan hosts you own or have written permission to test. Tell the network owner first: active scanning trips IDS and EDR.

## Hosts and subnets

```sh
python3 src/pqc_discover.py scan --targets 10.0.0.0/24,host.internal --out findings.json
```

`--targets` takes hosts and CIDR ranges, comma-separated. Ports default to the common TLS, SSH and database ports (443, 8443, 993, 995, 465, 587, 636, 989, 990, 22, 3389, 5432, 6379). Change them with `--ports`, the per-probe timeout with `--timeout` (default 4 s) and the parallelism with `--threads` (default 100).

## Certificate files

```sh
python3 src/pqc_discover.py certscan --paths /etc/ssl/certs,/opt/app/certs --out findings.json --merge
```

Needs `pip install cryptography`. `--merge` appends to an existing `findings.json` instead of replacing it.

## Source code

```sh
python3 src/pqc_discover.py codescan --paths /srv/repo --out findings.json --merge
```

Skips files over 2 MB (`--max-bytes`). Gives one finding per file and algorithm, with the first line as evidence.

## Cloud keys

```sh
python3 src/pqc_discover.py cloudscan --provider aws --out findings.json --merge
python3 src/pqc_discover.py cloudscan --provider azure --vault my-key-vault --out findings.json --merge
```

Needs the `aws` or `az` CLI on your PATH, signed in to your account. AWS reads KMS customer-managed keys and ACM; Azure reads Key Vault keys.

## What a scan can't see

Binary-only applications, the provider's HSM backend, whether a hardware key is fuse-bound, STARTTLS services our own `scan` can't negotiate (25, 143, 587), and secrets never written to a certificate, source file or managed key. For STARTTLS use [pqcheck](import-pqcheck-results.md). For the rest, see [Target surface and OT](../explanation/target-surface-and-ot.md) and [Ask your cloud provider](ask-your-cloud-provider.md).
