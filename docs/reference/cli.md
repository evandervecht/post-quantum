# CLI

```
python3 src/pqc_discover.py scan      --targets T [--ports P] [--timeout S] [--threads N] [--out F]
python3 src/pqc_discover.py certscan  --paths P [--out F] [--merge]
python3 src/pqc_discover.py codescan  --paths P [--max-bytes N] [--out F] [--merge]
python3 src/pqc_discover.py cloudscan --provider aws|azure [--region R] [--vault V] [--out F] [--merge]
python3 src/pqc_discover.py pqcheck MODE [--targets T] [--region R] [--profile P] [--services S]
                                         [--jobs N] [--timeout S] [--run-timeout S] [--pqcheck PATH]
                                         [--out F] [--merge]
python3 src/pqc_discover.py cbom      [--in F] [--register R] [--z YEARS] [--out F]
python3 src/pqc_discover.py register  [--in F] [--out F] [--z YEARS] [--fresh]
```

`--z` is Mosca's Z in years (default 10). `register` uses it for the Mosca columns and `cbom` for `pqc:moscaVerdict`; pass the same value to both. `cbom --register` attaches the register's X, Y, tier, owner and priority, joined on ID. `register` updates `--out` if it exists and keeps your columns; `--fresh` overwrites it.

`--out` defaults to `findings.json` for the scans, `cbom.json` for `cbom` and `register.csv` for `register`. `--in` defaults to `findings.json`. Without `--merge` a scan replaces the output file. `scan` has no `--merge` and always replaces it.

| Command | Reads | Needs |
|---|---|---|
| `scan` | TLS and SSH on hosts and CIDRs | nothing |
| `certscan` | `.pem`, `.crt`, `.cer`, `.der`, `.cert` files | `cryptography` package |
| `codescan` | source and config files (`.py .js .ts .java .go .rb .c .cc .cpp .h .cs .php .rs .swift .kt .scala .sh .yaml .yml .tf .json .conf .cfg`) | nothing |
| `cloudscan` | AWS KMS and ACM, Azure Key Vault | `aws` or `az` CLI, signed in |
| `pqcheck` | what pqcheck reads for the mode | `bin/pqcheck` from `./install.sh` |

## pqcheck modes

| Mode | `--targets` | Runs |
|---|---|---|
| `probe` | hosts and URLs, comma-separated | `pqcheck probe ... --jobs N --timeout Ns` |
| `ssh`, `certs`, `deps`, `terraform` | paths or git URLs | `pqcheck <mode> ...` |
| `cloud-aws` | not used | `pqcheck cloud aws` with `--region`, `--profile`, `--services` |
| `workstation`, `server` | not used | the local checks of the same name |

A target that starts with `-` is refused. pqcheck always runs with `--json --no-save`.

## Exit codes

`0` on success. `2` on a usage error or a failed run (a missing binary, a pqcheck error, an unreadable file). An alarm in pqcheck's own result (its exit code `1`) is a result here, not an error.
