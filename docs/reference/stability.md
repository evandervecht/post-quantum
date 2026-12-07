# Stability

PQC Discovery is at version 0.x. Nothing is promised yet. This page says what we intend to keep steady, so that changes to it are deliberate.

| Part | Intended to stay | May change |
|---|---|---|
| [CLI](cli.md) | command names, flag names, exit codes (`0` ok, `2` error) | new commands and flags |
| [`findings.json`](findings-format.md) | existing field names and meaning | new fields |
| CBOM | `pqc:` property names | new properties |
| Register | column names and their order, matching the [template](cryptographic-inventory-register.csv); `register` never changes the columns you own | new columns, added at the end; the Mosca columns are derived and recomputed on every run |
| Finding `id`, CBOM `bom-ref` | how they're derived: asset-based, not tied to algorithm or line number | the hash input if an asset type needs a better key (IDs would change once, and the register would re-match on `Asset / system`) |
| pqcheck pin | the commit in `install.sh` until someone bumps it on purpose | the pinned commit |

Not covered: the progress lines printed to stderr, and pqcheck's own output, which belongs to that project.
