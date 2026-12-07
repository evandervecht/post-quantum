# Examples

Real tool output, plus the parts a person fills in. Regenerate the first four with:

```sh
cd examples
python3 ../src/pqc_discover.py pqcheck probe --targets cloudflare.com,ssh://github.com --out findings.json
python3 ../src/pqc_discover.py pqcheck terraform --targets tf --out findings.json --merge
python3 ../src/pqc_discover.py register --in findings.json --out register.csv
# fill in your columns, then: register again keeps them, and the CBOM gets them by ID
python3 ../src/pqc_discover.py register --in findings.json --out register-filled.csv
python3 ../src/pqc_discover.py cbom --in findings.json --register register-filled.csv --out cbom.json
```

| File | What it is | Made by |
|---|---|---|
| [`findings.json`](findings.json) | One finding per probed service and Terraform resource, each with a stable `id`, and pqcheck's verdicts. Taken 7 December 2026 from two public hosts and the toy [`tf/main.tf`](tf/main.tf). | the tool |
| [`cbom.json`](cbom.json) | CycloneDX 1.7 CBOM: algorithms with their NIST quantum level, and TLS and SSH protocol assets, with stable `bom-ref`s and `pqc:findingIds`. Built with `--register`, so each component also carries the X, Y, tier, owner, priority and Mosca verdict from `register-filled.csv`. Validates against the official schema. | the tool |
| [`register.csv`](register.csv) | The register as the scan leaves it: observed columns and `ID` filled, the rest empty. | the tool |
| [`register-filled.csv`](register-filled.csv) | The same rows after a person added tier, secrecy years (X), migration years (Y), agility, owner, priority and status, then run through `register` again, which added the Mosca slack and verdict (Z = 10). **The X, Y and other answers are made up for illustration** and chosen to show all three verdicts. | the tool + a person |
| [`hardware-ot-survey.csv`](hardware-ot-survey.csv) | Two devices from the [hardware and OT survey](../docs/how-to/survey-hardware-and-ot.md), filled in, with the Mosca verdict at Z = 10 (the codec is `Migrate now`, the lobby screen `OK`). **Made-up values.** | a person |
| [`network-profile.json`](network-profile.json) | One service and four links (TLS, IPsec with hybrid ML-KEM, BGP with TCP-AO, RPKI) in the [network profile](../docs/reference/network-profile.md), as CycloneDX 1.7. Validates. | hand-written |
| [`attestation.cdxa.json`](attestation.cdxa.json) | The [audit scaffold](../docs/reference/audit/README.md) filled in: a control, claims, evidence that points at the files above, an attestation and an affirmation. **Fictional organisations and scores.** Validates. | hand-written |

The 13 risks are in the [risk register](../docs/explanation/risk-register.md), rebuilt from this repo's docs. The original register and the scenario and disaster-recovery write-ups live in the live document linked from the [design plan](../docs/explanation/design-plan.md).
