<p align="center"><img src="assets/logo.svg" width="160" alt="PQC Discovery logo"></p>

<h1 align="center">PQC Discovery</h1>

<p align="center">
  <!-- CI -->
  <a href="https://github.com/evandervecht/post-quantum/actions/workflows/ci.yml">
    <img alt="CI" src="https://img.shields.io/github/actions/workflow/status/evandervecht/post-quantum/ci.yml?branch=main&label=CI&style=for-the-badge">
  </a>
  <!-- License -->
  <a href="https://github.com/evandervecht/post-quantum/blob/main/LICENSE">
    <img alt="License" src="https://img.shields.io/badge/license-MIT-009688.svg?style=for-the-badge">
  </a>
  <!-- Docs -->
  <a href="https://diataxis.fr/">
    <img alt="Documentation: Diátaxis" src="https://img.shields.io/badge/docs-Di%C3%A1taxis-009485?logo=readthedocs&logoColor=white&style=for-the-badge">
  </a>
</p>
<p align="center">
  <!-- Tools and formats it works with; see docs/reference/cli.md -->
  <a href="docs/how-to/import-pqcheck-results.md">
    <img alt="Uses pqcheck" src="https://img.shields.io/badge/uses-pqcheck-00ADD8?logo=go&logoColor=white&style=for-the-badge">
  </a>
  <a href="docs/reference/findings-format.md">
    <img alt="Outputs CycloneDX CBOM 1.7" src="https://img.shields.io/badge/outputs-CycloneDX%20CBOM%201.7-1F6FEB?style=for-the-badge">
  </a>
  <a href="docs/reference/network-profile.md">
    <img alt="NBOM network profile" src="https://img.shields.io/badge/profile-NBOM%20(network)-673AB7?style=for-the-badge">
  </a>
</p>
<p align="center">
  <!-- Issues -->
  <a href="https://github.com/evandervecht/post-quantum/issues">
    <img alt="GitHub Issues" src="https://img.shields.io/github/issues/evandervecht/post-quantum?color=F44336&style=for-the-badge">
  </a>
  <!-- Stars -->
  <a href="https://github.com/evandervecht/post-quantum/stargazers">
    <img alt="GitHub Stars" src="https://img.shields.io/github/stars/evandervecht/post-quantum?color=FFEB3B&style=for-the-badge">
  </a>
  <!-- Forks -->
  <a href="https://github.com/evandervecht/post-quantum/network">
    <img alt="GitHub Forks" src="https://img.shields.io/github/forks/evandervecht/post-quantum?color=2196F3&style=for-the-badge">
  </a>
</p>
<p align="center">
  <!-- Stack -->
  <img alt="Python" src="https://img.shields.io/badge/Python-3.9%2B-3776AB.svg?logo=python&logoColor=white&style=for-the-badge">
  <img alt="Go" src="https://img.shields.io/badge/pqcheck-Go%201.27-00ADD8.svg?logo=go&logoColor=white&style=for-the-badge">
  <img alt="macOS" src="https://img.shields.io/badge/macOS-tested-000000.svg?logo=apple&logoColor=white&style=for-the-badge">
  <img alt="Linux" src="https://img.shields.io/badge/Linux-CI-FCC624.svg?logo=linux&logoColor=black&style=for-the-badge">
</p>

A cryptographic inventory for the post-quantum migration. PQC Discovery finds where your network, certificates, source code and cloud keys still rely on quantum-vulnerable cryptography, then writes it down as a CycloneDX CBOM and a fill-in register your team can prioritise. It comes with the design plan, risk register and specs around it.

Already using [pqcheck](https://github.com/jverhoeks/postquantum)? It grades live endpoints, keys, dependencies, Terraform and AWS resources, and is very good at that. PQC Discovery runs it for you, keeps its verdicts, and adds the inventory and governance layer on top: CBOM, register, secrecy-lifetime thinking, risk register and audit scaffolds. They work well side by side.

```
$ python3 src/pqc_discover.py pqcheck probe --targets cloudflare.com,ssh://github.com --out findings.json
    cloudflare.com:443           pq-hybrid  ALARM     60
    github.com:22                pq-hybrid  ALARM     60
$ python3 src/pqc_discover.py register --in findings.json --out register.csv
```

<p align="center"><sub>Real output, 7 December 2026. Both score 60 because they still accept old cryptography: Cloudflare accepts TLS 1.0 and static-RSA key exchange, GitHub still offers <code>ssh-rsa</code>.</sub></p>

## What it does

- **Scans the network** for TLS and SSH on common ports and records the protocol, cipher, key exchange, certificate key and signature.
- **Reads certificate stores:** key algorithm, size, signature and expiry of every `.pem`, `.crt`, `.cer` and `.der` under a path.
- **Reads source code** for cryptographic API use (RSA, ECDSA, ECDH, Ed25519, DH, legacy and PQC), one finding per file and algorithm with the line as evidence.
- **Reads managed keys** from AWS KMS and ACM and Azure Key Vault, tagged with the provider.
- **Runs pqcheck** for what a plain scan can't see: each ML-KEM group offered on its own, TLS 1.0/1.1, SHA-1 and static-RSA downgrade tests, the SSH key exchange offer, STARTTLS services, lockfile dependencies, Terraform and AWS resources.
- **Classifies** each algorithm as quantum-vulnerable (Shor), fine, or legacy, with a note.
- **Writes a CBOM:** a CycloneDX 1.7 Cryptographic Bill of Materials, one crypto-asset per distinct algorithm with where it was seen and who provides it.

  One component from [`examples/cbom.json`](examples/cbom.json). The hybrid key exchange is `kem`, NIST level 3 and not quantum-vulnerable; the ECDSA certificate key on the same host gets level 0 and `yes`:

  ```json
  { "type": "cryptographic-asset", "name": "X25519MLKEM768",
    "cryptoProperties": { "assetType": "algorithm",
      "algorithmProperties": { "primitive": "kem", "nistQuantumSecurityLevel": 3 } },
    "properties": [
      { "name": "pqc:quantumVulnerable", "value": "no" },
      { "name": "pqc:observedAt", "value": "cloudflare.com:443" },
      { "name": "pqc:pqcheckVerdict", "value": "cloudflare.com:443=pq-hybrid/60" } ] }
  ```

- **Writes a register:** a CSV whose columns match the inventory sheet. The scan fills what it can observe; you fill secrecy years, migration years, agility, owner and priority.

  The scan can't know these, so they're yours to fill:

  | Column | Question to answer |
  |---|---|
  | Secrecy yrs (X) | How long must this data stay secret? |
  | Migrate yrs (Y) | How long will moving it take? |
  | Agility | Can the algorithm be swapped without a rewrite? |
  | Owner, Priority | Who decides, and how soon? |

  X and Y feed **Mosca's inequality**. Z is the years until a quantum computer can break today's public-key cryptography. If **X + Y > Z**, the data is already at risk of being recorded now and decrypted later, so migrate now. The register works it out for you in two derived columns, refreshed on every run:

  | Column | Meaning |
  |---|---|
  | Mosca slack (yrs) | `Z − (X + Y)`. Negative means you're already late. |
  | Mosca verdict | `Migrate now` if X + Y > Z, `Tight` if it's above 75% of Z, otherwise `OK`; `Not at risk` for algorithms that aren't quantum-vulnerable. |

  Z is a planning assumption, not a prediction. It defaults to 10 years; set your own with `--z`: `python3 src/pqc_discover.py register --z 8`.

  What the scan writes ([`register.csv`](examples/register.csv)): asset, algorithm, quantum-vulnerable, ports, a stable `ID` and what was observed are filled, everything a person must answer is empty.

  ```csv
  Asset / system,Algorithm,Purpose,Quantum-vulnerable?,Tier,...,Secrecy yrs (X),Migrate yrs (Y),Agility,...,Owner,Priority,Status,Notes,...,ID,Observed,Mosca slack (yrs),Mosca verdict
  cloudflare.com:443 (TLS),ECDSA 256,TLS,Yes,,...,,,,...,,,Not started,,...,pqc-6d35c511c7,"TLS 1.3; pqcheck pq-hybrid 60/100 ALARM; still accepts: TLSv1.0, ...",,
  ```

  After you fill in your part and run `register` again ([`register-filled.csv`](examples/register-filled.csv), made-up values, Z = 10):

  | Asset / system | Algorithm | Quantum-vulnerable? | Tier | X + Y (yrs) | Agility | Owner | Priority | Mosca slack | Mosca verdict |
  |---|---|---|---|---|---|---|---|---|---|
  | cloudflare.com:443 (TLS) | ECDSA 256 | Yes | 1 | 5 + 3 | High | Web platform | P2 | 2 | Tight |
  | github.com:22 (SSH) | ssh-ed25519 | Yes | 2 | 1 + 0.5 | High | Dev tooling | P3 | 8.5 | OK |
  | main.tf:1 aws_lb_listener.web (Terraform) | old | Yes | 1 | 9 + 2 | Medium | Cloud team | P1 | -1 | Migrate now |

  Every finding carries a stable `ID`, so the two files stay joined. Run `register` again after the next scan and it **updates your file in place**: it refreshes what was observed and keeps your answers. Hand the filled register to the CBOM and your X, Y, owner and priority ride along on the matching components:

  ```sh
  python3 src/pqc_discover.py register --in findings.json --out register.csv     # updates, never drops your columns
  python3 src/pqc_discover.py cbom --in findings.json --register register.csv --out cbom.json
  ```

- **Surveys what no scan reaches:** a questionnaire and template for HSMs, TPMs, secure elements, secure-boot roots and meeting-room and building devices, whose rows join the register.

  A filled row from [`examples/hardware-ot-survey.csv`](examples/hardware-ot-survey.csv) (made-up values). It uses the register's columns, so it appends straight into `register.csv`:

  | Asset / system | Algorithm | Tier | X + Y (yrs) | Agility | Owner | Priority | Status | Mosca verdict (Z = 10) |
  |---|---|---|---|---|---|---|---|---|
  | Boardroom video codec (Floor 4) | SIP-over-TLS; DTLS-SRTP (ECDH) | 1 | 10 + 3 | Low | Facilities | P1 | Vendor asked | Migrate now |
  | Lobby signage screen | TLS to content service | 3 | 0 + 1 | High | Facilities | P4 | Accepted | OK |

- **Plans the rest:** the design plan, and a [risk register](docs/explanation/risk-register.md) of 13 compound risks (rebuilt from this repo's docs; the original lives in a live doc), a small [network profile of the CBOM](docs/reference/network-profile.md) (NBOM) and an [audit/attestation scaffold](docs/reference/audit/README.md), each with a worked example.

  A network link as a CBOM asset ([`examples/network-profile.json`](examples/network-profile.json), validates against CycloneDX 1.7). Only links that carry cryptography are modelled; subnets, interfaces and ACLs stay in NetBox or your IaC. This tunnel has a hybrid ML-KEM exchange next to ECDH, so it holds as long as either does:

  ```json
  { "type": "cryptographic-asset", "bom-ref": "proto-ipsec-dc", "name": "IPsec tunnel dc-a to dc-b",
    "cryptoProperties": { "assetType": "protocol",
      "protocolProperties": { "type": "ipsec",
        "cryptoRefArray": ["algo-ikev2-mlkem768", "algo-ecdh-p256"] } },
    "properties": [
      { "name": "nbom:layer", "value": "internet" },
      { "name": "nbom:exposure", "value": "internal" },
      { "name": "nbom:secrecyLifetimeYears", "value": "10" },
      { "name": "nbom:migrateYears", "value": "3" } ] }
  ```

  An audit attestation ([`examples/attestation.cdxa.json`](examples/attestation.cdxa.json), fictional): a claim cites the CBOM and register as evidence, and an assessor scores how well a control is met:

  ```json
  { "claims": [{ "bom-ref": "claim-cbom", "predicate": "A cryptographic inventory (CBOM) is maintained and current",
      "evidence": ["ev-cbom", "ev-register"] }],
    "attestations": [{ "map": [{ "requirement": "req-crypto-inventory", "claims": ["claim-cbom"],
      "conformance": { "score": 0.6, "rationale": "CBOM covers network and Terraform; cloud keys not yet surveyed." } }] }] }
  ```

It only observes. It never attacks, cracks or weakens anything. Findings stay on your machine, in a file you choose.

## Install

You need Python 3.9 or later. For certificate details, `pip install cryptography`.

```sh
git clone https://github.com/evandervecht/post-quantum.git
cd post-quantum
python3 src/pqc_discover.py --help
```

To use the pqcheck pass, build the pinned release (needs [Go 1.27 or later](https://go.dev/dl/)):

```sh
./install.sh    # builds pqcheck into ./bin and prints its version
```

> **Only scan what you're allowed to.** Use networks and accounts you own or have written permission to test. Active scanning trips IDS/EDR, so tell the network owner it's running.

## Use

```sh
python3 src/pqc_discover.py scan     --targets 10.0.0.0/24,host.internal --out findings.json
python3 src/pqc_discover.py certscan --paths /etc/ssl/certs --out findings.json --merge
python3 src/pqc_discover.py codescan --paths /srv/repo --out findings.json --merge
python3 src/pqc_discover.py cloudscan --provider aws --out findings.json --merge
python3 src/pqc_discover.py pqcheck probe --targets example.com,mx://example.com --out findings.json --merge
python3 src/pqc_discover.py cbom     --in findings.json --out cbom.json
python3 src/pqc_discover.py register --in findings.json --out register.csv
```

The same steps are available to Claude Code as the `pqc-discovery` skill in [`.claude/skills/`](.claude/skills/pqc-discovery/SKILL.md).

## Examples

[`examples/`](examples/) has real output and filled-in samples. This is [`register-filled.csv`](examples/register-filled.csv): the first three columns come from the scan (and pqcheck's verdict lands in Observed); X, Y, agility, owner and priority are a person's answers. The values here are made up.

| Asset / system | Algorithm | Quantum-vulnerable? | X + Y (yrs) | Agility | Owner | Priority |
|---|---|---|---|---|---|---|
| cloudflare.com:443 (TLS) | ECDSA 256 | Yes | 3 + 1 | High | Web platform | P2 |
| github.com:22 (SSH) | ssh-ed25519 | Yes | 1 + 0.5 | High | Dev tooling | P3 |
| main.tf:1 aws_lb_listener.web (Terraform) | old | Yes | 7 + 1 | Medium | Cloud team | P1 |

Also there: the [CBOM](examples/cbom.json), the [hardware and OT survey](examples/hardware-ot-survey.csv), a [network profile](examples/network-profile.json) and a worked [audit attestation](examples/attestation.cdxa.json) that cites the CBOM and register as evidence.

## Inventory example: the register and the CBOM together

Both come from [`examples/`](examples/) and are joined by the finding `ID`. The register has one row per asset and holds the people's answers. The CBOM has one component per algorithm or protocol and carries those answers up as the largest X and Y, the top priority and the owners of the findings behind it. The people's values are made up.

**Register** ([`register-filled.csv`](examples/register-filled.csv))

| ID | Asset | Algorithm | Quantum-vulnerable? | Tier | X + Y (yrs) | Agility | Owner | Priority | Status | Mosca slack | Mosca verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `pqc-6d35c511c7` | cloudflare.com:443 (TLS) | ECDSA 256 | Yes | 1 | 5 + 3 | High | Web platform | P2 | In progress | 2 | Tight |
| `pqc-3a04af0172` | github.com:22 (SSH) | ssh-ed25519 | Yes | 2 | 1 + 0.5 | High | Dev tooling | P3 | Waiting on vendor | 8.5 | OK |
| `pqc-279ea44eee` | main.tf:1 aws_lb_listener.web (Terraform) | old | Yes | 1 | 9 + 2 | Medium | Cloud team | P1 | Not started | -1 | Migrate now |

**CBOM** ([`cbom.json`](examples/cbom.json), built with `--register`). A component takes the worst Mosca verdict of the findings behind it, except algorithms that aren't quantum-vulnerable, which are `Not at risk` whatever their asset says:

| Component | Type | Primitive / protocol | NIST quantum level | Vulnerable? | Finding IDs | X max | Y max | Priority | Owners | Mosca slack | Mosca verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ECDSA | algorithm | pke | 0 | yes | `pqc-6d35c511c7` | 5 | 3 | P2 | Web platform | 2 | Tight |
| ECDSA-SHA256 | algorithm | signature | 0 | yes | `pqc-6d35c511c7` | 5 | 3 | P2 | Web platform | 2 | Tight |
| X25519MLKEM768 | algorithm | kem | 3 | no | `pqc-6d35c511c7` | 5 | 3 | P2 | Web platform |  | Not at risk |
| mlkem768x25519-sha256 | algorithm | kem | 3 | no | `pqc-3a04af0172` | 1 | 0.5 | P3 | Dev tooling |  | Not at risk |
| ssh-ed25519 | algorithm | pke | 0 | yes | `pqc-3a04af0172` | 1 | 0.5 | P3 | Dev tooling | 8.5 | OK |
| SSH | protocol | ssh |  |  | `pqc-3a04af0172` | 1 | 0.5 | P3 | Dev tooling | 8.5 | OK |
| TLS 1.3 | protocol | tls 1.3 |  |  | `pqc-6d35c511c7` | 5 | 3 | P2 | Web platform | 2 | Tight |

## Documentation

The docs follow [Diátaxis](https://diataxis.fr/); start at [docs/README.md](docs/README.md).

- **Tutorial:** [Getting started](docs/tutorials/getting-started.md)
- **How-to:** [Scan a network](docs/how-to/scan-a-network.md) · [Import pqcheck results](docs/how-to/import-pqcheck-results.md) · [Build a CBOM and register](docs/how-to/build-a-cbom-and-register.md) · [Survey hardware and OT](docs/how-to/survey-hardware-and-ot.md) · [Ask your cloud provider](docs/how-to/ask-your-cloud-provider.md)
- **Reference:** [CLI](docs/reference/cli.md) · [Findings format](docs/reference/findings-format.md) · [Algorithm map](docs/reference/algorithm-map.md) · [Network profile](docs/reference/network-profile.md) · [Audit scaffold](docs/reference/audit/README.md) · [Stability](docs/reference/stability.md)
- **Explanation:** [How PQC Discovery works](docs/explanation/how-pqc-discovery-works.md) · [Risk register](docs/explanation/risk-register.md) · [Design plan](docs/explanation/design-plan.md) · [Target surface and OT](docs/explanation/target-surface-and-ot.md) · [Interactive dashboards](https://evandervecht.github.io/post-quantum/)

## Roadmap

Scope per version is in [SPEC.md](SPEC.md).

**Next:** tests for the scan, certscan and codescan passes, and a decision whether `pqcheck probe` replaces our own `scan`.

**Later:** more providers in `cloudscan`.

**Maybe later**, still being thought through:

- **Network profile importers:** fill `nbom:exposure` from scans, and read tunnels and BGP sessions from IaC or device configs. Today the profile is written by hand.
- **An interactive `survey` command:** ask the hardware and OT questions in the terminal and write the rows for you. Today it's a [questionnaire and CSV template](docs/how-to/survey-hardware-and-ot.md) you fill in by hand.

**Not planned.** PQC Discovery is about knowing where the cryptography is, not about breaking or changing it.

- **Attacking or weakening anything:** no exploitation, cracking or downgrade attempts of our own.
- **Generating keys or certificates:** `pqcheck gen` does that; we don't wrap it.
- **Re-implementing pqcheck's probes:** its TLS, SSH and STARTTLS probing is the measurement engine here.

## License

[MIT](LICENSE). pqcheck is a separate project under Apache-2.0 and is built from source on your machine, not redistributed here.
