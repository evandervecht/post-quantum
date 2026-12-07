# Post-Quantum Crypto bundle

Everything from the PQC session, in one place. Created 2026-12-04.

## Contents

```
pqc-bundle/
├── README.md                       this file
├── chat-transcript.md              condensed record of the whole conversation
├── docs/
│   ├── design-plan.md              the full design doc (AI threat engine, risk register,
│   │                               scenarios + DR, worst case, blast radius, tests, refs)
│   │                               — the two diagrams show as text placeholders; the live
│   │                               editable version is in Claude artifacts
│   ├── cryptographic-inventory-register.csv   the fill-in CBOM register (Tier, Hardware-rooted?, Provider)
│   ├── provider-pqc-questions.md   ready-to-send support tickets (AWS, Azure, OVHcloud, netcup, STACKIT)
│   └── nbom-spec-proposal.md       draft NBOM (Network BOM) spec as a CycloneDX extension
├── dashboard/
│   ├── pqc-workflows.html          interactive walkthrough — pick a scenario, step through it
│   ├── pqc-blast-radius-heatmap.html  interactive risk matrix — add vendors/deps, see the score
│   ├── pqc-engine-animation.html   RSA-2048 worked example through the System 1 + System 2 loop
│   └── pqc-realworld-race.html     animated harvest-now race against Q-day (Mosca)
└── pqc-discovery/                  the discovery skill (runnable; scan / certscan / codescan / cloudscan)
    ├── SKILL.md
    ├── scripts/pqc_discover.py     scan / certscan / codescan -> cbom / register
    └── references/algorithm-map.md classification table + NIST/NSA references
```

## Using the discovery skill

Runs locally on an **authorized** network (not a cloud session — it needs to reach the LAN /
files). Needs Python 3.9+ and, for certificate details, `pip install cryptography`.

```
cd pqc-discovery/scripts
python3 pqc_discover.py scan     --targets 10.0.0.0/24,host.internal --out findings.json
python3 pqc_discover.py certscan --paths /etc/ssl/certs,/opt/app/certs --out findings.json --merge
python3 pqc_discover.py codescan --paths /srv/repo                     --out findings.json --merge
python3 pqc_discover.py cloudscan --provider aws                       --out findings.json --merge
python3 pqc_discover.py pqcheck probe --targets example.com,ssh://host --out findings.json --merge   # needs scripts/install_pqcheck.sh
python3 pqc_discover.py cbom     --in findings.json --out cbom.json
python3 pqc_discover.py register --in findings.json --out register.csv
```

`register.csv` has the same columns as the register in `docs/`, so the output drops straight in.

**Authorization:** only scan networks you own or are explicitly authorized to test. The tool is
observation-only (it never attacks or weakens anything), but active scanning still trips IDS/EDR.

## The short version of the plan

- Harvest-now-decrypt-later means long-lived secrets are already at risk; migrate those first.
- No proof of safety exists; use hybrid (classical + PQC), stay algorithm-agile, diversify math.
- Inventory first (CBOM) — you can't migrate what you can't see. That's what the skill is for.
- Under assume-breach + harvest, confidentiality loss is unrecoverable; shrink blast radius
  (fewer vendors, fewer dependencies, segment, short-lived secrets, protect trust roots first).

## External dependency: pqcheck

`pqc_discover.py pqcheck ...` shells out to [jverhoeks/postquantum](https://github.com/jverhoeks/postquantum)
(Apache-2.0, Go 1.27+), pinned by commit in `pqc-discovery/scripts/install_pqcheck.sh`. It cannot be
imported as a library (all packages are `internal/`), so it is used as a CLI with `--json`. The
binary goes to `pqc-discovery/bin/` and is not part of the zip.
