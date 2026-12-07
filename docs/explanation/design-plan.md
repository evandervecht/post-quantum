# Post-Quantum Crypto: AI Threat Design, Risk Register & Defense Plan

**This is a living document.** The authoritative, always-current version is the Claude doc:
https://claude.ai/artifact/AnHjkpUevp1xZoaYLhRCp1

Open it to read, edit inline, comment, or export to PDF / Word / Markdown from the doc's own
menu. This file is a pointer rather than a frozen copy, because the doc is edited interactively
and a static export goes stale quickly.

## Sections in the live doc

- Purpose & scope
- The engine: System 1 + System 2 (diagram)
- Angles commonly missed
- Threat timeline (diagram)
- Cryptographic inventory (Mosca's inequality)
- Full target surface (incl. hardware)
- Cloud & VPS, with ready-to-send provider questions
- Layering the inventory: SBOM, CBOM, OBOM, NBOM, HBOM, MBOM, SaaSBOM
- Linking it to frameworks, regulation and law (control framework as the hub)
- Risk register — 13 compound risks (risk / compound effect / solve now / fallback / self-fix). A rebuilt, readable version is in [risk-register.md](risk-register.md); the original is in the live doc.
- Real-world scenarios & disaster recovery, incl. worst case (assume breach + harvest),
  limiting the blast radius, and supply-chain depth (vendor & dependency budgets)
- Test & validation plan
- Best practices
- Standards & references
- Crypto-agility runbook

## Companion files in this bundle

- `../reference/network-profile.md` + `../reference/network-profile.schema.json` — the NBOM (Network BOM), now a small profile of the CBOM, and its JSON Schema
- `../how-to/ask-your-cloud-provider.md` — support-ticket templates (AWS, Azure, OVHcloud, netcup, STACKIT)
- `../reference/cryptographic-inventory-register.csv` — the fill-in CBOM register
- `../../assets/dashboard/` — workflows, blast-radius heatmap, engine animation, real-world race, linkage graph
- `../../src/pqc_discover.py` — the runnable discovery tool (scan / certscan / codescan / cloudscan)

## Live companion artifacts

- Register (sheet): https://claude.ai/artifact/Wz13uGY8S3WxPKPEXmV1Z5
- NBOM spec (doc): https://claude.ai/artifact/9s8dvRLzdP4JqEtc219TW7
- Workflows: https://claude.ai/artifact/BiRtJ6yPsXBUgKGDDQhSXp
- Blast-radius heatmap: https://claude.ai/artifact/5zWafsyhM4JMe13fr4FwbL
- Engine animation (RSA-2048): https://claude.ai/artifact/HXRPLzpanngEH4eb2LrYNv
- Real-world race: https://claude.ai/artifact/USNAZc6prDQ8zU6kBbGyXV
- Linkage graph: https://claude.ai/artifact/FXsxTLhfQZHWeDX4VGFWTK
