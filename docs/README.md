# PQC Discovery documentation

These docs follow [Diátaxis](https://diataxis.fr/), which sorts documentation into four types. Pick the one that matches what you need right now.

| | When you want to… | Start here |
|---|---|---|
| **Tutorial** | learn PQC Discovery by using it once, start to finish | [Getting started](tutorials/getting-started.md) |
| **How-to guides** | get a specific job done | [Scan a network](how-to/scan-a-network.md) · [Import pqcheck results](how-to/import-pqcheck-results.md) · [Build a CBOM and register](how-to/build-a-cbom-and-register.md) · [Survey hardware and OT](how-to/survey-hardware-and-ot.md) · [Ask your cloud provider](how-to/ask-your-cloud-provider.md) |
| **Reference** | look up an exact command, field or spec | [CLI](reference/cli.md) · [Findings format](reference/findings-format.md) · [Algorithm map](reference/algorithm-map.md) · [Network profile (NBOM)](reference/network-profile.md) · [Audit scaffold](reference/audit/README.md) · [Stability](reference/stability.md) · [Register template](reference/cryptographic-inventory-register.csv) · [Hardware and OT survey template](reference/hardware-ot-survey.csv) |
| **Explanation** | understand why it works this way | [How PQC Discovery works](explanation/how-pqc-discovery-works.md) · [Risk register](explanation/risk-register.md) · [Design plan](explanation/design-plan.md) · [Target surface and OT](explanation/target-surface-and-ot.md) · [Original session transcript](explanation/chat-transcript.md) |

The interactive dashboards (scenario walkthrough, blast-radius heatmap, engine animation, harvest-now race, linkage graph) are standalone HTML files in [`assets/dashboard/`](../assets/dashboard/), served from the repo's [GitHub Pages site](https://evandervecht.github.io/post-quantum/). They also open straight from disk in a browser.
