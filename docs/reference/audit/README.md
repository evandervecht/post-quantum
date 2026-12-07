# Audit & attestation layer (scaffold)

A mapping-agnostic skeleton for the auditor's side. It expresses, in CycloneDX terms, the chain:

```
evidence  →  claim  →  attestation  →  requirement (control)  →  obligation (law)
```

Your own control mapping is the one piece left as a **TODO** — it plugs into `definitions.standards`
in `attestation.cdxa.json`. Everything else (the evidence, the claims, the process workflows that
produce the evidence) is scaffolded so you can wire your mapping in later without reshaping anything.

## Files

- `attestation.cdxa.json` — a CycloneDX Declarations (CDXA) skeleton: assessors, targets, claims,
  evidence, and attestations that map claims to control requirements. The requirements are stubs
  (`TODO-CTRL-*`) — replace them with entries from your mapped framework.
- `formulation.json` — a CycloneDX Formulation skeleton: the change / incident / migration-runbook
  workflows that *produce* the evidence the attestations cite.

## How an auditor uses it

1. **Requirements** come from your control framework (the "comes later" step). Each control that PQC
   touches gets a `requirement` bom-ref in `definitions.standards`.
2. **Evidence** is machine output you already generate: the CBOM, the register, scan results, a
   recorded crypto-agility drill. Each is an `evidence` entry with a link and a date.
3. **Claims** assert a control is met ("a current CBOM is maintained") and cite their evidence.
4. **Attestations** map each requirement to its claims with a conformance score and the assessor.
5. **Signature / affirmation** makes it a signed, verifiable package.

## Why this shape

- It is CycloneDX, so it signs, versions and travels with the SBOM/CBOM rather than living in a
  separate GRC silo.
- Evidence is **generated**, not asserted: the discovery skill, the register and the runbook runs
  are the evidence, so the attestation stays honest and re-verifiable each build.
- The control mapping is the only org-specific part. Because it is isolated in `definitions`, the
  same evidence and claims can be re-pointed at NIS2, DORA, CNSA 2.0 or an internal control set
  without touching the rest — map a control once, satisfy many obligations.

## What stays manual

Conformance scores, rationale, the assessor's judgement and the signature are human/auditor inputs.
The scaffold holds their shape; it does not fabricate an assessment.
