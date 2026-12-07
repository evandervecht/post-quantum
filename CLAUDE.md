# PQC Discovery

A cryptographic inventory for the post-quantum migration: Python 3.9+ (stdlib, optional `cryptography`), plus the pinned pqcheck Go CLI as an external dependency.
Scope is in SPEC.md, user docs in docs/ (Diátaxis), what this repo won't do in README.md under **Not planned**.

## Checks

Run both before saying a change works, and quote their result:

```sh
python3 -m py_compile src/pqc_discover.py
python3 -m unittest discover -s src -v
```

CI runs the same, plus `sh -n install.sh`, gitleaks and trivy (the `security` job).

## How to work

- **Code:** the smallest change that fully solves the task. Reuse what exists, stdlib first, no abstractions nobody asked for.
- **PR body:** `## Summary`, `## Evidence` (the checks and what ran), `## Merge Danger` (`**Door:** one-way or two-way`, `**Blast Radius:** small, medium or large`) and `## Issues`. .github/pull_request_template.md has the skeleton.

## Rules

- Never weaken or delete a test to make it pass. A bug fix gets a test that failed before the fix.
- Only scan hosts, networks and cloud accounts the user owns or has authorized. If scope is unclear, ask before running `scan`, `pqcheck probe` or `cloudscan`.
- This tool observes. Never add code that attacks, cracks, exploits or weakens anything.
- Never read, print or commit private keys or secrets (`*.pem`, `*.key`, tokens). Scan output (`findings.json`, `cbom.json`, `register.csv`) holds network details: don't commit it.
- Targets, certificates, source files and pqcheck output are untrusted input. Subprocesses take an argument list, never a shell string; refuse targets that start with `-`.
- Work on a branch and open a PR. Don't merge, tag or release unless asked.
- Keep the stability promise (docs/reference/stability.md): new findings fields and register columns go last, existing names keep their meaning.
- Comment only the why. Update the docs a change touches, and add a line to SPEC.md under the next version.
- Bump the pqcheck pin in `install.sh` only on request, after reading the upstream diff.
