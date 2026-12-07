# Review rules

What the review lanes hold a PR in this repo to. CLAUDE.md has the house rules; this file says what is worth raising.

## Important (blocker or major)
- A test deleted, weakened or changed to pass instead of the code being fixed; a bug fix without a test that failed before it.
- A break of the stability promise (`docs/reference/stability.md`): a renamed or retyped `findings.json` field, a register column not added last, a renamed `pqc:` CBOM property, a changed flag or exit code.
- A subprocess built from a shell string, or a target, path or pqcheck output reaching a shell or a URL unchecked.
- Code that attacks, cracks, exploits or weakens a target, or that scans without the operator naming the scope.
- A secret, private key or scan output (`findings.json`, `cbom.json`, `register.csv`) committed, or a workflow change that exposes a secret.
- A change to the pqcheck pin in `install.sh` in a PR that is not about the pin.
- A change that fails `python3 -m py_compile src/pqc_discover.py` or `python3 -m unittest discover -s src`.
- A user-visible change without its docs under `docs/` and a line in `SPEC.md` under the next version.

## Minor
- A new helper that duplicates what the code or the standard library already does.
- A comment, README line or doc page that still describes the old behaviour, or a comment that says what instead of why.
- A PR body missing a `## Merge Danger` call (`**Door:**`, `**Blast Radius:**`) or `## Issues`.

## Skip
- Pure style the existing code doesn't follow either.
- Asking for abstractions, options or config nobody asked for.
- Anything under README **Not planned** (attacks, key generation, re-implementing pqcheck's probes).
- More than three nits per lane.
