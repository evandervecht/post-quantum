## Summary

<!-- The smallest visual that makes the change clear: a before/after table, a code block, a list. -->

## Evidence

<!-- Before and after: what ran and its result. -->

- [ ] `python3 -m py_compile src/pqc_discover.py` and `python3 -m unittest discover -s src` pass
- [ ] A bug fix has a test that failed before the fix
- [ ] Ran against a target I'm authorized to scan, or said here why not

## Merge Danger

**Door:** two-way <!-- one-way: hard to undo (a renamed findings field, a changed CBOM property) -->
**Blast Radius:** small <!-- small / medium / large, and what it touches -->

- [ ] Stability promise kept (docs/reference/stability.md): CLI, `findings.json`, CBOM properties, register columns
- [ ] Docs and SPEC.md updated where the change shows

## Issues

<!-- Open issues this touches (gh issue list --state open), or "none". -->
