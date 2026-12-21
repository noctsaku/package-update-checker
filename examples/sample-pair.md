# Sample pair walkthrough

Both samples ship in the tool itself (`node package-update-checker.mjs demo`,
or the two buttons on the live page). They use a fictional package,
`tiny-utils`, so nothing here is a claim about a real package.

## Clean patch: 1.2.3 → 1.2.4

- `slugify` gains input coercion and trims leading/trailing dashes.
- README gains a sentence.
- Verdict: **SAFE TO REVIEW**, zero flags. The version bump, the README
  edit and the code change are all trust-neutral.

## Poisoned patch: 1.2.3 → 1.2.4

Same innocent-looking version bump, but:

- a new `postinstall` runs `curl … | sh` (critical),
- the publisher changes from the original author to `new-owner-99` (high),
- a new dependency appears in a patch release (high),
- `index.js` gains a long base64 blob that is `eval`'d (high/medium),
- provenance attestation present in the old metadata is gone (high).

Verdict: **DO NOT INSTALL YET**, each flag with its evidence, plus the
cautious-path recipe (cooldown, `--ignore-scripts` first pass, `npm diff`,
lockfile rollback).

## Checking a real update

```bash
# Two extracted directories
node package-update-checker.mjs compare --old ./pkg-1.2.3 --new ./pkg-1.2.4

# Two tarballs (listed/read in memory, never extracted or executed)
node package-update-checker.mjs compare --old pkg-1.2.3.tgz --new pkg-1.2.4.tgz

# With registry metadata you saved yourself (enables publisher + provenance checks)
npm view tiny-utils@1.2.3 --json > old-meta.json
npm view tiny-utils@1.2.4 --json > new-meta.json
node package-update-checker.mjs compare --old old.tgz --new new.tgz \
  --old-meta old-meta.json --new-meta new-meta.json --fail-on review
```
