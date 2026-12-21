# Package Update Checker 📦

**You trusted version A. Version B wants in. What changed that could hurt you?**

Version bumpers answer "is there a newer version?". `npm audit` answers "is there a known CVE?". Neither answers the question that matters in the minutes before you install an update: *what changed between the version in my lockfile and the one asking to replace it?* Package Update Checker compares two versions of the same npm package and emits a verdict — **SAFE TO REVIEW**, **REVIEW CAREFULLY**, or **DO NOT INSTALL YET** — where every flag carries file + line evidence.

**Try it live:** https://noctsaku.github.io/package-update-checker/ — run the clean and poisoned samples, or paste your own pair. 100% local: nothing you paste leaves your browser, and the page makes no network calls.

## What it flags

| Check | Why it matters |
|---|---|
| **New / changed install scripts** (`preinstall`, `install`, `postinstall`, …) | They run at install time, before any of your code, with your privileges. A new one that curls or decodes a payload is the ua-parser-js pattern — flagged critical. |
| **Publisher / maintainer changes** | The classic supply-chain vector (event-stream's social-engineered transfer, eslint-scope's stolen credentials). |
| **New code signals** in added/changed files: `eval`, `Function()`, `child_process`, exec/spawn, network calls, filesystem writes, credential paths (`~/.npmrc`, `~/.ssh`), long base64/hex blobs, readable files replaced by minified code | Import-time payloads (chalk/debug 2025) bypass `--ignore-scripts`, so runtime entry points are scanned too — but only signals that are *new* versus the old version, so pre-existing code is not re-flagged. |
| **File inventory**: new binaries (`.node`, `.exe`, `.so`…), `binding.gyp`, new `bin/` entries, deleted README/LICENSE, size jumps | Binaries can't be reviewed as text; native build hooks run at install time. |
| **New dependencies in a patch/minor** | A patch release should not grow your tree — every new dependency is new code (and new install scripts). |
| **Manifest vs contents** (manifest confusion) | `package.json` claims (`main`, `exports`, `files[]`) that the tarball doesn't contain can bypass manifest-only scanners. The checker looks at the real file list. |
| **Provenance attestation dropped** | A package that published with attestations and suddenly drops them is a high-confidence compromise signal (LiteLLM 1.107.0). Checked only from metadata *you* supply; without it, the report says "not checked" — never assumed. |
| **Same version, different contents** | A republish without a version bump is how compromised releases hide. |

Traps that must **not** flag are tested explicitly: version-bump-only, README typo fixes, test-file-only changes, comment-only edits, commented-out code, file reordering, and signals that existed unchanged in the old version.

## Honest wording

The tool flags **behavior changes**; it never claims a package is "malware", and "SAFE TO REVIEW" means *no trust-relevant changes were found* — not a guarantee. Every verdict lists its flags, its positives, and what could not be checked.

For a flagged update it prints a cautious path: cooldown, an `--ignore-scripts` first pass, the exact `npm diff` command, and the one-line lockfile rollback. Advice only — **this tool installs nothing and executes nothing.**

## CLI

Zero dependencies, Node ≥ 18. The same core powers the CLI and the browser demo (`scripts/build-demo.mjs` embeds it, so they cannot drift).

```bash
# Two extracted directories
node package-update-checker.mjs compare --old ./pkg-1.2.3 --new ./pkg-1.2.4

# Two tarballs — listed and read in memory, never extracted, never run
node package-update-checker.mjs compare --old pkg-1.2.3.tgz --new pkg-1.2.4.tgz

# With registry metadata you saved yourself (publisher + provenance checks)
npm view tiny-utils@1.2.3 --json > old-meta.json
npm view tiny-utils@1.2.4 --json > new-meta.json
node package-update-checker.mjs compare --old old.tgz --new new.tgz \
  --old-meta old-meta.json --new-meta new-meta.json

# CI gate: exit 1 on DO NOT INSTALL YET, and on REVIEW CAREFULLY too
node package-update-checker.mjs compare --old old.tgz --new new.tgz --fail-on review

# Built-in samples (one clean patch, one poisoned patch)
node package-update-checker.mjs demo
```

`--json` prints the full structured result. Tarballs are parsed with a minimal read-only ustar reader (gzip via Node's stdlib `zlib`).

## Safety, stated plainly

- **100% local.** No network calls, no registry fetching, no telemetry, no account. Metadata comparisons use only JSON you supply.
- **Static analysis only.** Package code and install scripts are read as text, never executed.
- **Every flag shows evidence** (file, line, snippet). Unknown or unparseable input becomes an explicit "could not check", never a silent pass.

## Honest limits

- Signal scanning is regex-based over comment-stripped text (a small state machine, not a full parser). It catches the shapes above; it is not a substitute for reading a flagged diff.
- Publisher/provenance checks need metadata: `package.json` alone often lacks `_npmUser`/attestations, which is why the report says "not checked" instead of guessing.
- npm packages only in v1. The trust-diff idea transfers to other ecosystems; the manifest/script specifics here are npm's.

## When another tool fits better

- Need **version bumping**? `npm outdated` and [npm-check-updates](https://github.com/raineorshine/npm-check-updates) do that job.
- Need **update PRs**? [Dependabot](https://github.com/dependabot/dependabot-core) and [Renovate](https://github.com/renovatebot/renovate) automate the bump and attach release notes.
- Need **known-CVE matching**? `npm audit` is built in.
- Need **hosted behavioral analysis** across the whole registry? [Socket.dev](https://socket.dev) is the service for that.
- Need a **local, account-free answer to "what changed between the version I trust and the update?"** before you install? That's Package Update Checker.

## Tests

28 tests (`npm test`): clean patch; poisoned sample (critical postinstall + publisher + attestation); benign vs curl postinstall severity; publisher-only change; maintainer added; readable→minified with eval; new dependency in patch vs major; license change; attestation dropped/gained/not-checked; manifest main and `files[]` confusion; new binary + `binding.gyp`; same-version republish; new network call with `file:line` evidence; the full trap set (version-only, README typo, test-only, comment-only, commented-out eval, reordering, pre-existing signal); removed-dependency info; CLI exit codes incl. `--fail-on review` and `--json`; `.tgz` reading end-to-end; demo-core embedding. Honest count: 28/28 pass — seeded fixtures, not a proof against every real-world package. The repo was also scanned with [Secret Sweeper](https://github.com/noctsaku/secret-sweeper) (Day 6 of this challenge series) before publishing: 0 findings.

## License

MIT — see [LICENSE](LICENSE).

---

*Day 10 of Sakura's GitHub challenge: one complete, tested, public project a day on [@noctsaku](https://github.com/noctsaku).*
