# SecGate: local Claude Code rules

`@stelnyx/secgate`, an npm CLI that orchestrates Opengrep or Semgrep, Gitleaks, osv-scanner,
Trivy and npm audit into one report and one exit code, released by tag with npm trusted publishing.
Global rules in `~/.claude/CLAUDE.md` apply; this file holds only what is specific here.

## Commands

- Setup: `npm ci`. Node `>=18` (`engines`); CI, smoke and release run on Node 22.
  The external scanners are separate installs on `PATH` (`brew install gitleaks
  osv-scanner trivy`; Opengrep preferred for SAST, Semgrep as fallback — see
  README); a missing one is reported as `n/a`, not an error. SAST runs the
  bundled MIT rules in `rules/` locally and never fetches registry rules.
- Gate: `npm run check` = `check:deps`, `lint`, `test`, in the release workflow's order.
  `npm test` is 17 `node test/*.mjs` scripts chained with `&&`; `test/smoke.mjs` runs the
  real scanners when installed. `npm test` sets `SECGATE_INTERNAL_TEST=1` for smoke only:
  Trivy fs skips `**/test/fixtures` and Trivy image skips Dockerfiles there (`lib/scanners.mjs`).
- CI also runs `npm run test:coverage` (c8) and a self-scan of the checkout through the
  bundled action with `fail-on: critical,high`.

## Tests and fixtures

- `test/fixtures/` is intentionally vulnerable: `vulnerable-deps` pins `lodash` 4.17.15,
  `malicious-postinstall`, `secret-leak`, `vulnerable-dockerfile`. Never "fix" a fixture;
  a scanner that stops flagging it is the bug. `clean` must stay clean.
- `test/golden-secgate.mjs` has expected counts, score (`22`) and gate status inline;
  `test/schema.mjs` checks each parser against `test/fixtures/schema/*.json`. A change to
  scoring or parsing updates those expectations in the same PR, on purpose.
- A new scanner follows the steps in `ARCHITECTURE.md` ("Adding a scanner").

## Every PR carries

- README and `ARCHITECTURE.md` updated when CLI flags, exit codes, scanners or the JSON,
  SARIF or HTML output change (CONTRIBUTING checklist).
- A bullet under `[Unreleased]` in `CHANGELOG.md`.
- No scan artifacts. A run writes `secgate-v7-report.json`, `<target-dir-name>.html` and,
  with `--format sarif`, `<target-dir-name>.sarif.json` into the target; never committed.
- `docs/adr/` records decisions (no network calls from the report, no hosted Semgrep
  registry rules, own MIT rules with an Opengrep-first engine). Reversing one updates
  its ADR in the same PR.

## Release

- One workflow, `.github/workflows/release.yml`, on a `vX.Y.Z` tag that equals
  `package.json` `version`, on a commit that is an ancestor of `origin/main`. It refuses a
  branch, a version already on npm, or an existing GitHub Release. Never create the
  GitHub Release by hand, never publish from a laptop.
- GitHub environments: `release` (cosign + GitHub Release, required reviewer) and `npm`
  (`publish-npm`, `npm publish --provenance`). npm authenticates by trusted publishing
  (OIDC): no `NPM_TOKEN` or `NODE_AUTH_TOKEN` secret, ever.
- Before tagging: `npm pack --dry-run` includes `CHANGELOG.md`, and `npm ls
  @stelnyx/report-theme` shows a registry version, not a local symlink. `check:deps`
  blocks `file:`, `link:` and `workspace:` specs in `package.json` and the lockfile.

## Risk zones

- `--apply` runs `npm audit fix --ignore-scripts` inside the scanned target (writes its
  lockfile and `node_modules`), gated by `SECGATE_CONFIRM_APPLY=1` or a TTY `y`. Never on a
  repo you do not trust; the default (dry run) is the one to use in CI.
- A target that looks like a multi-project workspace with no root `package.json` exits `2`
  unless `--allow-workspace` is passed.
- `.secgate.config.json` is read from the scanned repo, so a PR can disable scanners;
  only the `--require` flag set in the workflow is out of its reach.
