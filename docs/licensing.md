# SecGate licensing facts

Date: 2026-12-03

Repository: `Stelnyx/SecGate` (`@stelnyx/secgate` 0.3.5)

Scope: factual inventory of the tools SecGate invokes, the licenses published by their upstream projects, the MIT rule pack SecGate ships, and what the npm tarball contains.

Evidence labels: **VERIFIED** means the claim was checked against the named local file, npm dry-run output or primary-source URL; **UNVERIFIED** means it was not established and is not asserted as fact. No secrets, tokens or `.env` contents were used.

## What SecGate invokes

| Tool / ruleset | License | How SecGate invokes it | Bundled in npm tarball? | Verification source (accessed 2026-12-03) | Status |
|---|---|---|---|---|---|
| Opengrep engine | LGPL-2.1 | Separate process, preferred by `sastEngine: "auto"`: `opengrep scan --config=<local rules> --json <target>` (`lib/sast.mjs`) | No | <https://raw.githubusercontent.com/opengrep/opengrep/main/LICENSE> | VERIFIED |
| Semgrep engine (Community Edition) | LGPL-2.1 | Separate process, fallback: `semgrep scan --config=<local rules> --json --metrics=off --disable-version-check <target>` (`lib/sast.mjs`) | No | <https://docs.semgrep.dev/licensing> | VERIFIED |
| SecGate bundled SAST rules | MIT | Shipped in `rules/` and passed to the selected engine as local `--config` directories; 30 YAML rules plus `manifest.json` | **Yes** | [`rules/manifest.json`](../rules/manifest.json); [`PROVENANCE.md`](rules/PROVENANCE.md) | VERIFIED |
| Gitleaks | MIT | Separate process: `gitleaks detect --source <target> --report-format json --report-path <temp> --redact` (`lib/scanners.mjs:312-315`) | No | <https://raw.githubusercontent.com/gitleaks/gitleaks/master/LICENSE> | VERIFIED |
| osv-scanner | Apache-2.0 | Separate process: `osv-scanner --format json -r <target>` (`lib/scanners.mjs:426`) | No | <https://raw.githubusercontent.com/google/osv-scanner/main/LICENSE> | VERIFIED |
| Trivy | Apache-2.0 | Separate processes: `trivy fs ...` (`lib/scanners.mjs:490-499`) and `trivy image ...` (`lib/scanners.mjs:586-592`) | No | <https://raw.githubusercontent.com/aquasecurity/trivy/main/LICENSE> | VERIFIED |
| npm audit (npm CLI 11.19.1) | Artistic-2.0 | Separate process: `npm audit --json` with `cwd: target` (`lib/scanners.mjs:653`) | No — npm ships with Node.js | <https://registry.npmjs.org/npm/11.19.1> | VERIFIED |

## What the npm tarball contains

`npm pack --dry-run --json` reported `entryCount: 48` and `bundled: []` on 2026-12-03. The entries are the root metadata files (`.secgate.config.example.json`, `CHANGELOG.md`, `LICENSE`, `README.md`, `SECURITY.md`, `package.json`, `secgate.js`), ten `lib/*.mjs` files (`baseline`, `confidence`, `config`, `intelligence`, `report`, `sast`, `scanners`, `score`, `utils`, `walk`), and the `rules/` tree: `manifest.json` plus 30 `.yaml` files under `rules/js/security/` and `rules/py/security/`. No scanner binary, third-party rule pack, HTML report or SARIF report is shipped. This matches the `files` allowlist in `package.json`; there is no `.npmignore`. VERIFIED.

## Bundled rules and user responsibility

SecGate's 30 SAST rules are original Stelnyx work, licensed **MIT**, with per-rule `license: MIT` and `author: Stelnyx` metadata and a pack manifest at `rules/manifest.json` (`version: "1.0.0"`). They are passed to Opengrep or Semgrep as local `--config` directories. The implementation refuses `--config=auto`, `p/`, `r/` and remote URL/git configs, so SecGate does not fetch Semgrep-maintained registry rules. See [`rules/PROVENANCE.md`](rules/PROVENANCE.md) and [ADR-0007](adr/0007-own-rules-opengrep.md). VERIFIED.

Rules added by the user through `customSemgrepRules` keep their own licenses and are the user's responsibility. Semgrep-maintained rules in the Semgrep Registry remain under the [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license), which limits them to internal business use; SecGate neither fetches nor redistributes them. The Semgrep Community Edition engine is LGPL-2.1, and Opengrep is LGPL-2.1; both are separate processes installed by the user.

## Dependency licenses

`package-lock.json` and the installed `node_modules/**/package.json` files were inspected on 2026-11-30. The 154 locked packages break down as: 106 MIT, 19 ISC, 13 Apache-2.0, 6 BSD-2-Clause, 5 BlueOak-1.0.0, 4 BSD-3-Clause, 1 Python-2.0. The only production dependency is `@stelnyx/report-theme` 0.1.4 (Apache-2.0); the other 153 are development dependencies. The full per-package table is in [`docs/licensing-dependencies.md`](licensing-dependencies.md). VERIFIED.

Generated HTML reports use the Apache-2.0 `@stelnyx/report-theme` template with inlined CSS and a data-URI favicon; `skipInterFont: true` suppresses Google Fonts links (`lib/report.mjs:486,490,506`; `test/engine.mjs:919-937`). VERIFIED.

This is a technical review, not legal advice.
