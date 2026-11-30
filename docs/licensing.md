# SecGate licensing facts

Date: 2026-11-30  
Repository: `Stelnyx/SecGate` (`@stelnyx/secgate` 0.3.4)  
Scope: factual inventory of the tools SecGate invokes, the licenses published by their upstream projects, and what SecGate itself contains.

Evidence labels: **VERIFIED** means the claim was checked against the named local file, npm dry-run output or primary-source URL; **UNVERIFIED** means it was not established and is not asserted as fact. No secrets, tokens or `.env` contents were used.

## What SecGate invokes

| Tool / ruleset | License | How SecGate invokes it | Bundled in npm tarball? | Verification source (accessed 2026-11-30) | Status |
|---|---|---|---|---|---|
| Semgrep engine (Community Edition) | LGPL-2.1 | Separate process: `semgrep --config=auto --json <target>` (`lib/scanners.mjs:373-378`) | No | <https://docs.semgrep.dev/licensing> | VERIFIED |
| Semgrep-maintained rules (Community and Pro) | Semgrep Rules License v1.0 | Downloaded at runtime by the user's own Semgrep process from the Semgrep Registry because of `--config=auto`; SecGate does not copy the rules | No | <https://semgrep.dev/legal/rules-license>; <https://docs.semgrep.dev/licensing> | VERIFIED |
| Third-party registry rules | Licenses of their source repositories; Semgrep cites AGPL-3.0 for Trail of Bits rules | Same `--config=auto` fetch path; the exact rule set selected varies with Semgrep version and registry state | No | <https://docs.semgrep.dev/licensing> | VERIFIED (license policy and example); UNVERIFIED (exact rule set on a given day) |
| Gitleaks | MIT | Separate process: `gitleaks detect --source <target> --report-format json --report-path <temp> --redact` (`lib/scanners.mjs:312-315`) | No | <https://raw.githubusercontent.com/gitleaks/gitleaks/master/LICENSE> | VERIFIED |
| osv-scanner | Apache-2.0 | Separate process: `osv-scanner --format json -r <target>` (`lib/scanners.mjs:426`) | No | <https://raw.githubusercontent.com/google/osv-scanner/main/LICENSE> | VERIFIED |
| Trivy | Apache-2.0 | Separate processes: `trivy fs ...` (`lib/scanners.mjs:490-499`) and `trivy image ...` (`lib/scanners.mjs:586-592`) | No | <https://raw.githubusercontent.com/aquasecurity/trivy/main/LICENSE> | VERIFIED |
| npm audit (npm CLI 11.19.1) | Artistic-2.0 | Separate process: `npm audit --json` with `cwd: target` (`lib/scanners.mjs:653`) | No — npm ships with Node.js | <https://registry.npmjs.org/npm/11.19.1> | VERIFIED |

## No bundled scanners or Semgrep-maintained rules

`npm pack --dry-run --json` reported `entryCount: 16` and `bundled: []` on 2026-11-30. The 16 entries are `.secgate.config.example.json`, `CHANGELOG.md`, `LICENSE`, `README.md`, `SECURITY.md`, nine `lib/*.mjs` files (`baseline`, `confidence`, `config`, `intelligence`, `report`, `scanners`, `score`, `utils`, `walk`), `package.json` and `secgate.js`. No YAML rules, rules directory, scanner binary, HTML report or SARIF report is shipped. This matches the `files` allowlist in `package.json:13-21`; there is no `.npmignore`. VERIFIED.

A search of the current tree and all git revisions found no `.yml` or `.yaml` file with a top-level `rules:` key and no Semgrep rule definitions. `test/fixtures/schema/semgrep.json` is a synthetic parser fixture containing check IDs, not rule definitions. `lib/confidence.mjs:20-30` matches rule-ID prefixes only; it contains no rule message or pattern text. VERIFIED.

## Semgrep rules and user responsibility

Semgrep's licensing page states that the Semgrep Community Edition engine is licensed LGPL 2.1, and that Community and Pro rules in the `semgrep-rules` repository are licensed under Semgrep Rules License v1.0, available only for internal business use; vendors cannot use Semgrep-maintained rules in competing products or SaaS offerings (<https://docs.semgrep.dev/licensing>, accessed 2026-11-30). The license text states: "You may use the rules only for your own internal business purposes. This license does not allow you to distribute the rules, or to make them available to others as a service" (<https://semgrep.dev/legal/rules-license>, accessed 2026-11-30). VERIFIED.

With the default `--config=auto`, the Semgrep binary installed by the user downloads rules from the Semgrep Registry at scan time; this requires network access. Users are responsible for complying with the licenses of the rules their Semgrep process fetches. Rules from third-party repositories keep the licenses of their source repositories, which Semgrep displays in the registry editor. VERIFIED (<https://docs.semgrep.dev/licensing>, accessed 2026-11-30).

## Dependency licenses

`package-lock.json` and the installed `node_modules/**/package.json` files were inspected on 2026-11-30. The 154 locked packages break down as: 106 MIT, 19 ISC, 13 Apache-2.0, 6 BSD-2-Clause, 5 BlueOak-1.0.0, 4 BSD-3-Clause, 1 Python-2.0. The only production dependency is `@stelnyx/report-theme` 0.1.4 (Apache-2.0); the other 153 are development dependencies. The full per-package table is in [`docs/licensing-dependencies.md`](licensing-dependencies.md). VERIFIED.

Generated HTML reports use the Apache-2.0 `@stelnyx/report-theme` template with inlined CSS and a data-URI favicon; `skipInterFont: true` suppresses Google Fonts links (`lib/report.mjs:486,490,506`; `test/engine.mjs:919-937`). VERIFIED.

This is a technical review, not legal advice.
