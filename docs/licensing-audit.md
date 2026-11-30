# SecGate third-party licensing audit

Date: 2026-11-30  
Repo: `Stelnyx/SecGate` (`@stelnyx/secgate` 0.3.4)  
Scope: read-only review of Semgrep rule provenance, Node dependencies, external scanner acquisition, report assets and planned tiers; documentation changes only.

Evidence labels used below: **VERIFIED** means I checked the named file/line, git object, npm dry-run output or primary-source URL. **UNVERIFIED** means I did not establish the claim; it is not a fact. No secrets, tokens or `.env` contents were read into this report.

## Summary: top 5 findings

1. **HIGH** — Default Semgrep invocation is `--config=auto` (`lib/scanners.mjs:373`), which fetches Semgrep-maintained registry rules under a license limited to internal business use; that license is incompatible with running scans for paying customers as a hosted service. VERIFIED (`lib/scanners.mjs:373`; <https://docs.semgrep.dev/licensing>; <https://semgrep.dev/legal/rules-license>, fetched 2026-11-30).
2. **MEDIUM** — A local, git-ignored SARIF artifact (`SecGate.sarif.json`) contains verbatim `message` text from four Semgrep-maintained rules; it is neither committed nor in the npm tarball, but it could be uploaded as a CI artifact. VERIFIED (local file lines 15/26/36/46; upstream rule YAML URLs below; `.gitignore:2`; `npm pack --dry-run --json`).
3. **MEDIUM** — The CI install action installs Semgrep from PyPI and Trivy from an apt repo with no version pin, so the rule engine/trivy license posture and behavior can drift; Gitleaks and osv-scanner are pinned. VERIFIED (`.github/actions/install-scanners/action.yml:11-22`).
4. **LOW** — The generated HTML report has no external assets, but it imports the Apache-2.0 `@stelnyx/report-theme` dependency and embeds its CSS/favicon; "zero external assets" is accurate, "zero third-party code" would not be. VERIFIED (`lib/report.mjs:4-12,486,490,506`; `node_modules/@stelnyx/report-theme/package.json`; `test/engine.mjs:919-937`).
5. **LOW** — No GPL/AGPL/LGPL/SSPL/BUSL/CC-BY-NC/UNLICENSED/unknown licenses were found in SecGate's 154 locked Node packages; sibling repos do contain an LGPL-3.0 native dependency (`@img/sharp-libvips-darwin-arm64`). VERIFIED (`package-lock.json`, `node_modules/*/package.json`; sibling inventories below).

Additional finding counted below: **LOW** — the ignored local `SecGate.html` still contains Google Fonts links even though current generated reports do not; it is not committed or shipped. VERIFIED (`SecGate.html:11-13`; `test/engine.mjs:933-937`; `.gitignore:3`).

Totals: **1 HIGH, 2 MEDIUM, 3 LOW**.

## Semgrep rule provenance

### Answer to the main question

**NO — Semgrep-maintained rules are not vendored in this repository and do not ship in the npm tarball.** VERIFIED.

- Exact default command: `["--config=auto", "--json", target]` at `lib/scanners.mjs:373`; the optional user-supplied `customSemgrepRules` path is prepended as another `--config=` at `lib/scanners.mjs:374-376`. No `p/...` registry pack, no `auto` plus a local rules directory, and no bundled rule path is passed by default. VERIFIED.
- Defaults: `scanners.semgrep: true` (`lib/config.mjs:6`), `customSemgrepRules: null` (`lib/config.mjs:11`); config paths are constrained to stay inside the target (`lib/config.mjs:70-75`). The repo's own `.secgate.config.json` sets only `excludePaths`; the example config sets `customSemgrepRules` to `null` and says the registry is always used (`.secgate.config.example.json:39-40`). VERIFIED.
- Network/metrics: `--config=auto` requires network access to fetch rules, and SecGate passes no `--metrics=off` flag anywhere (grep for `metrics` found only README/ADR prose, not scanner arguments). The README already discloses both facts: `README.md:24,102,114,118,124`. **No contradiction with the README claim was found** — the README says SecGate's own code makes no network calls, not that Semgrep is offline. VERIFIED.
- Repo/history rule search: no current or historical `.yml`/`.yaml` file with a top-level `rules:` key, no `metadata.license` rule header, no `semgrep-rules` directory and no copied Semgrep/r2c/Trail of Bits rule file. `git log --all --diff-filter=A --name-only` and `git grep -n '^rules:' <every revision> -- '*.yml' '*.yaml'` returned no rule files. VERIFIED.
- npm tarball: `npm pack --dry-run --json` returned `entryCount: 16`, `bundled: []`, and exactly these files: `.secgate.config.example.json`, `CHANGELOG.md`, `LICENSE`, `README.md`, `SECURITY.md`, nine `lib/*.mjs` files (`baseline`, `confidence`, `config`, `intelligence`, `report`, `scanners`, `score`, `utils`, `walk`), `package.json` and `secgate.js`. No YAML, rules directory, scanner binary, HTML report or SARIF artifact. This matches the `files` allowlist at `package.json:13-21`; there is no `.npmignore`. VERIFIED.

### Rule/article inventory

| Path or artifact | Apparent origin | License stated in metadata | In npm tarball? | Commit added | Status |
|---|---|---|---|---|---|
| No rule file in tree or git history | n/a | n/a | n/a | n/a | VERIFIED (searches described above) |
| `test/fixtures/schema/semgrep.json` | Synthetic parser fixture with `results[].check_id` values, not rule definitions | None; no `rules:` key | No | `04806b4` | VERIFIED |
| Local ignored `SecGate.sarif.json` (not tracked) | Output of a real Semgrep run; `tool.driver.rules[].shortDescription.text` matches rule `message` text from `semgrep/semgrep-rules` | No notices in the artifact; upstream rules are under Semgrep Rules License v1.0 | No | None — git-ignored (`.gitignore:2`), created locally 2026-11-12 | VERIFIED |
| `docs/adr/0006-no-hosted-semgrep-registry-rules.md` | SecGate decision record, not a rule | n/a | No (not in `files`) | `018e2f1` | VERIFIED |

The four SARIF rule-message fragments matched upstream rule YAML on 2026-11-30:

| SARIF rule ID prefix | Upstream `semgrep/semgrep-rules` path (develop) | Text match | Status |
|---|---|---|---|
| `html.security.audit.missing-integrity` | `html/security/audit/missing-integrity.yaml` | `message` text matches `SecGate.sarif.json:36` | VERIFIED (<https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/html/security/audit/missing-integrity.yaml>) |
| `javascript.lang.security.audit.path-traversal.path-join-resolve-traversal` | `javascript/lang/security/audit/path-traversal/path-join-resolve-traversal.yaml` | `message` text matches `SecGate.sarif.json:46` | VERIFIED (<https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/javascript/lang/security/audit/path-traversal/path-join-resolve-traversal.yaml>) |
| `yaml.github-actions.security.github-actions-mutable-action-tag` | `yaml/github-actions/security/github-actions-mutable-action-tag.yaml` | `message` text matches `SecGate.sarif.json:16` | VERIFIED (<https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/yaml/github-actions/security/github-actions-mutable-action-tag.yaml>) |
| `yaml.github-actions.security.gha-curl-pipe-shell` | `yaml/github-actions/security/gha-curl-pipe-shell.yaml` | `message` text matches `SecGate.sarif.json:26` | VERIFIED (<https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/yaml/github-actions/security/gha-curl-pipe-shell.yaml>) |

Semgrep's licensing page says all Community and Pro rules in `semgrep/semgrep-rules` are under Semgrep Rules License v1.0, available only for internal business use, and that vendors cannot use Semgrep-maintained rules in competing products or SaaS offerings (fetched 2026-11-30, <https://docs.semgrep.dev/licensing>). The license text says: "You may use the rules only for your own internal business purposes. This license does not allow you to distribute the rules, or to make them available to others as a service", and "If you copy any of the rules, you must also include the notices of the licensor in that copy" (<https://semgrep.dev/legal/rules-license>, fetched 2026-11-30). VERIFIED.

### Demotion logic

`lib/confidence.mjs:20-30` contains two regexes matching only rule-ID prefixes (`^html\.security\.audit\.missing-integrity`, `^javascript\.lang\.security\.audit\.path-traversal\.path-join-resolve-traversal`); `lib/confidence.mjs:79-82` uses them to classify findings as informational. No rule `message`, pattern, metadata or other rule text is copied into the demotion logic. VERIFIED. Inline `// secgate:ignore <rule-id>` comments in source files also contain IDs only. VERIFIED.

## Dependency license table (Part B step 1)

Method: `npm ls --all --json` was run; its output carries versions but no license fields. Because `license-checker` is not installed locally, the equivalent offline inventory was produced by reading `package-lock.json` (`version`, `dev`) and each installed `node_modules/**/package.json` `license` field. Direct dependencies are declared at `package.json:74-82`. All 154 rows below are **VERIFIED** from those local files on 2026-11-30. Flag rule: GPL, AGPL, LGPL, SSPL, BUSL, CC-BY-NC, UNLICENSED or unknown. **No row is flagged.** `Python-2.0`, `BlueOak-1.0.0`, `ISC`, `Apache-2.0`, `BSD-*` and `MIT` are not in the flag set.

| Package | Version | Scope | License | Status |
|---|---|---|---|---|
| @bcoe/v8-coverage | 1.0.2 | dev | MIT | VERIFIED |
| @eslint-community/eslint-utils | 4.9.1 | dev | MIT | VERIFIED |
| @eslint-community/regexpp | 4.12.2 | dev | MIT | VERIFIED |
| @eslint/config-array | 0.21.2 | dev | Apache-2.0 | VERIFIED |
| @eslint/config-helpers | 0.4.2 | dev | Apache-2.0 | VERIFIED |
| @eslint/core | 0.17.0 | dev | Apache-2.0 | VERIFIED |
| @eslint/eslintrc | 3.3.5 | dev | MIT | VERIFIED |
| @eslint/js | 9.39.4 | dev | MIT | VERIFIED |
| @eslint/object-schema | 2.1.7 | dev | Apache-2.0 | VERIFIED |
| @eslint/plugin-kit | 0.4.1 | dev | Apache-2.0 | VERIFIED |
| @humanfs/core | 0.19.2 | dev | Apache-2.0 | VERIFIED |
| @humanfs/node | 0.16.8 | dev | Apache-2.0 | VERIFIED |
| @humanfs/types | 0.15.0 | dev | Apache-2.0 | VERIFIED |
| @humanwhocodes/module-importer | 1.0.1 | dev | Apache-2.0 | VERIFIED |
| @humanwhocodes/retry | 0.4.3 | dev | Apache-2.0 | VERIFIED |
| @isaacs/cliui | 8.0.2 | dev | ISC | VERIFIED |
| @istanbuljs/schema | 0.1.6 | dev | MIT | VERIFIED |
| @jridgewell/resolve-uri | 3.1.2 | dev | MIT | VERIFIED |
| @jridgewell/sourcemap-codec | 1.5.5 | dev | MIT | VERIFIED |
| @jridgewell/trace-mapping | 0.3.31 | dev | MIT | VERIFIED |
| @pkgjs/parseargs | 0.11.0 | dev | MIT | VERIFIED |
| @stelnyx/report-theme | 0.1.4 | prod | Apache-2.0 | VERIFIED |
| @types/estree | 1.0.9 | dev | MIT | VERIFIED |
| @types/istanbul-lib-coverage | 2.0.6 | dev | MIT | VERIFIED |
| @types/json-schema | 7.0.15 | dev | MIT | VERIFIED |
| acorn | 8.17.0 | dev | MIT | VERIFIED |
| acorn-jsx | 5.3.2 | dev | MIT | VERIFIED |
| ajv | 6.15.0 | dev | MIT | VERIFIED |
| ansi-regex | 6.2.2 | dev | MIT | VERIFIED |
| ansi-regex | 5.0.1 | dev | MIT | VERIFIED |
| ansi-regex | 5.0.1 | dev | MIT | VERIFIED |
| ansi-regex | 5.0.1 | dev | MIT | VERIFIED |
| ansi-regex | 5.0.1 | dev | MIT | VERIFIED |
| ansi-regex | 5.0.1 | dev | MIT | VERIFIED |
| ansi-styles | 4.3.0 | dev | MIT | VERIFIED |
| ansi-styles | 6.2.3 | dev | MIT | VERIFIED |
| argparse | 2.0.1 | dev | Python-2.0 | VERIFIED |
| balanced-match | 1.0.2 | dev | MIT | VERIFIED |
| balanced-match | 4.0.4 | dev | MIT | VERIFIED |
| brace-expansion | 1.1.22 | dev | MIT | VERIFIED |
| brace-expansion | 2.1.8 | dev | MIT | VERIFIED |
| brace-expansion | 5.0.13 | dev | MIT | VERIFIED |
| c8 | 10.1.3 | dev | ISC | VERIFIED |
| callsites | 3.1.0 | dev | MIT | VERIFIED |
| chalk | 4.1.2 | dev | MIT | VERIFIED |
| cliui | 8.0.1 | dev | ISC | VERIFIED |
| color-convert | 2.0.1 | dev | MIT | VERIFIED |
| color-name | 1.1.4 | dev | MIT | VERIFIED |
| concat-map | 0.0.1 | dev | MIT | VERIFIED |
| convert-source-map | 2.0.0 | dev | MIT | VERIFIED |
| cross-spawn | 7.0.6 | dev | MIT | VERIFIED |
| debug | 4.4.3 | dev | MIT | VERIFIED |
| deep-is | 0.1.4 | dev | MIT | VERIFIED |
| eastasianwidth | 0.2.0 | dev | MIT | VERIFIED |
| emoji-regex | 8.0.0 | dev | MIT | VERIFIED |
| emoji-regex | 9.2.2 | dev | MIT | VERIFIED |
| emoji-regex | 8.0.0 | dev | MIT | VERIFIED |
| emoji-regex | 8.0.0 | dev | MIT | VERIFIED |
| emoji-regex | 8.0.0 | dev | MIT | VERIFIED |
| escalade | 3.2.0 | dev | MIT | VERIFIED |
| escape-string-regexp | 4.0.1 | dev | MIT | VERIFIED |
| eslint | 9.39.4 | dev | MIT | VERIFIED |
| eslint-scope | 8.4.0 | dev | BSD-2-Clause | VERIFIED |
| eslint-visitor-keys | 3.4.3 | dev | Apache-2.0 | VERIFIED |
| eslint-visitor-keys | 4.2.1 | dev | Apache-2.0 | VERIFIED |
| espree | 10.4.0 | dev | BSD-2-Clause | VERIFIED |
| esquery | 1.7.0 | dev | BSD-3-Clause | VERIFIED |
| esrecurse | 4.3.0 | dev | BSD-2-Clause | VERIFIED |
| estraverse | 5.3.0 | dev | BSD-2-Clause | VERIFIED |
| esutils | 2.0.3 | dev | BSD-2-Clause | VERIFIED |
| fast-deep-equal | 3.1.3 | dev | MIT | VERIFIED |
| fast-json-stable-stringify | 2.1.0 | dev | MIT | VERIFIED |
| fast-levenshtein | 2.0.6 | dev | MIT | VERIFIED |
| file-entry-cache | 8.0.0 | dev | MIT | VERIFIED |
| find-up | 5.0.0 | dev | MIT | VERIFIED |
| flat-cache | 4.0.1 | dev | MIT | VERIFIED |
| flatted | 3.4.2 | dev | ISC | VERIFIED |
| foreground-child | 3.3.1 | dev | ISC | VERIFIED |
| get-caller-file | 2.0.5 | dev | ISC | VERIFIED |
| glob | 10.5.0 | dev | ISC | VERIFIED |
| glob-parent | 6.0.2 | dev | ISC | VERIFIED |
| globals | 14.0.0 | dev | MIT | VERIFIED |
| globals | 16.5.0 | dev | MIT | VERIFIED |
| has-flag | 4.0.0 | dev | MIT | VERIFIED |
| html-escaper | 2.0.2 | dev | MIT | VERIFIED |
| ignore | 5.3.2 | dev | MIT | VERIFIED |
| import-fresh | 3.3.1 | dev | MIT | VERIFIED |
| imurmurhash | 0.1.4 | dev | MIT | VERIFIED |
| is-extglob | 2.1.1 | dev | MIT | VERIFIED |
| is-fullwidth-code-point | 3.0.0 | dev | MIT | VERIFIED |
| is-glob | 4.0.1 | dev | MIT | VERIFIED |
| isexe | 2.0.2 | dev | ISC | VERIFIED |
| istanbul-lib-coverage | 3.2.2 | dev | BSD-3-Clause | VERIFIED |
| istanbul-lib-report | 3.0.1 | dev | BSD-3-Clause | VERIFIED |
| istanbul-reports | 3.2.0 | dev | BSD-3-Clause | VERIFIED |
| jackspeak | 3.4.3 | dev | BlueOak-1.0.0 | VERIFIED |
| js-yaml | 4.3.2 | dev | MIT | VERIFIED |
| json-buffer | 3.0.1 | dev | MIT | VERIFIED |
| json-schema-traverse | 0.4.1 | dev | MIT | VERIFIED |
| json-stable-stringify-without-jsonify | 1.0.1 | dev | MIT | VERIFIED |
| keyv | 4.5.4 | dev | MIT | VERIFIED |
| levn | 0.4.1 | dev | MIT | VERIFIED |
| locate-path | 6.0.0 | dev | MIT | VERIFIED |
| lodash.merge | 4.6.2 | dev | MIT | VERIFIED |
| lru-cache | 10.4.3 | dev | ISC | VERIFIED |
| make-dir | 4.0.1 | dev | MIT | VERIFIED |
| minimatch | 9.0.9 | dev | ISC | VERIFIED |
| minimatch | 3.1.5 | dev | ISC | VERIFIED |
| minimatch | 10.2.6 | dev | BlueOak-1.0.0 | VERIFIED |
| minipass | 7.1.3 | dev | BlueOak-1.0.0 | VERIFIED |
| ms | 2.1.3 | dev | MIT | VERIFIED |
| natural-compare | 1.4.0 | dev | MIT | VERIFIED |
| optionator | 0.9.4 | dev | MIT | VERIFIED |
| p-limit | 3.1.0 | dev | MIT | VERIFIED |
| p-locate | 5.0.0 | dev | MIT | VERIFIED |
| package-json-from-dist | 1.0.1 | dev | BlueOak-1.0.0 | VERIFIED |
| parent-module | 1.0.1 | dev | MIT | VERIFIED |
| path-exists | 4.0.0 | dev | MIT | VERIFIED |
| path-key | 3.1.1 | dev | MIT | VERIFIED |
| path-scurry | 1.11.1 | dev | BlueOak-1.0.0 | VERIFIED |
| prelude-ls | 1.2.1 | dev | MIT | VERIFIED |
| punycode | 2.3.1 | dev | MIT | VERIFIED |
| require-directory | 2.1.1 | dev | MIT | VERIFIED |
| resolve-from | 4.0.0 | dev | MIT | VERIFIED |
| semver | 7.8.5 | dev | ISC | VERIFIED |
| shebang-command | 2.0.0 | dev | MIT | VERIFIED |
| shebang-regex | 3.0.0 | dev | MIT | VERIFIED |
| signal-exit | 4.1.0 | dev | ISC | VERIFIED |
| string-width | 4.2.3 | dev | MIT | VERIFIED |
| string-width | 5.1.2 | dev | MIT | VERIFIED |
| string-width | 4.2.3 | dev | MIT | VERIFIED |
| string-width | 4.2.3 | dev | MIT | VERIFIED |
| string-width-cjs | 4.2.3 | dev | MIT | VERIFIED |
| strip-ansi | 6.0.1 | dev | MIT | VERIFIED |
| strip-ansi | 6.0.1 | dev | MIT | VERIFIED |
| strip-ansi | 7.2.0 | dev | MIT | VERIFIED |
| strip-ansi | 6.0.1 | dev | MIT | VERIFIED |
| strip-ansi | 6.0.1 | dev | MIT | VERIFIED |
| strip-ansi-cjs | 6.0.1 | dev | MIT | VERIFIED |
| strip-json-comments | 3.1.1 | dev | MIT | VERIFIED |
| supports-color | 7.2.0 | dev | MIT | VERIFIED |
| test-exclude | 7.0.2 | dev | ISC | VERIFIED |
| type-check | 0.4.0 | dev | MIT | VERIFIED |
| uri-js | 4.4.1 | dev | BSD-2-Clause | VERIFIED |
| v8-to-istanbul | 9.3.0 | dev | ISC | VERIFIED |
| which | 2.0.2 | dev | ISC | VERIFIED |
| word-wrap | 1.2.5 | dev | MIT | VERIFIED |
| wrap-ansi | 7.0.0 | dev | MIT | VERIFIED |
| wrap-ansi | 8.1.0 | dev | MIT | VERIFIED |
| wrap-ansi-cjs | 7.0.0 | dev | MIT | VERIFIED |
| y18n | 5.0.8 | dev | ISC | VERIFIED |
| yargs | 17.7.3 | dev | MIT | VERIFIED |
| yargs-parser | 21.1.1 | dev | ISC | VERIFIED |
| yocto-queue | 0.1.0 | dev | MIT | VERIFIED |

## External scanners and bundled binaries

**No scanner binary is bundled in SecGate's npm package or repository.** VERIFIED (`npm pack --dry-run --json`, `bundled: []`; no Dockerfile in the repo except the intentionally vulnerable test fixture at `test/fixtures/vulnerable-dockerfile/Dockerfile`). Scanners are expected on `PATH` (`README.md:81,185`; `lib/scanners.mjs` `toolExists` checks). The composite CI action installs them into the runner only:

| Tool installed by `.github/actions/install-scanners/action.yml` | Version/source | Bundled? | Status |
|---|---|---|---|
| Semgrep | `pip install --quiet semgrep` — unpinned, default PyPI index (line 11) | No | VERIFIED |
| Gitleaks | v8.21.2, GitHub release tarball (lines 12-13) | No | VERIFIED |
| osv-scanner | v2.3.5, GitHub release binary (lines 14-16) | No | VERIFIED |
| Trivy | apt repo `https://aquasecurity.github.io/trivy-repo/deb generic main`, unpinned (lines 17-22) | No | VERIFIED |

| Tool / ruleset | License | How invoked by SecGate | Bundled? | Verification |
|---|---|---|---|---|
| Semgrep engine (CE) | LGPL-2.1 | Separate process: `semgrep --config=auto --json <target>` (`lib/scanners.mjs:373-378`) | No | VERIFIED — <https://docs.semgrep.dev/licensing>, fetched 2026-11-30 |
| Semgrep-maintained rules (Community + Pro) | Semgrep Rules License v1.0 — internal business use only; no distribution/service; vendors barred from competing products/SaaS | Fetched at runtime by the user's Semgrep process from the registry because of `--config=auto` | No | VERIFIED — <https://semgrep.dev/legal/rules-license> and <https://docs.semgrep.dev/licensing>, fetched 2026-11-30 |
| Third-party registry rules | Their own licenses; Semgrep's page gives Trail of Bits rules as AGPL-3.0 | Same `--config=auto` fetch path; per-rule license displayed in the registry editor | No | VERIFIED (license policy and example) — <https://docs.semgrep.dev/licensing>. UNVERIFIED: the exact pack/rule set selected by `auto` on any given day or Semgrep version, because it is dynamic and not pinned |
| Gitleaks | MIT | Separate process: `gitleaks detect --source <target> --report-format json --report-path <temp> --redact` (`lib/scanners.mjs:312-315`) | No | VERIFIED — <https://raw.githubusercontent.com/gitleaks/gitleaks/master/LICENSE>, fetched 2026-11-30 |
| osv-scanner | Apache-2.0 | Separate process: `osv-scanner --format json -r <target>` (`lib/scanners.mjs:426`) | No | VERIFIED — <https://raw.githubusercontent.com/google/osv-scanner/main/LICENSE>, fetched 2026-11-30 |
| Trivy | Apache-2.0 | Separate processes: `trivy fs ...` (`lib/scanners.mjs:490-499`) and `trivy image ...` (`lib/scanners.mjs:586-592`) | No | VERIFIED — <https://raw.githubusercontent.com/aquasecurity/trivy/main/LICENSE>, fetched 2026-11-30 |
| npm audit (npm CLI 11.19.1) | Artistic-2.0 (npm CLI package metadata) | Separate process: `npm audit --json` with `cwd: target` (`lib/scanners.mjs:653`) | No — npm ships with Node.js | VERIFIED locally via `npm --version` and `npm view npm@11.19.1 license --json` on 2026-11-30 |

### Generated HTML report assets

- The report template comes from the Apache-2.0 `@stelnyx/report-theme` package (`lib/report.mjs:4-12`; `node_modules/@stelnyx/report-theme/package.json`). CSS is inlined by `themeShell`, the favicon is a data-URI PNG (`FAVICON_WHITE`), and `skipInterFont: true` suppresses Google Fonts links (`lib/report.mjs:486,490,506`; theme `dist/index.js:277-281,320`). VERIFIED.
- Generated reports contain no remote `<link>`, `<script src>`, `@import` or `fonts.googleapis.com`; this is enforced by `test/engine.mjs:919-937`. VERIFIED.
- The stale, git-ignored local file `SecGate.html:11-13` still has Google Fonts preconnect/stylesheet links. It is not in git (`git check-ignore`: `.gitignore:3`) and not in the npm tarball. No action taken. VERIFIED.

## Risks for future tiers

| Planned change | Risk | Rating / status |
|---|---|---|
| Hosted shareable link / trend dashboards (`README.md:749-759`) | If Stelnyx runs `--config=auto` on customer code from its own infrastructure, a SaaS offering would use Semgrep-maintained rules to provide a service to others, outside "internal business purposes" and expressly called out by Semgrep's licensing page | HIGH — VERIFIED license text; legal conclusion UNVERIFIED, needs counsel |
| Enterprise custom rule packs (`README.md:757`) | Packs sourced from the Semgrep registry inherit their source licenses, including AGPL-3.0 examples; hosting or redistributing them could trigger source-availability or notice duties; our own rules would be MIT | MEDIUM — VERIFIED policy and example; applicability UNVERIFIED, needs counsel |
| Merger with sibling tools | The shared Apache-2.0 report theme must retain notices in the combined distribution; Semgrep rules are not currently bundled, so they do not travel with the code | LOW — VERIFIED local dependency metadata; legal conclusion UNVERIFIED |
| Acquisition due diligence | No rule YAML or binaries are vendored, but unpinned CI installs and an ignored SARIF file with upstream rule-message text could be discovered; the latter is not committed or shipped | MEDIUM — VERIFIED file/git/tarball state |
| Local OSS CLI as it exists today | Each user runs their own Semgrep binary for their own internal business purposes; README and ADR-0006 already disclose the constraint (`README.md:126-128`; `docs/adr/0006-no-hosted-semgrep-registry-rules.md:9-17`) | LOW — VERIFIED; counsel should confirm |

## Recommended options for the Semgrep rules

No option has been implemented. Effort is engineering/negotiation scope, not a committed schedule.

| Option | Pros | Cons | Effort |
|---|---|---|---|
| **(a) Write our own rules** — recommended | Full editorial control; can license our rules MIT; cleanest buyer due diligence; no registry/network/metrics dependency for SAST | We own false-positive tuning and coverage; initial detection gap versus registry | High — ongoing rule engineering |
| (b) Switch engine to Opengrep with our own rules | Avoids Semgrep-maintained rules entirely; engine described in the task as LGPL-2.1 fork | Migration/compatibility work and validation of all parsers/fixtures; still need to write and maintain rules; Opengrep license claim is **UNVERIFIED** here | Medium-high |
| (c) Contact partnerships@semgrep.com for a commercial license | Keeps `--config=auto` coverage and current behavior; email is published on Semgrep's licensing page (VERIFIED) | Contract cost/negotiation; scope must explicitly cover SaaS, distribution and post-acquisition assignment; ongoing dependency | Medium |
| (d) Leave as is — only if no Semgrep-maintained rules are used or shipped | Zero code change; this audit verifies no vendored/shipped rules and local internal use only | Blocks hosted scanning and custom rule packs as planned; due-diligence answer becomes "depends on how the service runs" | None for OSS CLI; not viable for planned paid tiers |

**Recommendation: (a).** Keep the OSS CLI's current behavior temporarily under (d), but before any hosted tier scans customer code, replace `--config=auto` with a SecGate-owned ruleset. Do not implement in this audit.

## Optional: sibling repo dependency inventories (read-only)

Only dependency license inventories were run; no sibling files were changed. SecGate does not name any sibling product in its code or docs.

| Repo | Source | Installed packages | License distribution | Flagged |
|---|---|---|---|---|
| `../LuxScope` | `pnpm-lock.yaml` + installed `node_modules/.pnpm/*/package.json` | 804 | 631 MIT; 72 ISC; 26 Apache-2.0; 23 BSD-2-Clause; 19 BSD-3-Clause; 6 BlueOak-1.0.0; 5 Artistic-2.0; 4 MIT OR Apache-2.0; 2 CC0-1.0; 2 SEE LICENSE IN LICENSE.txt; 2 MPL-2.0; 1 WTFPL; 1 LGPL-3.0-or-later; 1 Python-2.0; 1 (MPL-2.0 OR Apache-2.0); 1 (MIT OR WTFPL); 1 UNKNOWN; 1 (BSD-2-Clause OR MIT OR Apache-2.0); 1 Unlicense; 1 SEE LICENSE IN LICENSE; 1 CC-BY-3.0; 1 0BSD; 1 (MIT OR CC0-1.0) | `@img/sharp-libvips-darwin-arm64@1.3.4` (LGPL-3.0-or-later); `khroma@2.1.0` (UNKNOWN) — VERIFIED |
| `../ApiGate` | `package-lock.json` + installed `node_modules/*/package.json` | 83 | MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, BlueOak-1.0.0, ISC | None — VERIFIED |
| `../LuxFaber` | `pnpm-lock.yaml` + installed `node_modules/.pnpm/*/package.json` | 512 | 364 MIT; 72 Apache-2.0; 28 ISC; 19 BSD-2-Clause; 13 BSD-3-Clause; 4 MIT OR Apache-2.0; 2 MPL-2.0; 2 CC0-1.0; 1 LGPL-3.0-or-later; 1 Python-2.0; 1 (MIT OR WTFPL); 1 Public Domain; 1 BlueOak-1.0.0; 1 (BSD-2-Clause OR MIT OR Apache-2.0); 1 0BSD; 1 (MIT OR CC0-1.0) | `@img/sharp-libvips-darwin-arm64@1.3.4` (LGPL-3.0-or-later) — VERIFIED |

## Open questions that need a lawyer

1. Does copying a rule's `message` text into a SARIF report count as copying "any portion" of the rules under Semgrep Rules License v1.0, and do the licensor's notices have to accompany a report that is uploaded or shared? The text match is VERIFIED; the legal consequence is UNVERIFIED.
2. Does a hosted service that runs scans on Stelnyx infrastructure for customers constitute "making the rules available to others as a service" even when no rule text is shown to the customer? License text is VERIFIED; application is UNVERIFIED.
3. Would an acquisition or entity change terminate or transfer the license, given the "non-transferable" clause and "your company" definition? UNVERIFIED.
4. Which exact rules and licenses does `--config=auto` select for each language and Semgrep version, and are any AGPL-3.0 third-party packs included? Semgrep's policy is VERIFIED; the dynamic selection is UNVERIFIED.
5. Do the Apache-2.0 notice requirements for `@stelnyx/report-theme` need a consolidated NOTICE file in the merged product? Dependency license is VERIFIED; obligation is UNVERIFIED.
6. Is Opengrep actually LGPL-2.1 throughout (engine and bundled dependencies), and is it API-compatible enough for our invocation? UNVERIFIED — no primary source checked in this audit.

This is a technical review, not legal advice.
