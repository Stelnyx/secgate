```text
░▒▓█ SECGATE · TUNING █▓▒░
```

# Tuning SecGate

How to adjust severity thresholds, baseline noisy findings, suppress rules, toggle scanners, select the SAST engine, and tune CI vs local defaults. This document reflects the `v0.3.5` CLI.

---

## Confidence Profiles (display-only, never gating)

SecGate's HTML report ships two confidence profiles. The profile **never** changes the exit code: the `failOn` policy decides `0` or `1`, and a scanner that applies but did not run turns a pass into `2`. Profiles only change which findings render inline vs in collapsed details blocks.

### `curated` (default)

Demotes known-noisy patterns to a collapsed **Informational** block so the actionable pane is triageable on first scroll.

| Pattern | Why demoted |
|---------|-------------|
| `type: "license"` (Trivy SPDX flagging) | Governance/legal posture, not a security threat. |
| Trivy base-image OS CVEs at LOW/MEDIUM (`scanMode: "image"` or `signature: "trivy-image:*"`) | Rarely reachable from app runtime (`apt-secure`, `libtinfo`, `perl-base`). CRITICAL/HIGH still surface inline. |
| CVE IDs from a year before the current year minus 5, severity != CRITICAL | Old and still unfixed upstream usually means bounded exploitability. |
| `UNKNOWN` severity | Scanner couldn't classify — surfaced for audit. |
| `html.security.audit.missing-integrity*` | Fires on every `<script src>` (incl. inline favicon SVGs). |
| `javascript.lang.security.audit.path-traversal.path-join-resolve-traversal*` | Common false positive in CLI tools that resolve user-supplied paths against a known root. |

Demoted findings still count for `failOn`, the summary and the score.

In one internal dogfood scan of a 2,628-file codebase, 46 of 1,858 findings stayed actionable. That run is not reproducible from this repository.

### `strict`

No demotion. Every finding renders inline. Use for compliance audits or when re-validating the curated mute list.

### Selecting a profile

```json
// .secgate.config.json
{ "profile": "curated" }   // default
{ "profile": "strict" }
```

Or via CLI override:

```bash
secgate . --profile strict
```

### Suppressed findings

Findings dropped via inline `# secgate:ignore` comments (see [Suppression Syntax](#suppression-syntax) below) get their own collapsed details block with per-rule counts. Profiles do not change suppression behavior.

---

## Severity Thresholds

### Default behavior

SecGate exits `1` on any **CRITICAL** or **HIGH** finding. MEDIUM and LOW findings are reported but do not fail the build.

### Custom threshold

Set `failOn` in `.secgate.config.json`:

```json
{ "failOn": ["critical"] }                      // only fail on CRITICAL
{ "failOn": ["critical", "high", "medium"] }    // stricter
{ "failOn": [] }                                // never exit 1 (an incomplete scan still exits 2)
```

### Alternative — exit-code masking

```bash
# Report only, don't fail CI
secgate . || true
```

---

## Baseline: Accepting Known Findings

Large existing codebases onboarding SecGate often have pre-existing findings that cannot be remediated immediately. A **baseline** records the current findings as acknowledged and fails the build only on *new* findings.

### Workflow

```bash
# 1. Record current state as baseline
secgate . --update-baseline

# 2. Subsequent scans diff against baseline, failing only on net-new findings
secgate . --baseline

# 3. A new CRITICAL finding not in baseline → exit 1
# 4. Review + regenerate baseline quarterly
```

Baseline file defaults to `.secgate-baseline.json` in the target directory (override via `baselineFile` in config; the path must stay inside the target). It is a JSON object `{ "generatedAt": "...", "findings": [{ "signature", "severity", "file", "line" }] }`. A finding matches when `signature`, `file` and `line` all match, so moving a flagged line makes it net-new. Commit it to the repo.

### Complementary — inline suppression

See next section.

---

## Suppression Syntax

Inline suppression disables one rule for one line. The comment must start with `#`, `//` or `/*`, followed by `secgate:ignore` and the rule ID (the finding `signature`; `*` works as a wildcard).

### Line comment

```javascript
const token = "AKIA..."; // secgate:ignore aws-access-token
```

```python
password = "test"  # secgate:ignore generic-api-key
```

### Block comment

```javascript
/* secgate:ignore javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp */
const re = new RegExp(pattern);
```

### One rule per comment

Only the first token after `secgate:ignore` is read, so a comma-separated list does not work. To suppress two rules on one line, put one comment on the line and one on the line above.

### Placement

- **Same line** as the finding.
- **Line directly above** the finding.
- Nothing else: a comment two or more lines above does not apply.
- Only findings with a file inside the target and a line number can be suppressed (not npm audit or osv-scanner findings).

### What it does

SecGate drops suppressed findings before they reach the report. They do not count toward the summary, the score or `failOn`. The report keeps only counts: `suppressions.count` and `suppressions.byRule` in the JSON, and a collapsed "Suppressed" block with per-rule counts in the HTML.

### Rule IDs

Use the rule ID from the JSON report (`findings[].signature` field). Copy-paste from a dry run.

---

## Per-Scanner Toggles

### Disable scanners via config

```json
{
  "scanners": {
    "semgrep":  true,
    "gitleaks": true,
    "npm":      true,
    "osv":      true,
    "trivy":    false
  }
}
```

Any scanner set to `false` is skipped and reported as `status: "skipped"` with reason `disabled in config`; that is not a coverage gap. To run only one scanner, disable the rest.

### Missing scanner binaries

A scanner whose binary is not on `$PATH` is reported as `skipped` with reason `not installed`. Since `v0.3.0` that is a coverage gap: if the scanner applies to the project, a scan with no blocking findings ends `INCOMPLETE` with exit `2` instead of `PASS`. For SAST, install Opengrep (preferred) or Semgrep; `sastEngine: "auto"` uses whichever is present. To skip a scanner on purpose, set it to `false` in `.secgate.config.json` as shown above; a disabled scanner is not a gap.

There are no `--disable` or `--only` CLI flags; scanner selection lives in the config file. `--require` does the opposite: it makes a scanner mandatory.

---

## SAST Engine and Rules

The SAST slot runs a local rule pack. It does not use `--config=auto` and does not fetch Semgrep Registry rules; `p/`, `r/` and remote URL/git configs are refused. The scanner key stays `semgrep` for compatibility, and findings still carry `tool: "semgrep"`.

```json
{
  "sastEngine": "auto",
  "bundledRules": true,
  "customSemgrepRules": "./rules/"
}
```

| Key | Default | Behavior |
|-----|---------|----------|
| `sastEngine` | `"auto"` | `"auto"` uses **Opengrep** when it is on `PATH`, then **Semgrep**. `"opengrep"` or `"semgrep"` requires that engine; if it is missing the SAST step is skipped. |
| `bundledRules` | `true` | Runs the 30-rule MIT pack in `rules/`. Set to `false` to run only `customSemgrepRules`; with no local rules the SAST step is skipped, never replaced by a registry fetch. |
| `customSemgrepRules` | `null` | Extra local rule file or directory inside the target, passed as an additional `--config`. It keeps its own license. |

The bundled pack is JavaScript/TypeScript and Python. Both engines accept the same rule DSL. When Semgrep is the fallback, SecGate passes `--metrics=off` and `--disable-version-check`, and sets `SEMGREP_SEND_METRICS=off` in the child environment. `scanners.semgrep: false` disables the SAST slot regardless of which engine would run.

With `--debug`, SecGate prints the resolved engine, engine version, rule-pack version and rule digest. These are diagnostic output only; they are not fields in the JSON report or SARIF, so the report schema is unchanged. See [`rules/PROVENANCE.md`](rules/PROVENANCE.md) and [ADR-0007](adr/0007-own-rules-opengrep.md).

---

## Target Size and Walk Limits

SecGate is designed to scan one project at a time. Before launching scanners,
it performs a bounded preflight walk so large workspaces, symlink cycles, deep
trees, and vendored dependency folders do not look like a silent hang.

Default exclusions include dependency, VCS, vendor, and build-output
directories such as `node_modules`, `.git`, `vendor`, `dist`, `build`,
`coverage`, `.next`, `.nuxt`, `out`, and package-manager caches. Symlinks are
skipped. Large files are counted but not parsed for lightweight preflight
classification.

Useful CLI knobs:

```bash
# Raise limits for an unusually large single project
secgate . --max-files 50000 --max-depth 32

# Raise the per-file cap for Dockerfile/source preflight parsing
secgate . --max-file-size 4194304

# Raise the preflight walk timeout
secgate . --walk-timeout-ms 60000

# Override workspace detection when intentionally scanning many sub-projects
secgate /path/to/workspace --allow-workspace
```

If a target looks like a workspace with multiple sub-projects and no root
`package.json`, SecGate exits with a clear message. Prefer scanning each
project directory separately unless the broader workspace scan is intentional.

---

## Scanner Timeouts and First-Run Downloads

Every external scanner invocation has a hard process timeout. The default is
180 seconds; Trivy image scans use 120 seconds per image reference. A timeout
is reported as `status: "error"` with an inconclusive timeout reason, never as
`clean`.

SAST does not download rules: it runs the bundled local pack. `osv-scanner` and
Trivy may download vulnerability databases on first run, and npm audit queries
the npm advisory API. SecGate prints a note before starting those scanners. In
CI, keep a job-level timeout as a belt-and-braces guard around the whole workflow.

---

## CI vs Local Defaults

| Setting | Local dev | CI |
|---------|-----------|----|
| Mode | `--apply` after review | dry-run (default) |
| Threshold | `.secgate.config.json` with `"failOn": ["critical","high","medium"]` while developing | default `["critical","high"]` |
| Baseline | Not used — see every issue | Used — only fail on new |
| Output | Human-readable summary + HTML | JSON artifact + HTML uploaded |
| Scanner set | All | All |
| Timeout | Scanner hard timeout + preflight walk limits | Add job-level timeout (15–30 min) |
| Clone depth | Full | `fetch-depth: 0` for secrets history |

### Recommended CI config (GitHub Actions)

```yaml
jobs:
  secgate:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # full history for gitleaks

      - name: Install scanners
        run: |
          # SAST: Opengrep preferred; install Semgrep instead if that is your policy.
          curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash
          brew install gitleaks osv-scanner trivy || \
          (curl -sSfL https://raw.githubusercontent.com/gitleaks/gitleaks/master/install.sh | sh && \
           curl -sSfL https://raw.githubusercontent.com/google/osv-scanner/main/scripts/install.sh | sh && \
           curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh)

      - name: Run SecGate
        run: npx @stelnyx/secgate .

      - name: Upload report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: secgate-report
          path: |
            secgate-v7-report.json
            *.html
```

---

## Worked Examples

### Example 1 — New repo, strict mode

You are starting a green-field repo and want every issue caught.

```json
// .secgate.config.json
{ "failOn": ["critical", "high", "medium", "low"] }
```

No baseline needed (green field). Same config in CI and local.

### Example 2 — Legacy repo, onboarding

You have a five-year-old repo with 200 pre-existing findings. You cannot fix them all in one PR but you want to prevent new ones.

```bash
# 1. First run — record baseline
secgate . --update-baseline

# 2. Commit baseline
git add .secgate-baseline.json
git commit -m "chore(security): establish secgate baseline"

# 3. All future PRs
secgate . --baseline
# → passes unless a NEW CRITICAL/HIGH appears

# 4. Quarterly cleanup: fix a batch of findings, regenerate baseline
secgate . --update-baseline
```

### Example 3 — Monorepo with IaC in one subdir only

Your repo has `app/` (Node) and `infra/` (Terraform). You want Trivy only against `infra/`.

```bash
# Recommended — two configs, two runs
# app/.secgate.config.json          → { "scanners": { "trivy": false } }
# infra/.secgate.config.json        → { "scanners": { "semgrep": false, "gitleaks": false, "npm": false, "osv": false } }

secgate app/
secgate infra/

# Or run against the whole workspace intentionally.
secgate . --allow-workspace

# Scoping today is path-based, not scanner-per-path.
```

---

## Debugging

```bash
# Verbose scanner output + parse failures
secgate . --debug

# Inspect raw JSON
cat secgate-v7-report.json | jq '.findings[] | select(.severity=="CRITICAL")'

# Check tool status
cat secgate-v7-report.json | jq '.tools'
```

If a scanner reports `"error"` state, read its reason in `toolSkipReason` and re-run with `--debug`, which prints the first 1,000 characters of each scanner's raw output and, when JSON parsing fails, the parse error with the first 200 bytes. For SAST it also prints the resolved engine, engine version, rule-pack version and rule digest.

---

See also: [`coverage.md`](coverage.md), [`threat-model.md`](threat-model.md), [`adr/0003-dry-run-default.md`](adr/0003-dry-run-default.md).
