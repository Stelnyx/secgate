```text
░▒▓█ SECGATE · COVERAGE MATRIX █▓▒░
```

# Scanner Coverage Matrix

Which scanner covers which category — and where the gaps are.

---

## Summary

SecGate orchestrates five scanners spanning five categories. No single scanner covers all categories; the bundle is the product.

```mermaid
flowchart LR
  SEC[SecGate]
  SEC --> SAST[Opengrep / Semgrep<br/>SAST]
  SEC --> GIT[Gitleaks<br/>Secrets]
  SEC --> NPM[npm audit<br/>SCA - Node only]
  SEC --> OSV[osv-scanner<br/>SCA - polyglot]
  SEC --> TRIV[Trivy<br/>IaC + License + Image]
```

---

## Coverage Table

| Category | Scanner | Notes |
|----------|---------|-------|
| **SAST** (static code analysis) | Opengrep or Semgrep | Rule-based. Runs the bundled MIT rule pack in `rules/` (JavaScript/TypeScript and Python) through Opengrep when available, otherwise Semgrep. No registry fetch. Add local rules with `customSemgrepRules`; both engines accept the Semgrep rule DSL. |
| **SCA — Node** (dependency CVE) | npm audit | Runs only when `package.json` is in the target root; needs a lockfile. Uses the npm registry's advisory data. |
| **SCA — polyglot** (multi-ecosystem CVE) | osv-scanner | Reads the lockfiles and manifests osv-scanner supports (npm, PyPI, Go, Cargo, Maven and others). Uses the OSV.dev advisory DB. Overlaps with npm audit for Node — both run. |
| **Secrets** (credentials in git history) | Gitleaks | `gitleaks detect` scans the git history of the repository that contains the target, not uncommitted files. Outside a git repository it is skipped (a coverage gap). Runs with `--redact`. |
| **IaC misconfiguration** | Trivy (`fs` mode) | Trivy's built-in misconfiguration checks (Terraform, CloudFormation, Kubernetes, Dockerfile, Helm and others). |
| **License** | Trivy (`fs` mode) | Detects package licenses with Trivy's license classification and severity. |
| **Container base image** | Trivy (`image` mode) | Discovers `FROM` images in Dockerfiles and scans those base images. Skips `scratch`. First run may download Trivy's vulnerability DB and image metadata. |
| **DAST** (runtime testing) | Not covered — out of scope for a CI gate. |
| **Cloud posture (CSPM)** | Not covered — use cloud-native tools. |

---

## Overlap and Deduplication

Some categories have deliberate overlap for defense in depth:

- **Node dependencies** — both `npm audit` and `osv-scanner` run. They pull from different advisory sources (GitHub Advisories vs OSV.dev). Findings are surfaced separately per scanner in the report; deduplication by CVE ID is planned but not yet implemented.
- **Dockerfile** — Trivy scans Dockerfile for misconfiguration, and SecGate separately asks Trivy to scan discovered base images. SecGate's bundled SAST rules cover JavaScript/TypeScript and Python only, so there is no SAST/Dockerfile overlap; custom local rules can add it.

---

## Explicit Gaps

Honesty matters. These are known limits of the current bundle.

### 1. Built application image layers

SecGate scans base images referenced by Dockerfiles, but it does not build the
application image and scan the resulting final artifact. If your Dockerfile
installs packages during build, those final-layer packages are outside
SecGate's current coverage. Run `trivy image <your-built-tag>` directly for
full image-layer scanning.

### 2. Private SAST rule packs

SecGate runs its own MIT rule pack in `rules/` (30 rules for JavaScript/TypeScript and Python, pack version `1.0.0`) through Opengrep or Semgrep. It never uses `--config=auto` and does not fetch Semgrep-maintained registry rules; `p/`, `r/` and URL configs are refused. Custom rules can be added with `customSemgrepRules` in `.secgate.config.json` (a path inside the target, passed as an extra local `--config`). Semgrep Pro rules are not invoked. See [`rules/PROVENANCE.md`](rules/PROVENANCE.md) and [ADR-0007](adr/0007-own-rules-opengrep.md).

### 3. License policy enforcement

Trivy reports licenses with its own severity. SecGate has no allowlist or blocklist, but license findings go through `failOn` like any other finding: a license Trivy rates HIGH or CRITICAL fails the build with the default `failOn`. The curated profile only moves them to the Informational block of the HTML report. To stop license findings from blocking, use `severityOverrides` or `ignore`.

### 4. Binary SCA

No analysis of pre-built binaries (JAR internals, Go binary SBOM extraction). osv-scanner covers lockfiles, not compiled artifacts.

### 5. Git history depth

Gitleaks history scanning depends on the repo being cloned with full history. CI defaults to shallow clones; use `fetch-depth: 0` in `actions/checkout` for full coverage.

### 6. SAST in languages the bundled rules do not cover

Coverage tracks the bundled pack (JavaScript/TypeScript and Python), not a registry ruleset. Newer or niche languages, and Dockerfile SAST, need custom rules through `customSemgrepRules`.

---

## When SecGate is NOT the right tool

- You need runtime / DAST / production monitoring — use Snyk Runtime, Aikido, or dedicated DAST.
- You need SOC 2 evidence automation — SecGate produces reports but is not a compliance platform.
- You need a managed vulnerability DB with triage workflow — SecGate is a gate, not a ticketing system.
- You need zero-dependency scanning — SecGate requires the upstream scanner binaries to be installed.

---

## Adding a scanner

The bundle is deliberately small (see [ADR-0001](adr/0001-scanner-stack.md)). New scanners must:

1. Cover a category SecGate lacks, or materially improve existing coverage.
2. Be open source and free to use commercially.
3. Output stable JSON for parsing.
4. Not require a cloud account or API key for default operation.

Open an issue with the proposal before opening a PR. The code changes are listed in [`ARCHITECTURE.md`](../ARCHITECTURE.md#adding-a-scanner).

---

See also: [`threat-model.md`](threat-model.md), [`tuning.md`](tuning.md), [`comparison.md`](comparison.md).
