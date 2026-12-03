```text
░▒▓█ SECGATE · COMPARISON █▓▒░
```

# SecGate vs Alternatives

Honest side-by-side comparison against the tools SecGate is most often weighed against.

All comparisons reflect the **free / open-source tier** of each product as of 2026-04. Paid tiers add capabilities not listed here.

---

## Feature Matrix

| Capability | SecGate | Snyk (free) | Trivy (standalone) | Semgrep OSS | Aikido (free) |
|-----------|:-------:|:-----------:|:------------------:|:-----------:|:-------------:|
| **SAST** | via Opengrep / Semgrep with bundled MIT rules | limited | no | yes | yes |
| **SCA — Node** | via npm + osv | yes | yes | no | yes |
| **SCA — polyglot** | via osv | yes | yes | no | yes |
| **Secrets detection** | via Gitleaks | basic | yes | no | yes |
| **IaC misconfiguration** | via Trivy | yes | yes | partial | yes |
| **License scanning** | via Trivy | yes | yes | no | yes |
| **Container image scanning** | base images only | yes | **yes** | no | yes |
| **SARIF output** | yes (v0.2.0) | yes | yes | yes | yes |
| **Baseline / ratcheting** | yes (v0.2.0) | yes | no | yes | yes |
| **Auto-fix** | npm only (ADR-0002) | yes (paid mostly) | no | no | limited |
| **Free for commercial use** | **yes** — MIT code and MIT bundled rules; engines are separate LGPL-2.1 processes | limited (seat cap) | yes (Apache 2.0) | engine LGPL-2.1; Semgrep-maintained rules under the Semgrep Rules License (internal use) | free tier |
| **Self-hosted / air-gapped** | self-hosted yes; SAST is local with bundled rules, the other scanners still fetch advisory data | no (SaaS only on free) | yes | yes | no |
| **Bundled orchestration** | **yes** | — | no (single tool) | no | yes (SaaS) |
| **No account / signup required** | **yes** | no | yes | yes | no |
| **No telemetry by default** | **yes for SecGate's own code** (ADR-0005); SAST uses local rules, Semgrep fallback forces metrics off (ADR-0007); other wrapped scanners have their own metrics | no | yes | yes | no |
| **Single HTML report across all scanners** | **yes** | dashboard only | per-scan | per-scan | dashboard only |
| **CI-first CLI** | **yes** | yes | yes | yes | partial |

---

## Where each tool wins

### SecGate wins when
- You want **one command** that runs five scanners and gives one verdict.
- You need **local, self-hosted** scanning with no SaaS account.
- You want **zero lock-in** — every scanner is independently installable.
- You want **zero telemetry from the orchestrator** by default (wrapped scanners have their own metrics).
- You're a solo founder / small team and can't afford Snyk seats.

### Snyk wins when
- You need a **managed vulnerability database** with triage workflow, Jira sync, and dashboards.
- You have budget for seats and want **vendor-backed** exploit prioritization.
- You need **runtime monitoring** (Snyk Runtime) beyond CI-time scanning.

### Trivy (standalone) wins when
- You need **deep container image scanning** — SecGate scans Dockerfile base images, but does not build and scan your final application image layers.
- You're only scanning containers and don't need SAST/secrets in the same pass.

### Opengrep / Semgrep OSS win when
- You need **custom static analysis rules** (the shared rule DSL is best-in-class).
- SAST is your only requirement.
- You want to own local rules; SecGate's bundled pack is MIT and extendable with `customSemgrepRules`.

### Aikido wins when
- You want a **SaaS dashboard** with triage workflow across scanners, and are OK with cloud-hosted.
- You want vendor-managed rule updates and exploit prioritization.

---

## Unique Value Proposition

**SecGate's niche: zero-config bundled orchestration.**

Every other tool on this list either:
- Does one thing (Semgrep = SAST only; Trivy standalone = container/IaC only), forcing you to wire together multiple tools yourself, **or**
- Bundles many scanners behind a SaaS account with telemetry, seat caps, and lock-in (Snyk, Aikido).

Among the tools above, SecGate is the only one that:

1. **Bundles five best-in-class OSS scanners** behind one CLI.
2. **Requires zero config** — `npx @stelnyx/secgate .` runs npm audit with no extra installs, plus the local SAST step (Opengrep or Semgrep), Gitleaks, osv-scanner and Trivy when they are installed. Missing scanners are reported as not run (`n/a`); the run exits `2` (INCOMPLETE) when a scanner that applies did not run and there are no blocking findings, or when none ran.
3. **Ships no telemetry of its own, no account, no dashboard** — output is local files. SAST uses local rules; Semgrep fallback disables metrics and version checks.
4. **Stays MIT-licensed and free forever** — no seat caps, no commercial restrictions; the bundled rule pack is MIT too.
5. **Produces one normalized report** — one JSON schema, one HTML file, across all scanners.

If you need SaaS-grade triage workflow, buy Snyk or Aikido. If you need a CI gate that blocks critical issues without a sales call, use SecGate.

---

## Honest limitations vs paid tools

Paid SAST/SCA vendors invest heavily in:

- **Exploit prioritization** — weighing CVEs by known-exploited status (KEV), reachability analysis, EPSS scores. SecGate uses severity only.
- **Curated, vendor-maintained rule packs** — Semgrep Pro rules, Snyk's proprietary rule DB. SecGate runs its own MIT rules locally instead.
- **Auto-fix across ecosystems** — Snyk can PR-fix Python, Java, Go. SecGate auto-fixes Node only (see [ADR-0002](adr/0002-npm-only-auto-fix.md)).
- **Triage UX** — dashboards, ignore policies, developer assignment. SecGate is CLI + files only.

These are real gaps. If they matter to your org, a paid tool is the right buy. SecGate is for teams that prefer **boring, owned, local tooling** over SaaS.

---

See also: [`coverage.md`](coverage.md), [`tuning.md`](tuning.md), [`adr/0005-no-external-api-v1.md`](adr/0005-no-external-api-v1.md), [`adr/0007-own-rules-opengrep.md`](adr/0007-own-rules-opengrep.md).
