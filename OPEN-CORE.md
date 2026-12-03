```text
░▒▓█ SECGATE · OPEN-CORE BOUNDARY █▓▒░
```

# Open-Core Boundary

This document defines what stays MIT-licensed and free in SecGate forever, and what may become paid extensions in the future. It exists to be explicit **before** monetization happens, not after.

---

## OSS core — stays free, MIT-licensed, always

These capabilities are shipped today and will not move behind a paywall:

- **Scan orchestration** — wrapping and running Opengrep or Semgrep for SAST, plus Gitleaks, osv-scanner, Trivy and npm audit
- **Bundled SAST rules** — the original MIT rule pack in `rules/`, run locally by either engine
- **Finding normalization** — unified severity model, deduplication, `addFinding()` pipeline
- **SARIF 2.1.0 output** — standard format, no lock-in
- **JSON report** — full schema, machine-readable, no proprietary fields
- **Single-file HTML report** — sidebar shell from the shared `@stelnyx/report-theme` package, dark theme, inline CSS, no JavaScript
- **Confidence profiles** — `curated` (default) / `strict` HTML report demotion logic; built-in mute list for known-noisy patterns; collapsed Informational + Suppressed details blocks
- **Baseline / ratcheting** — `--update-baseline`, `--baseline`, suppress known findings
- **Inline suppressions** — `secgate:ignore` comments, counted per rule in the report
- **Config file** — `.secgate.config.json`, severity overrides, scanner toggles, profile selection
- **CLI** — `secgate`, `npx @stelnyx/secgate`, GitHub composite Action
- **Local use** — no telemetry, no account, and no network calls from SecGate's own code (SAST uses the local MIT rules; the other wrapped scanners fetch advisory data)

If you build on any of the above today, it will still be there and free in 18 months.

---

## Paid extensions — roadmap, not shipped

These do not exist. They are candidates for a future paid tier. None of them remove or gate features that are free today.

| Candidate | What it would add |
|-----------|-------------------|
| Hosted dashboard | Web UI for viewing findings across runs without managing files locally |
| Org-wide policy management | Centralized severity overrides and ignore lists applied across multiple repos |
| Multi-repo aggregation | Aggregate findings from many repos into one view, trend tracking over time |
| Compliance evidence packs | Mapped finding exports for SOC 2, ISO 27001, PCI-DSS control families |
| SSO / team access controls | SAML/OIDC login, role-based access to findings and reports |
| Audit log retention | Long-term storage and querying of scan history and suppression decisions |
| Jira / ServiceNow integration | Push findings as tickets, track remediation lifecycle |
| SLA support | Response time guarantees, dedicated contact |

Building any of these requires revenue to justify. They will not ship as OSS because they require hosted infrastructure that costs money to run. If they ship, they will be priced transparently with a public self-hosted option where feasible.

A hosted service would not run Semgrep-maintained registry rules on customer code: the [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license) limits them to the user's own internal business purposes. Any hosted scanning would use rules licensed for that use. Today SecGate ships its own MIT rule pack in `rules/` and runs it locally through Opengrep or Semgrep; it does not fetch registry rules. See [ADR-0006](docs/adr/0006-no-hosted-semgrep-registry-rules.md) and [ADR-0007](docs/adr/0007-own-rules-opengrep.md).

---

## What this means for contributors

- PRs that extend the OSS core (new scanner adapters, report improvements, baseline logic, CLI flags) are welcome and will stay MIT.
- PRs that build toward hosted infrastructure or multi-tenant features will be evaluated case by case. If a contribution materially enables a paid tier, that will be disclosed before merge.
- Contributors will not be asked to sign a CLA that would allow relicensing of the OSS core. The MIT license on the core is permanent.

---

## The test

Before adding any capability to the paid tier, the question is: does this remove something that currently exists for free? If yes, that is a rug-pull and will not happen. If it is a net-new capability that requires hosted infrastructure, it is a fair extension.

---

*Last updated: 2026-12-03*
