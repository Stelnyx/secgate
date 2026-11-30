# Third-party notices

SecGate orchestrates external scanners. It does not ship their binaries or their rule databases in the npm package.

| Tool | License | Upstream URL | Integration | Verification |
|---|---|---|---|---|
| Semgrep engine (Community Edition) | LGPL-2.1 | <https://docs.semgrep.dev/licensing> | invoked as a separate process; not bundled | VERIFIED (2026-11-30) |
| Semgrep-maintained rules (Community + Pro, fetched by `--config=auto`) | Semgrep Rules License v1.0 — internal business use only | <https://semgrep.dev/legal/rules-license> | invoked as a separate process; not bundled | VERIFIED (2026-11-30) |
| Third-party registry rules | Licenses of their source repositories; some are AGPL-3.0 | <https://docs.semgrep.dev/licensing> | invoked as a separate process; not bundled | VERIFIED (policy and example, 2026-11-30) |
| Gitleaks | MIT | <https://github.com/gitleaks/gitleaks> | invoked as a separate process; not bundled | VERIFIED (LICENSE, 2026-11-30) |
| osv-scanner | Apache-2.0 | <https://github.com/google/osv-scanner> | invoked as a separate process; not bundled | VERIFIED (LICENSE, 2026-11-30) |
| Trivy | Apache-2.0 | <https://github.com/aquasecurity/trivy> | invoked as a separate process; not bundled | VERIFIED (LICENSE, 2026-11-30) |
| npm audit (npm CLI) | Artistic-2.0 | <https://docs.npmjs.com/cli/commands/npm-audit> | invoked as a separate process; not bundled | VERIFIED (npm 11.19.1 registry metadata, 2026-11-30) |

Rule licenses may differ from the scanner engine licenses. Rules fetched from the Semgrep Registry keep their own licenses, and Semgrep-maintained rules are limited to internal business use under the Semgrep Rules License v1.0. See [`docs/licensing-audit.md`](docs/licensing-audit.md) for provenance evidence and open questions.
