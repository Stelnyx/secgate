# Third-party notices

SecGate orchestrates external scanners. It does not ship their binaries or their rule databases in the npm package. It does ship its own MIT-licensed SAST rule pack.

| Tool | License | Upstream URL | Integration | Verification |
|---|---|---|---|---|
| Opengrep engine | LGPL-2.1 | <https://github.com/opengrep/opengrep> | invoked as a separate process; not bundled | VERIFIED (LICENSE, 2026-12-03) |
| Semgrep engine (Community Edition) | LGPL-2.1 | <https://docs.semgrep.dev/licensing> | invoked as a separate process; not bundled | VERIFIED (2026-12-03) |
| Gitleaks | MIT | <https://github.com/gitleaks/gitleaks> | invoked as a separate process; not bundled | VERIFIED (LICENSE, 2026-11-30) |
| osv-scanner | Apache-2.0 | <https://github.com/google/osv-scanner> | invoked as a separate process; not bundled | VERIFIED (LICENSE, 2026-11-30) |
| Trivy | Apache-2.0 | <https://github.com/aquasecurity/trivy> | invoked as a separate process; not bundled | VERIFIED (LICENSE, 2026-11-30) |
| npm audit (npm CLI) | Artistic-2.0 | <https://docs.npmjs.com/cli/commands/npm-audit> | invoked as a separate process; not bundled | VERIFIED (npm 11.19.1 registry metadata, 2026-11-30) |

SecGate's bundled SAST rules in `rules/` are original Stelnyx work under the MIT license; they are not third-party rules. The pack manifest is `rules/manifest.json`, and authorship and clean-room provenance are documented in [`docs/rules/PROVENANCE.md`](docs/rules/PROVENANCE.md).

SecGate does not fetch or redistribute Semgrep-maintained registry rules. The SAST step uses only local rule directories and refuses `--config=auto`, `p/`, `r/` and remote URL/git configs. Rules added by users through `customSemgrepRules` keep their own licenses. See [`docs/licensing.md`](docs/licensing.md) for factual detail and verification sources.
