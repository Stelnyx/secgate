# Bundled SAST rule provenance

Date: 2026-12-03  
Pack: `rules/` — 30 rules (19 JavaScript/TypeScript, 11 Python)  
Manifest: [`manifest.json`](../../rules/manifest.json) (`version: "1.0.0"`)  
License: **MIT**  
Author: Stelnyx

## What this pack is

SecGate ships original static-analysis rules in the Semgrep rule DSL. Opengrep and Semgrep both read that DSL, so the same local pack works with either engine. The rules are passed to the engine as local `--config` directories; SecGate does not use `--config=auto`, `p/`, `r/` or remote URL/git configs.

The pack target is high-signal, framework-aware JavaScript/TypeScript and Python coverage. It is intentionally smaller than a vendor registry. It is not a copy, fork, translation or re-serialization of a third-party rule pack.

## Authorship and clean-room process

- The rules were written by Stelnyx for SecGate.
- During design, no third-party rule file, registry entry, vendored rule pack, rule ID, rule message or rule metadata was opened or copied.
- Sources consulted were SecGate's own code and documentation, engine `--help` output, the Opengrep README/LICENSE/release metadata, and engine network/metrics documentation. Rule content was not consulted.
- Rule ideas come from public weakness categories (CWE/OWASP), documented language behavior and engineering knowledge.
- Every rule carries `metadata.license: MIT`, `metadata.author: Stelnyx`, `metadata.category: security` and `metadata.pack-version: "1.0.0"`.
- `lib/sast.mjs` computes a SHA-256 digest over the sorted rule paths and file contents. The pack version and digest are printed with `--debug` for reproducibility.

## Rule inventory

### JavaScript / TypeScript (19)

| Rule ID | Focus |
|---|---|
| `stelnyx.js.security.cors-wildcard-credentials` | CORS origin reflection with credentials |
| `stelnyx.js.security.dangerous-inner-html` | HTML sink with dangerous content |
| `stelnyx.js.security.eval-dynamic-input` | Dynamic `eval` |
| `stelnyx.js.security.exec-concat` | Shell command built by concatenation |
| `stelnyx.js.security.hardcoded-client-secret` | Hardcoded credential-class value |
| `stelnyx.js.security.inner-html-dynamic` | Dynamic `innerHTML` assignment |
| `stelnyx.js.security.insecure-cookie-flags` | Cookie without `HttpOnly`/`Secure`/`SameSite` |
| `stelnyx.js.security.jwt-decode-as-auth` | JWT decoded without verification |
| `stelnyx.js.security.math-random-token` | `Math.random` used for a token/secret |
| `stelnyx.js.security.next-public-secret` | Secret in a `NEXT_PUBLIC_*` value |
| `stelnyx.js.security.open-redirect` | Request-controlled redirect target |
| `stelnyx.js.security.path-traversal-request` | Request data joined into a filesystem path |
| `stelnyx.js.security.spawn-shell-option` | `spawn`/`exec` with `shell: true` |
| `stelnyx.js.security.sql-string-build` | SQL built with concatenation/interpolation |
| `stelnyx.js.security.ssrf-fetch-request` | Request-controlled outbound URL |
| `stelnyx.js.security.tls-verification-off` | TLS certificate verification disabled |
| `stelnyx.js.security.vite-secret-exposure` | Secret exposed through a Vite `VITE_*` value |
| `stelnyx.js.security.vm-dynamic-script` | Dynamic code through the `vm` module |
| `stelnyx.js.security.weak-password-hash` | Weak password hashing |

### Python (11)

| Rule ID | Focus |
|---|---|
| `stelnyx.py.security.django-debug-true` | Django `DEBUG = True` |
| `stelnyx.py.security.eval-dynamic-input` | Dynamic `eval` |
| `stelnyx.py.security.flask-debug-run` | Flask debug mode in `run()` |
| `stelnyx.py.security.os-system-dynamic` | Dynamic `os.system` command |
| `stelnyx.py.security.path-traversal-request` | Request data joined into a filesystem path |
| `stelnyx.py.security.sql-string-build` | SQL built with concatenation/interpolation |
| `stelnyx.py.security.subprocess-shell-true` | `subprocess` with `shell=True` |
| `stelnyx.py.security.tls-verification-off` | TLS certificate verification disabled |
| `stelnyx.py.security.unsafe-pickle-load` | Unpickling untrusted data |
| `stelnyx.py.security.unsafe-yaml-load` | Unsafe YAML load |
| `stelnyx.py.security.weak-password-hash` | Weak password hashing |

## License and redistribution

The pack is licensed under the repository's MIT license. The npm tarball includes `rules/manifest.json` and all 30 YAML files. It includes no engine binary and no third-party rules.

The engines are separate processes with their own licenses: Opengrep is LGPL-2.1 and Semgrep Community Edition is LGPL-2.1. SecGate is not affiliated with or endorsed by Semgrep, Inc.; names are used only to describe interoperability. See [`docs/licensing.md`](../licensing.md) and [ADR-0007](../adr/0007-own-rules-opengrep.md).
