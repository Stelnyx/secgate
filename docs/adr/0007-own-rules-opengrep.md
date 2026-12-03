# ADR-0007: Own SAST Rules, Opengrep-First Engine

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Stelnyx
- **Extends:** [ADR-0006](0006-no-hosted-semgrep-registry-rules.md)

## Context

SecGate originally ran `semgrep --config=auto`. That made the Semgrep engine download Semgrep-maintained rules from the Semgrep Registry at scan time. The default path therefore:

- required network access for SAST;
- depended on registry state and a rule set SecGate did not control;
- mixed the engine's LGPL-2.1 license with rules under the Semgrep Rules License v1.0, which limits use to the licensee's internal business purposes;
- made scans harder to reproduce because the fetched rule set changed over time;
- prevented a clean, local-only SAST path for reuse by another host application.

Opengrep is a compatible engine under LGPL-2.1. Both engines accept the Semgrep rule DSL and local `--config` directories. SecGate can therefore own a small rule pack and keep the engine replaceable.

## Decision

**SecGate ships an original MIT rule pack and runs it locally through Opengrep when available, falling back to Semgrep.**

- The pack lives in `rules/` (30 rules: 19 JavaScript/TypeScript, 11 Python) with a manifest at `rules/manifest.json`. Authorship, clean-room process and rule inventory are recorded in [`docs/rules/PROVENANCE.md`](../rules/PROVENANCE.md).
- `sastEngine` accepts `auto`, `opengrep` or `semgrep`. `auto` tries Opengrep first, then Semgrep. An explicit value requires that binary.
- `bundledRules` defaults to `true`. Setting it to `false` runs only `customSemgrepRules`; with no local rules the SAST step is skipped. There is no registry fallback.
- `customSemgrepRules` remains a target-local path passed as an extra `--config`. It is not a registry name.
- `lib/sast.mjs` builds the argv with local absolute config directories only. It refuses `--config=auto`, `p/`, `r/`, `http(s):`, `git+` and `file:` config values. It deletes `SEMGREP_RULES` from the child environment.
- When Semgrep is the engine, SecGate passes `--metrics=off` and `--disable-version-check`, and sets `SEMGREP_SEND_METRICS=off`.
- The scanner slot remains `semgrep`; findings keep `tool: "semgrep"` and `check_id` as the signature. `scanners.semgrep: false` disables the slot even when Opengrep would run. This preserves the report schema, gate logic, demotion rules and golden snapshots.
- Engine identity, engine version, rule-pack version and rules digest are returned by `runSast` and printed only with `--debug`. They are not new JSON or SARIF fields.
- `rules/` is included in the npm `files` allowlist. `test/sast.mjs` guards the packaged manifest, MIT metadata and rule count.
- `lib/sast.mjs` is a reusable deep import for hosts that want to pin an engine binary and local rule directories without invoking the CLI.

## Consequences

### Positive

- Default SAST needs no network and no registry account.
- The user gets a known, versioned rule set with a reproducible digest.
- SecGate controls the license of the rules it ships: MIT, with no redistribution ambiguity.
- A host application can reuse the SAST module with explicit local paths.
- The engine remains replaceable: the rule DSL is shared, and the slot and report shape stay stable.

### Negative

- The bundled pack is smaller than the Semgrep Registry. Coverage is intentionally high-signal JavaScript/TypeScript and Python, not broad language coverage.
- Stelnyx now owns rule quality, false-positive tuning and tests. `customSemgrepRules` is the escape hatch for missing languages or project-specific patterns.
- The CLI still carries the `semgrep` scanner name for backward compatibility, even when Opengrep runs. User-facing docs call it the SAST slot.
- CI currently installs Semgrep but not Opengrep. The fallback keeps CI working; installing Opengrep there is a separate operational change.

### Neutral

- Opengrep's binary is LGPL-2.1, is not vendored and is installed by the user. SecGate does not claim that any engine has no telemetry beyond what primary documentation states.
- Network behavior of the other scanners (npm audit, osv-scanner, Trivy) is unchanged.
- Historical registry-based prose remains in old changelog entries and ADR-0006 as history, not as current behavior.

## Alternatives Considered

### Keep `--config=auto`

Rejected. It requires network access, depends on registry state, and keeps the rule-license question in the default path.

### Ship a snapshot of Semgrep-maintained rules

Rejected. The Semgrep Rules License does not allow redistribution in the npm package. Older rule snapshots have their own restrictions and are not a clean licensing answer.

### Bundle only Opengrep and drop Semgrep

Rejected for now. Semgrep is already installed in the current CI and many users have it on `PATH`. A fallback preserves compatibility while Opengrep adoption grows.

### Write a full language-agnostic rule engine

Rejected. It is a much larger project than orchestration and would not improve the gate. The shared rule DSL and two compatible engines already provide the needed execution layer.

## References

- [`docs/rules/PROVENANCE.md`](../rules/PROVENANCE.md)
- [`docs/coverage.md`](../coverage.md)
- [`docs/licensing.md`](../licensing.md)
- [`lib/sast.mjs`](../../lib/sast.mjs)
- [`rules/manifest.json`](../../rules/manifest.json)
- [ADR-0006](0006-no-hosted-semgrep-registry-rules.md): no hosted Semgrep registry rules
- Opengrep license: <https://raw.githubusercontent.com/opengrep/opengrep/main/LICENSE> (LGPL-2.1, verified 2026-12-03)
- Semgrep licensing: <https://docs.semgrep.dev/licensing>
