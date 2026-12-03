# Plan: original local SAST rules, Opengrep-first engine, reusable module

Status: **implemented on `main`**; this document is the design record, not current status. See [`PROVENANCE.md`](PROVENANCE.md), [`docs/coverage.md`](../coverage.md), and [ADR-0007](../adr/0007-own-rules-opengrep.md) for the shipped behavior. One deviation: CI still installs Semgrep only, so the fallback is what runs there; installing Opengrep in CI remains a separate operational change.

Date: 2026-11-30. Branch: `feat/own-sast-rules`, based on `main` at `a3ea244` (PR #108 merged).

## 1. Prerequisite check and conventions

- `git branch -a` and `git log --oneline -n 15` were run. `origin/main` contains the public-cleanup merge `a3ea244`; local branch `feat/audit-public-cleanup` was removed by the MMP step. Branch `feat/own-sast-rules` was created from `main`.
- `CONTRIBUTING.md` requires `feat/<slug>`, `fix/<slug>`, `docs/<slug>` branches and Conventional Commits. This doc is committed as `docs: ...`; implementation commits will use `feat:` / `refactor:` / `test:` / `ci:` in the same convention. No push in Stage 1.

## 2. Scope and non-goals

**Goal:** SecGate ships original MIT rules, runs them locally with Opengrep when available (fallback: user's Semgrep binary with the same local rules), never builds a registry reference, and exposes the SAST step for a separate host application (LuxScope) to reuse with pinned absolute paths and no network.

**Preserved exactly:** scoring, severity normalization (`ERROR`→`HIGH`, `WARNING`→`MEDIUM`, `INFO`→`LOW`), CRITICAL only for hardcoded-credential-class rules, gate logic, report schema, SARIF structure, exit codes, `customSemgrepRules` (target-local only), demotion regexes in `lib/confidence.mjs`, scanner key `semgrep`, `--config=auto` removal from code paths (not from historical prose), and golden/determinism snapshots.

**Clean-room rule:** no third-party rule file, registry entry, vendored rule pack, rule ID, rule message or rule metadata was opened. Sources consulted were SecGate's own code/docs, engine `--help`, the Opengrep README/LICENSE/release metadata, and engine network/metrics documentation (not rule content). Rule ideas below come from CWE/OWASP categories, official language behavior and existing knowledge. Doubtful ideas are marked **defer** and are not in the proposed v1 pack.

## 3. Discovery findings

- `lib/scanners.mjs:365-416` (`runSemgrep`): builds `["--config=auto","--json",target]`, prepends `--config=<customSemgrepRules>` when set, parses Semgrep JSON, maps severity through `semgrepSeverity` (`SEMGREP_TIER` + secret CWE/metadata regex), then calls `addFinding` with `tool: "semgrep"`.
- `lib/config.mjs`: `CONFIG_DEFAULTS` has `scanners.semgrep: true`, `customSemgrepRules: null`, `profile`; `readConfig` confines `customSemgrepRules` to the target via `isWithinTarget`; invalid `profile` warns and falls back. No engine keys exist yet.
- `lib/confidence.mjs`: demotion regexes are display-only; untouched.
- `lib/report.mjs`: `TOOLS`, `SCANNERS`, `SCANNER_LABEL.semgrep = "Semgrep"`; scanner states/notes come from runner results. Keep labels and state shape stable.
- `docs/config.schema.json`: `additionalProperties: false`; new keys must be added explicitly. `customSemgrepRules` currently describes the registry fallback; that description must be corrected in Stage 4.
- `docs/adr/0006-...`, `docs/coverage.md`, `docs/aggregation.md`, `README.md:102,114,118,124,128` and `docs/index.html:280,287,316-318` all describe the current registry fetch; Stage 4 updates them without touching golden contracts.
- Tests: scanner subprocesses are stubbed by prepending a temp `PATH` dir with a fake `semgrep` script (`test/suppression.mjs:63-76` and similar). Because `auto` will prefer Opengrep, those non-golden stubs must add an `opengrep` stub emitting the same JSON **or** set `sastEngine: "semgrep"` in the stub config. No change to `test/golden-secgate.mjs` or `test/determinism.mjs`.
- `.github/actions/install-scanners/action.yml` pins Semgrep 1.187.0 (PyPI), Gitleaks v8.21.2, osv-scanner v2.3.5, Trivy v0.76.2. Add Opengrep here; do not alter existing flags/outputs.
- `package.json`: `"main": "secgate.js"`, `"bin": {"secgate":"secgate.js"}`, **no `exports` map**. `files` includes `lib/` but not `rules/`; Stage 3 adds `rules/` and excludes fixtures. Because there is no `exports` map today, adding one now would hide existing deep imports (`@stelnyx/secgate/lib/...`). Safest option: **do not add `exports`**; publish `lib/sast.mjs` as a deep import and document it. If an export map is ever wanted, enumerate every current deep path and ship it as a breaking change.
- `npm test` chain includes `test/engine.mjs`, `test/determinism.mjs` and `test/golden-secgate.mjs`; `npm run check` = `check:deps` + `lint` + `test`.

## 4. Engine verification (local, 2026-11-30)

| Item | Verified value | How |
|------|----------------|-----|
| Opengrep version | `2.1.0` | `$HOME/.local/bin/opengrep --version` |
| Opengrep source | https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_osx_arm64 (+ `.cert`, `.sig`) | GitHub releases API, published 2026-11-25T14:54:41Z |
| Opengrep signature | `Verified OK` | `cosign verify-blob --cert ... --signature ... --certificate-identity-regexp 'https://github.com/opengrep/opengrep.+' --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'` |
| Opengrep binary SHA-256 | `0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd` | `shasum -a 256` on the downloaded osx_arm64 asset after signature verification |
| Cosign version/source | `v3.1.6`, `cosign-darwin-arm64` | GitHub release; SHA-256 `0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba` from `cosign_checksums.txt`, verified before install |
| Install location | `$HOME/.local/bin/opengrep` (outside repo) | `install -m 755`; `~/.local/bin` is on PATH |
| Opengrep license | **LGPL-2.1** — **VERIFIED** by reading https://raw.githubusercontent.com/opengrep/opengrep/main/LICENSE (`GNU LESSER GENERAL PUBLIC LICENSE, Version 2.1, February 1999`; library notice at lines 476-479) | direct read, 2026-11-30 |
| Semgrep local version | `1.157.0` | `semgrep --version` (`/opt/homebrew/bin/semgrep`; printed a newer-version notice) |
| Semgrep CI pin | `1.187.0` | existing `.github/actions/install-scanners/action.yml:11-12` |

Opengrep is a separate process; no engine binary or engine source will be vendored into the npm package. The MIT license applies only to SecGate and to the original rule YAML we author.

## 5. Flag matrix (from `--help`, 2026-11-30)

| Capability | Opengrep 2.1.0 | Semgrep 1.157.0 CLI | Notes / source |
|------------|----------------|---------------------|----------------|
| Scan subcommand | `opengrep scan` (implicit when first arg is a flag) | `semgrep scan` (implicit when first arg is a flag) | `opengrep --help`, `semgrep --help`; official command list https://opengrep.dev/docs/commands.html accessed 2026-11-30 |
| Local rules path | `-f/-c/--config=VAL`: YAML file, directory of `.yml/.yaml`, URL, git URL, or registry name | `-f/-c/--config=VAL` (absent `SEMGREP_RULES` env): YAML file, directory, URL, or registry name | We will always pass explicit absolute local directories; child env `SEMGREP_RULES` deleted. https://opengrep.dev/docs/flags/flags/config.html and `semgrep scan --help` |
| JSON output | `--json`, `--json-output=VAL` | `--json`, `--json-output=VAL` | Both help outputs; SecGate consumes stdout JSON as today |
| SARIF | `--sarif`, `--sarif-output=VAL` | `--sarif`, `--sarif-output=VAL` | Both help outputs; SecGate keeps its own SARIF writer, no schema change |
| Timeout | `--timeout=DOUBLE` | `--timeout=...` | Both help outputs; CLI converts `timeoutMs` to seconds as today |
| Exclude | `--exclude=PATTERN` (repeatable; root anchoring documented) | `--exclude=PATTERN` (repeatable) | Both help outputs; https://opengrep.dev/docs/flags/exclude.html accessed 2026-11-30 |
| Rule validation / tests | `opengrep validate <dir>` and `opengrep test <dir>`; `scan --validate`, `scan --test` also present | `semgrep validate`, `semgrep test` (help labels them experimental); `scan --validate`, `scan --test` present | Exact invocation re-checked with `--help` in Stage 3 before use. Opengrep help links to semgrep.dev rule-testing docs; that page was **not** opened under clean-room. |
| Metrics / telemetry flags | No `--metrics`, telemetry or version-check flag in `opengrep 2.1.0 --help` / `scan --help` | `--metrics=off`, `--metrics=auto`, `--metrics=on`; `--disable-version-check` / `--enable-version-check (absent SEMGREP_ENABLE_VERSION_CHECK env)` | `semgrep scan --help`; https://opengrep.dev/docs/flags.html and https://opengrep.dev/docs/environment.html accessed 2026-11-30 |
| Network/env surface | Env page lists `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `CI`, `OPENGREP_APP_URL`, logging vars; no metrics variable documented | Help warns `--config auto` logs in to the registry; version check contacts Semgrep servers; metrics default `auto` sends only when registry/login is used | https://opengrep.dev/docs/environment.html, https://semgrep.dev/docs/metrics, both accessed 2026-11-30 |

### Network and telemetry claims — what may be stated

- **VERIFIED (Semgrep):** https://semgrep.dev/docs/metrics (accessed 2026-11-30) says local config files produce no metrics; registry configs enable metrics; `--metrics off` disables them; source code and private rules are never sent as metrics. `semgrep scan --help` verifies `--metrics=off` and `--disable-version-check`. Stage 2 will pass both flags and delete `SEMGREP_RULES`.
- **VERIFIED (Opengrep docs/help):** self-contained signed binaries (https://github.com/opengrep/opengrep/blob/main/README.md), local `--config` supports files/directories, CLI help exposes no metrics/version-check flag, env docs list no metrics variable.
- **UNVERIFIED:** that Opengrep emits no telemetry at all. The primary docs do not make that claim. Stage 2 will say only "no registry reference in argv; no network observed in the isolated test", never "Opengrep has no telemetry" unless a primary source is found and recorded with a URL/date.
- **UNVERIFIED:** that a closed-proxy test proves a binary cannot bypass proxies. It is behavioral evidence at a point in time, not a formal guarantee. Document it as such.

## 6. Engine-selection design

1. `runSast` resolves the engine in this order: explicit `engineBinary` → `engine` value → `auto` = `opengrep` on PATH, else `semgrep` on PATH. `auto` never consults the registry.
2. Explicit `engine: "opengrep" | "semgrep"` requires that binary; if absent → scanner state `skipped`, note naming the requested engine. `auto` with neither → skipped note: "SAST skipped: neither opengrep nor semgrep found on PATH".
3. Both engines receive the same local rule directories. With `bundledRules: false` and no `extraRulesDir`/`customSemgrepRules`, the step is skipped with a note; there is no registry fallback.
4. The report scanner key stays `semgrep` for backward compatibility. `scanners.semgrep: false` continues to disable the step.
5. Engine identity/version, rule pack version and digest are returned by `runSast`. To keep golden/determinism snapshots untouched, they are printed only under `--debug`; no new fields are added to findings, summary, JSON report or SARIF. Missing-engine notes are the only state-text change and name both engines in `auto` mode.
6. Output parsing reuses the current severity mapping and finding shape; `semgrepSeverity` semantics stay identical (including the secret-class CRITICAL rule). Result ordering remains engine-output order, then existing aggregation sort.

## 7. Config keys (Stage 2)

| Key | Type / default | Validation | Behavior |
|-----|----------------|-----------|----------|
| `sastEngine` | `"auto"` | enum `auto|opengrep|semgrep`; invalid warns and falls back like `profile` | Selects engine. Not a target-policy key, but CLI reads it from `.secgate.config.json`; explicit module args always win. |
| `bundledRules` | `true` | boolean; invalid warns and falls back | When false, do not pass the bundled `rules/` dir; only `customSemgrepRules` / `extraRulesDir` may be used. |

`docs/config.schema.json`, `.secgate.config.example.json`, `lib/config.mjs` defaults and the README config table are updated together. `customSemgrepRules` keeps its current meaning: a local file/dir inside the target, passed unchanged relative to SecGate's cwd.

## 8. Reusable module contract (Stage 2)

`lib/sast.mjs` exports:

```js
runSast({
  target,                  // absolute project directory
  engine = "auto",         // "auto" | "opengrep" | "semgrep"
  rulesDir,                // absolute bundled rules directory (host may pin)
  extraRulesDir,           // absolute additional local rules directory
  timeoutMs,               // same budget semantics as today
  engineBinary,            // optional absolute path to a pinned engine binary
  bundledRules = true,     // false => omit rulesDir
  debugFn                  // optional logger, used only for metadata/debug
}) -> {
  findings,                // SecGate-shaped finding inputs; tool remains "semgrep"
  engine,                  // resolved name
  engineVersion,           // from `<engine> --version`
  rulesVersion,            // from rules/manifest.json
  rulesDigest              // sha256 of sorted relative rule paths + contents
}
```

- No network access and no registry reference: argv contains only `--config=<absolute local dir>`, `--json`, `--timeout=<seconds>`, optional `--exclude`/`--config=<extra local dir>`, and the target. Tests assert the built argv never contains `auto`, `p/`, `r/`, `://`, `semgrep.dev`, `opengrep.dev` or any `http`/`git+` reference.
- No reading outside `target` plus the explicitly supplied rule dirs: resolve and `realpath` both, reject `..` and symlink escapes. The engine binary itself is executed, not read by SecGate. Engine-internal file access is not controlled by SecGate — **UNVERIFIED** beyond the behavioral network test.
- `rulesDigest` = sha256 over lines `${relativePath}\0${fileBytesHex}\n`, sorted by relative path; include `rulesVersion` from `rules/manifest.json`. Deterministic across machines for the same bytes.
- CLI `runSemgrep` becomes a thin adapter: check `config.scanners.semgrep`, call `runSast`, feed returned findings into `addFinding`, map the module's error/skip states to today's tool states, keep exit codes unchanged.
- Package exports: no `exports` map exists; do not add one. Document deep import `@stelnyx/secgate/lib/sast.mjs`. Revisit an export map only as a breaking change that enumerates all current deep paths.

## 9. Tests and CI changes (Stage 2 + Stage 4)

Stage 2 tests (new `test/sast.mjs`, plus non-golden stub updates):

- Engine order: `engineBinary` > explicit engine > `auto` (opengrep first, semgrep fallback), and both-missing skip note.
- Built argv never contains registry/URL tokens; assert on an injected fake runner, no real engine needed.
- `bundledRules:false` passes only local extra/custom rules, or skips if none.
- `customSemgrepRules` outside target is rejected; symlink escape rejected; absolute `rulesDir`/`extraRulesDir` accepted for host use.
- Two runs on identical input produce byte-identical module output; report JSON/HTML byte identity still covered by unchanged `test/determinism.mjs`.
- Real-engine test skips visibly when no engine is installed and runs in CI. Prove no network with `HTTP(S)_PROXY=http://127.0.0.1:1` (and `ALL_PROXY` same on Linux) and assert success; on Linux CI use `unshare -n` if available. The other four scanners keep their network behavior; only the SAST module is isolated.
- Stub-based tests get an `opengrep` stub emitting the same JSON (or set `sastEngine: "semgrep"`); golden and determinism snapshots are **not** edited.

Stage 4 CI:

- `install-scanners`: add Opengrep `v2.1.0` for Linux x86_64 from the official release, verify with Cosign (or a verified checksum if no signature is available for that asset), pin the verifier itself; keep Semgrep and the other three scanners unchanged. Record exact SHA/checksum after verification; no invented values.
- Add a CI step that runs `node test/sast.mjs` with the isolated network setup; do not change `.github/actions/secgate` inputs/outputs.
- `npm pack --dry-run --json` must show `rules/**/*.yaml` and `rules/manifest.json`, and no fixtures.

## 10. Rule pack proposal (v1 = 30 rules; 4 deferred)

Columns: proposed ID (all original, `stelnyx.*`), language(s), CWE / OWASP 2021, SecGate severity and rule `severity`/confidence, description, TP idea / FP idea. `ERROR`→HIGH, `WARNING`→MEDIUM, `INFO`→LOW; CRITICAL only for the two hardcoded-credential rules.

| ID | Lang | CWE / OWASP | SecGate sev (engine sev, confidence) | Detects | TP / FP test idea |
|----|------|-------------|--------------------------------------|---------|-------------------|
| `stelnyx.js.security.eval-dynamic-input` | JS/TS | CWE-95 / A03 | HIGH (`ERROR`, high) | `eval()` or `new Function()` with non-literal argument | TP `eval(req.body.code)`; FP `eval("1+1")` |
| `stelnyx.js.security.vm-dynamic-script` | JS/TS | CWE-95 / A03 | HIGH (`ERROR`, high) | `vm.runInNewContext`/`runInThisContext` with request-derived script | TP `vm.runInNewContext(q.script)`; FP static script constant |
| `stelnyx.js.security.exec-concat` | JS/TS | CWE-78 / A03 | HIGH (`ERROR`, high) | `child_process.exec` with `+`/template interpolation | TP `exec("ls " + req.query.p)`; FP `execFile("ls",[p])` |
| `stelnyx.js.security.spawn-shell-option` | JS/TS | CWE-78 / A03 | HIGH (`ERROR`, medium) | `spawn`/`execFile` with `shell:true` and dynamic command | TP `spawn(cmd,{shell:true})`; FP `spawn("ls",[p])` |
| `stelnyx.js.security.sql-string-build` | JS/TS | CWE-89 / A03 | HIGH (`ERROR`, high) | Query call receiving concatenated/templated SQL | TP `db.query("..."+req.params.id)`; FP `db.query("... WHERE id=?",[id])` |
| `stelnyx.js.security.path-traversal-request` | JS/TS | CWE-22 / A01 | HIGH (`ERROR`, high) | `path.join`/`resolve` with direct request input | TP `join(base, q.file)`; FP allowlisted basename map |
| `stelnyx.js.security.inner-html-dynamic` | JS/TS | CWE-79 / A03 | HIGH (`ERROR`, high) | `innerHTML` assignment from non-literal value | TP `el.innerHTML = user.bio`; FP `el.textContent = bio` |
| `stelnyx.js.security.dangerous-inner-html` | JS/TS/React | CWE-79 / A03 | HIGH (`ERROR`, high) | `dangerouslySetInnerHTML` with dynamic `__html` | TP `{__html: post.body}`; FP sanitized helper call or static string |
| `stelnyx.js.security.ssrf-fetch-request` | JS/TS | CWE-918 / A10 | HIGH (`ERROR`, medium) | `fetch`/`axios` with request-controlled URL | TP `fetch(req.body.url)`; FP fixed base URL + allowlisted path |
| `stelnyx.js.security.open-redirect` | JS/TS/Express | CWE-601 / A01 | MEDIUM (`WARNING`, high) | `res.redirect` with raw request value | TP `res.redirect(q.next)`; FP allowlist comparison |
| `stelnyx.js.security.cors-wildcard-credentials` | JS/TS/Express | CWE-942 / A05 | MEDIUM (`WARNING`, high) | `origin:true`/`"*"` combined with `credentials:true` | TP `cors({origin:true,credentials:true})`; FP explicit origin list |
| `stelnyx.js.security.tls-verification-off` | JS/TS | CWE-295 / A02 | HIGH (`ERROR`, high) | `rejectUnauthorized:false` in HTTPS options | TP `request({rejectUnauthorized:false})`; FP default TLS |
| `stelnyx.js.security.weak-password-hash` | JS/TS | CWE-327,916 / A02 | HIGH (`ERROR`, medium) | MD5/SHA-1 used on a password field | TP `createHash("md5").update(password)`; FP `createHash("sha256").update(file)` |
| `stelnyx.js.security.math-random-token` | JS/TS | CWE-338 / A02 | HIGH (`ERROR`, medium) | `Math.random()` used for token/session/nonce names | TP `const token = Math.random().toString(36)`; FP `randomBytes(32).toString("hex")` |
| `stelnyx.js.security.jwt-decode-as-auth` | JS/TS | CWE-347 / A07 | HIGH (`ERROR`, medium) | `jwt.decode` used where verification is expected | TP `const user = jwt.decode(header)`; FP `jwt.verify(token, key)` |
| `stelnyx.js.security.hardcoded-client-secret` | JS/TS | CWE-798 / A07 | CRITICAL (`ERROR`, high) | Literal assigned to secret-looking const in client-side file | TP `const API_KEY = "sk_live_..."`; FP `process.env.API_KEY` or `"example"` placeholder |
| `stelnyx.js.security.insecure-cookie-flags` | JS/TS/Express | CWE-614,1004 / A05 | MEDIUM (`WARNING`, medium) | `res.cookie` with `httpOnly:false` or missing secure flags in server code | TP `res.cookie("sid",v,{httpOnly:false})`; FP explicit `{httpOnly:true,secure:true,sameSite:"strict"}` |
| `stelnyx.js.security.next-public-secret` | JS/TS/Next | CWE-200 / A05 | HIGH (`ERROR`, medium) | `NEXT_PUBLIC_*` name containing secret/token/key markers | TP `NEXT_PUBLIC_SERVICE_ROLE_KEY`; FP `NEXT_PUBLIC_API_URL` |
| `stelnyx.js.security.vite-secret-exposure` | JS/TS/Vite | CWE-200 / A05 | HIGH (`ERROR`, medium) | `import.meta.env.VITE_*` secret-looking name | TP `VITE_STRIPE_SECRET`; FP `VITE_APP_NAME` |
| `stelnyx.py.security.eval-dynamic-input` | Python | CWE-95 / A03 | HIGH (`ERROR`, high) | `eval()` with request-derived string | TP `eval(request.args["x"])`; FP `ast.literal_eval(value)` |
| `stelnyx.py.security.os-system-dynamic` | Python | CWE-78 / A03 | HIGH (`ERROR`, high) | `os.system` with concatenation/template | TP `os.system("ping " + host)`; FP `subprocess.run(["ping", host])` |
| `stelnyx.py.security.subprocess-shell-true` | Python | CWE-78 / A03 | HIGH (`ERROR`, medium) | `subprocess.*` with `shell=True` and variable command | TP `subprocess.run(cmd, shell=True)`; FP list args, `shell=False` |
| `stelnyx.py.security.sql-string-build` | Python | CWE-89 / A03 | HIGH (`ERROR`, high) | `execute` with concatenated/templated SQL | TP `cur.execute("SELECT ..."+uid)`; FP parameter tuple |
| `stelnyx.py.security.path-traversal-request` | Python | CWE-22 / A01 | HIGH (`ERROR`, high) | `open`/`send_file` with `os.path.join(base, request...)` | TP `open(join(base,q.f))`; FP allowlisted filename |
| `stelnyx.py.security.unsafe-yaml-load` | Python | CWE-502 / A08 | HIGH (`ERROR`, high) | `yaml.load` without a safe loader | TP `yaml.load(request.data)`; FP `yaml.safe_load(...)` |
| `stelnyx.py.security.unsafe-pickle-load` | Python | CWE-502 / A08 | HIGH (`ERROR`, high) | `pickle.loads`/`load` on request/file data | TP `pickle.loads(request.data)`; FP `json.loads(...)` |
| `stelnyx.py.security.tls-verification-off` | Python | CWE-295 / A02 | HIGH (`ERROR`, high) | `verify=False` in HTTP client call | TP `requests.get(url, verify=False)`; FP default verification |
| `stelnyx.py.security.weak-password-hash` | Python | CWE-916 / A02 | HIGH (`ERROR`, medium) | MD5/SHA-1 on password bytes | TP `hashlib.md5(pw.encode()).hexdigest()`; FP `pbkdf2_hmac`/`bcrypt` |
| `stelnyx.py.security.flask-debug-run` | Python/Flask | CWE-489 / A05 | MEDIUM (`WARNING`, high) | `app.run(debug=True)` | TP `app.run(debug=True)`; FP debug behind explicit dev-env guard |
| `stelnyx.py.security.django-debug-true` | Python/Django | CWE-489 / A05 | MEDIUM (`WARNING`, high) | `DEBUG = True` in settings | TP `DEBUG = True`; FP `DEBUG = env.bool("DEBUG", default=False)` |
| `stelnyx.py.security.jwt-signature-off` | Python | CWE-347 / A07 | HIGH (`ERROR`, high) | JWT decode with verification disabled / `alg` none | TP `options={"verify_signature":False}`; FP `jwt.decode(..., algorithms=["HS256"])` |
| `stelnyx.py.security.hardcoded-service-secret` | Python | CWE-798 / A07 | CRITICAL (`ERROR`, high) | Literal assigned to secret-looking name | TP `SERVICE_ROLE_KEY = "..."`, FP `os.environ[...]` or placeholder |
| `stelnyx.py.security.server-template-injection` | Python/Flask | CWE-1336 / A03 | HIGH (`ERROR`, medium) | `render_template_string` with request-derived template | TP `render_template_string(q.tpl)`; FP static `render_template("page.html")` |

Deferred (not in v1, marked `defer` in source comments if revisited):

| Idea | Why defer |
|------|-----------|
| Generic "debug mode enabled" JS entrypoint rule | Too many legit dev scripts; no reliable production-entrypoint signal without project context. |
| Generic "secret-looking constant" without filename/namespace context | FP rate too high; v1 limits to explicit client env names or explicit secret-looking literals in known client files. |
| SQL built in an arbitrary template variable later passed to a query | Needs cross-function taint we have not validated against our negatives; v1 requires the concat at the query call. |
| Open redirect via framework-agnostic `Location` header string | Noisy without the framework sink; v1 covers Express/Flask redirect calls only. |

Fixtures live outside the published package under `test/fixtures/sast/<rule>/` with `ruleid:`-annotated positives (minimum 2) and `ok:`-annotated negatives (minimum 2, one realistic safe pattern). Stage 3 validates with `opengrep validate <dir>` and `opengrep test <dir>` after re-checking their `--help`; a small Node test is the fallback if a flag is unavailable. Batches of about 8 rules, full suite after each; tighten or drop on FP.

## 11. Documentation, provenance and notices (Stage 3-4)

- `docs/rules/PROVENANCE.md`: clean-room process, authorship (Stelnyx), MIT license for the rules, explicit statement that no third-party rule content was used, and the list of allowed sources (CWE/OWASP descriptions, official language/framework docs, own knowledge). Engine docs were read for flags/licensing only.
- `README.md`, `docs/coverage.md`, `docs/aggregation.md`, `docs/index.html`: SAST step uses local rules with no registry fetch; Semgrep fallback uses the same local rules; npm/osv/Trivy network use unchanged; replace "determinism" absolutes with the existing "given identical scanner output…" contract plus pinned rules/engine metadata in `--debug`.
- `docs/adr/0007-own-rules-opengrep.md`: supersedes/extends 0006 — context (registry license blocks hosted use), decision (own MIT rules + Opengrep-first + local-only Semgrep fallback), consequences (smaller coverage by design; hosted use no longer blocked by Semgrep Rules License), trade-offs (rule maintenance, lower coverage, LGPL engine as external process).
- `THIRD_PARTY_NOTICES.md` and `docs/licensing.md`: engines are external processes, not bundled; bundled rules are original MIT; `customSemgrepRules` rules carry their own license; Opengrep LGPL-2.1 marked VERIFIED with the LICENSE URL/date.
- `CHANGELOG.md` Unreleased: Added bundled rules / engine selection / reusable SAST module; Changed no registry config, smaller default coverage by design. No version bump.

## 12. Open questions for approval

1. Hosted-use legality for LGPL Opengrep as an external process still needs legal review; this plan does not make that claim.
2. Should `bundledRules:false` remain settable from a scanned repo's `.secgate.config.json`, or be host-only? Current plan follows the task: config key with default true; explicit module args override.
3. Is the proposed 30-rule v1 pack the right coverage/size, or should we start with the ~24 highest-signal rules and defer the env-secret and cookie rules?
4. LuxScope consumption will use a deep import (no `exports` map). Confirm that is acceptable for the private host app.
5. Opengrep "no telemetry" remains UNVERIFIED; if a primary source is required for docs, we must find it or keep the weaker network-test wording.

**STOP — no implementation until `approved`.**
