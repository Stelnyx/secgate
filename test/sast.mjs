#!/usr/bin/env node
// Reusable SAST module: engine selection, local-only argv, digest and confinement.

import fs from "fs";
import os from "os";
import path from "path";

import { CONFIG_DEFAULTS } from "../lib/config.mjs";
import { runSemgrep } from "../lib/scanners.mjs";
import {
  BUNDLED_RULES_DIR,
  SastSkipError,
  buildSastArgs,
  rulesDigest,
  runSast
} from "../lib/sast.mjs";

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  ok  ${name}`);
    passed++;
  } catch (e) {
    console.log(`  FAIL ${name}`);
    console.log(`       ${e.message}`);
    failed++;
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}
function assertEq(a, b, msg) {
  if (a !== b) throw new Error(`${msg}: expected ${JSON.stringify(b)}, got ${JSON.stringify(a)}`);
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), "secgate-sast-"));
const target = path.join(root, "target");
const rulesDir = path.join(root, "rules");
const outside = path.join(root, "outside");
fs.mkdirSync(target, { recursive: true });
fs.mkdirSync(rulesDir, { recursive: true });
fs.mkdirSync(outside, { recursive: true });
fs.writeFileSync(path.join(target, "app.js"), "eval(input);\n");
fs.writeFileSync(path.join(rulesDir, "manifest.json"), JSON.stringify({ version: "1.0.0" }));
fs.writeFileSync(path.join(rulesDir, "a.yaml"), "rules: []\n");
fs.writeFileSync(path.join(outside, "outside.yaml"), "rules: []\n");
try { fs.symlinkSync(outside, path.join(target, "escape")); } catch {}

const PAYLOAD = JSON.stringify({
  results: [{
    check_id: "stelnyx.js.security.eval-dynamic-input",
    path: "app.js",
    start: { line: 1, col: 1 },
    end: { line: 1, col: 12 },
    extra: { severity: "ERROR", message: "dynamic eval" }
  }],
  errors: []
});

function makeRunner(calls) {
  return async (binary, args, opts) => {
    calls.push({ binary, args, env: opts.env });
    if (args[0] === "--version") {
      return { stdout: "test-engine 9.9.9\n", stderr: "", error: null, timedOut: false };
    }
    return { stdout: PAYLOAD, stderr: "", error: null, timedOut: false };
  };
}

function depsWith(available, calls) {
  return {
    env: { PATH: "/usr/bin:/bin", SEMGREP_RULES: "p/registry" },
    toolExists: (name) => available.includes(name),
    runToolAsync: makeRunner(calls)
  };
}

console.log("\nSecGate SAST module tests");
console.log("-------------------------");

await test("built argv has no registry reference and pins Semgrep network flags", () => {
  const args = buildSastArgs({
    engineName: "semgrep",
    target,
    configDirs: [rulesDir],
    timeoutMs: 5_000,
    excludePatterns: ["test/**"]
  });
  assert(!args.some(a => /^--config=(auto|p\/|r\/)/i.test(a)), "no registry config");
  assert(!args.some(a => /^(https?:|git\+|file:)/i.test(a)), "no URL argument");
  assert(!args.some(a => /semgrep\.dev|opengrep\.dev/i.test(a)), "no registry host");
  assert(args.includes("--metrics=off"), "metrics off");
  assert(args.includes("--disable-version-check"), "version check off");
  assert(args.includes("--json"), "json output");
  assert(args.includes("--timeout=5"), "timeout in seconds");
  assert(args.includes(`--config=${rulesDir}`), "local rules dir");
});

await test("auto prefers Opengrep and returns local findings plus metadata", async () => {
  const calls = [];
  const result = await runSast({ target, rulesDir, deps: depsWith(["opengrep", "semgrep"], calls) });
  assertEq(result.engine, "opengrep", "engine");
  assertEq(result.engineVersion, "test-engine 9.9.9", "engine version");
  assertEq(result.rulesVersion, "1.0.0", "rules version");
  assertEq(result.rulesDigest, rulesDigest([rulesDir]), "rules digest");
  assertEq(result.findings.length, 1, "one finding");
  assertEq(result.findings[0].severity, "HIGH", "ERROR normalizes to HIGH");
  const scan = calls.find(c => c.args[0] === "scan");
  assert(scan.args.includes(`--config=${fs.realpathSync(rulesDir)}`), "local config passed");
  assert(!scan.args.some(a => /^--config=(auto|p\/|r\/)/i.test(a)), "no registry config");
  assert(!Object.hasOwn(scan.env, "SEMGREP_RULES"), "inherited rule env removed");
  assert(!scan.args.includes("--metrics=off"), "no Semgrep-only flags on Opengrep");
});

await test("auto falls back to Semgrep with metrics and version checks disabled", async () => {
  const calls = [];
  const result = await runSast({ target, rulesDir, deps: depsWith(["semgrep"], calls) });
  assertEq(result.engine, "semgrep", "engine");
  const scan = calls.find(c => c.args[0] === "scan");
  assert(scan.args.includes("--metrics=off"), "metrics off");
  assert(scan.args.includes("--disable-version-check"), "version check off");
  assertEq(scan.env.SEMGREP_SEND_METRICS, "off", "metrics env off");
  assertEq(scan.env.SEMGREP_ENABLE_VERSION_CHECK, "false", "version env off");
});

await test("explicit engineBinary is used as given", async () => {
  const binary = path.join(root, "pinned-engine");
  fs.writeFileSync(binary, "#!/bin/sh\nexit 0\n");
  fs.chmodSync(binary, 0o755);
  const calls = [];
  const result = await runSast({
    target,
    rulesDir,
    engine: "semgrep",
    engineBinary: binary,
    deps: depsWith([], calls)
  });
  assertEq(result.engine, "semgrep", "engine");
  assert(calls.every(c => c.binary === binary), "all calls use pinned binary");
});

await test("bundledRules:false skips with no local rules and accepts an explicit dir", async () => {
  const calls = [];
  let skipped = false;
  try {
    await runSast({
      target,
      engine: "opengrep",
      bundledRules: false,
      deps: depsWith(["opengrep"], calls)
    });
  } catch (err) {
    skipped = err instanceof SastSkipError && /no local SAST rules/.test(err.message);
  }
  assert(skipped, "skipped instead of fetching rules");
  assertEq(calls.length, 0, "no engine call");

  const result = await runSast({
    target,
    engine: "opengrep",
    bundledRules: false,
    extraRulesDir: rulesDir,
    deps: depsWith(["opengrep"], [])
  });
  assertEq(result.findings.length, 1, "extra local rules ran");
});

await test("customSemgrepRules symlink escaping target is rejected", async () => {
  const calls = [];
  const config = {
    ...CONFIG_DEFAULTS,
    scanners: { ...CONFIG_DEFAULTS.scanners },
    sastEngine: "opengrep",
    bundledRules: false,
    customSemgrepRules: "escape"
  };
  const savedWarn = console.warn;
  const warnings = [];
  console.warn = (...args) => warnings.push(args.join(" "));
  let result;
  try {
    result = await runSemgrep(target, config, () => {}, null, depsWith(["opengrep"], calls));
  } finally {
    console.warn = savedWarn;
  }
  assertEq(result.status, "skipped", "status");
  assert(/no local SAST rules/.test(result.skipReason), "reason");
  assert(warnings.some(w => /escapes target/.test(w)), "warning emitted");
  assertEq(calls.length, 0, "engine never called with escaped rules");
});

await test("two identical runs are byte-identical and digest changes with content", async () => {
  const a = await runSast({ target, rulesDir, deps: depsWith(["opengrep"], []) });
  const b = await runSast({ target, rulesDir, deps: depsWith(["opengrep"], []) });
  assertEq(JSON.stringify(a), JSON.stringify(b), "module output identical");
  const before = rulesDigest([rulesDir]);
  fs.writeFileSync(path.join(rulesDir, "a.yaml"), "rules: [] # changed\n");
  assert(rulesDigest([rulesDir]) !== before, "digest tracks rule bytes");
  fs.writeFileSync(path.join(rulesDir, "a.yaml"), "rules: []\n");
});

await test("bundled rule pack ships in the npm tarball", () => {
  const pkg = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert(pkg.files.includes("rules/"), "package.json files allowlist includes rules/");
  const manifest = JSON.parse(fs.readFileSync(path.join(BUNDLED_RULES_DIR, "manifest.json"), "utf8"));
  assertEq(manifest.license, "MIT", "rule pack license");
  const rules = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.ya?ml$/i.test(entry.name)) rules.push(full);
    }
  };
  walk(BUNDLED_RULES_DIR);
  assert(rules.length >= 30, `expected at least 30 rules, found ${rules.length}`);
});

try { fs.rmSync(root, { recursive: true, force: true }); } catch {}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
