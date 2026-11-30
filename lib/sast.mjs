import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { DEFAULT_TOOL_TIMEOUT_MS, parseToolJson, runToolAsync, toolExists } from "./utils.mjs";

export const BUNDLED_RULES_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "rules"
);

const ENGINE_ORDER = ["opengrep", "semgrep"];
const VALID_ENGINES = new Set(["auto", ...ENGINE_ORDER]);
const SECRET_RE = /(secret|credential|password|token|api[_-]?key|hardcoded)/i;
const SECRET_CWES = ["CWE-798", "CWE-259", "CWE-321", "CWE-522"];
const SEMGREP_TIER = {
  ERROR: "HIGH",
  WARNING: "MEDIUM",
  INFO: "LOW",
  NOTE: "LOW"
};

export class SastSkipError extends Error {
  constructor(message) {
    super(message);
    this.name = "SastSkipError";
  }
}

export class SastScanError extends Error {
  constructor(message, findings = []) {
    super(message);
    this.name = "SastScanError";
    this.findings = findings;
  }
}

function defaultDeps() {
  return {
    env: process.env,
    toolExists,
    runToolAsync,
    readFileSync: fs.readFileSync,
    readdirSync: fs.readdirSync,
    statSync: fs.statSync,
    realpathSync: fs.realpathSync
  };
}

export function semgrepSeverity(r) {
  const base = SEMGREP_TIER[(r.extra?.severity || "").toUpperCase()] || "MEDIUM";

  const meta = r.extra?.metadata || {};
  const category = String(meta.category || "").toLowerCase();
  const checkId = String(r.check_id || "");
  const cweArr = []
    .concat(meta.cwe || [])
    .concat(meta.owasp || [])
    .map(x => String(x));

  const isSecret =
    (category === "security" && SECRET_RE.test(checkId + " " + JSON.stringify(meta))) ||
    cweArr.some(c => SECRET_CWES.some(sc => c.toUpperCase().includes(sc)));

  return isSecret ? "CRITICAL" : base;
}

function engineLabel(name) {
  return name === "opengrep" ? "Opengrep" : "Semgrep";
}

function resolveEngine({ engine = "auto", engineBinary }, deps) {
  if (engineBinary !== undefined && engineBinary !== null && engineBinary !== "") {
    if (!path.isAbsolute(engineBinary)) {
      throw new SastSkipError(`engineBinary must be an absolute path: ${engineBinary}`);
    }
    let executable = false;
    try {
      executable = deps.statSync(engineBinary).isFile();
    } catch {
      executable = false;
    }
    if (!executable) throw new SastSkipError(`engineBinary not found: ${engineBinary}`);
    const inferred = path.basename(engineBinary).startsWith("opengrep") ? "opengrep" : "semgrep";
    return { name: engine === "auto" ? inferred : engine, binary: engineBinary };
  }

  if (engine === "auto") {
    for (const name of ENGINE_ORDER) {
      if (deps.toolExists(name, deps.env)) return { name, binary: name };
    }
    throw new SastSkipError("neither opengrep nor semgrep found on PATH");
  }

  if (!VALID_ENGINES.has(engine)) throw new SastSkipError(`unknown SAST engine: ${engine}`);
  if (!deps.toolExists(engine, deps.env)) throw new SastSkipError(`${engine} not found on PATH`);
  return { name: engine, binary: engine };
}

function ruleDir(dir, label, deps) {
  if (!dir) return null;
  if (!path.isAbsolute(dir)) throw new SastSkipError(`${label} must be an absolute path: ${dir}`);
  try {
    if (!deps.statSync(dir).isDirectory()) throw new Error("not a directory");
    return deps.realpathSync(dir);
  } catch {
    throw new SastSkipError(`${label} not found: ${dir}`);
  }
}

function targetDir(target, deps) {
  const abs = path.resolve(target);
  try {
    if (!deps.statSync(abs).isDirectory()) throw new Error("not a directory");
    return abs;
  } catch {
    throw new SastSkipError(`target not found: ${abs}`);
  }
}

function collectRuleFiles(dir, deps, found = []) {
  for (const entry of deps.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) collectRuleFiles(full, deps, found);
    else if (entry.isFile() && /\.(ya?ml)$/i.test(entry.name)) found.push(full);
  }
  return found;
}

function readRulesVersion(dir, deps) {
  if (!dir) return "0.0.0";
  const manifest = path.join(dir, "manifest.json");
  try {
    const data = JSON.parse(deps.readFileSync(manifest, "utf-8"));
    return typeof data.version === "string" ? data.version : "0.0.0";
  } catch {
    return "0.0.0";
  }
}

/** Sha256 over sorted relative rule paths plus the hash of each file's bytes. */
export function rulesDigest(ruleDirs, deps = defaultDeps()) {
  const hash = crypto.createHash("sha256");
  const rows = [];
  ruleDirs.forEach((dir, index) => {
    for (const file of collectRuleFiles(dir, deps)) {
      const rel = path.relative(dir, file).split(path.sep).join("/");
      const contentHash = crypto.createHash("sha256").update(deps.readFileSync(file)).digest("hex");
      rows.push({ rel: ruleDirs.length > 1 ? `${index}/${rel}` : rel, contentHash });
    }
  });
  rows.sort((a, b) => a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0);
  for (const row of rows) hash.update(`${row.rel}\0${row.contentHash}\n`);
  return hash.digest("hex");
}

export function buildSastArgs({ engineName, target, configDirs, timeoutMs = DEFAULT_TOOL_TIMEOUT_MS, excludePatterns = [] }) {
  const args = ["scan"];
  for (const dir of configDirs) args.push(`--config=${dir}`);
  args.push("--json");
  if (engineName === "semgrep") args.push("--metrics=off", "--disable-version-check");
  const seconds = Math.max(1, Math.ceil(timeoutMs / 1000));
  args.push(`--timeout=${seconds}`);
  for (const pattern of excludePatterns) args.push(`--exclude=${pattern}`);
  args.push(target);
  return args;
}

function assertLocalArgs(args) {
  for (const arg of args) {
    if (!/^--config=/.test(arg)) continue;
    const value = arg.slice("--config=".length);
    if (/^(auto|p\/|r\/)/i.test(value) || /^(https?:|git\+|file:)/i.test(value)) {
      throw new SastScanError(`refusing remote SAST config: ${value}`);
    }
  }
}

function safeEnv(env, engineName) {
  const childEnv = { ...env };
  delete childEnv.SEMGREP_RULES;
  if (engineName === "semgrep") {
    childEnv.SEMGREP_SEND_METRICS = "off";
    childEnv.SEMGREP_ENABLE_VERSION_CHECK = "false";
  }
  return childEnv;
}

function processFailure(label, result, okCodes = []) {
  const err = result.error;
  if (!err) return null;
  if (typeof err.code === "string") return `${label} could not run (${err.code})`;
  if (err.signal) return `${label} terminated by signal ${err.signal}`;
  if (typeof err.code === "number" && !okCodes.includes(err.code)) return `${label} exited with code ${err.code}`;
  return `${label} failed: ${err.message || "unknown error"}`;
}

function toFindings(data) {
  return (data.results || []).map(r => ({
    tool: "semgrep",
    type: "code",
    severity: semgrepSeverity(r),
    signature: r.check_id,
    message: r.extra?.message,
    file: r.path ?? null,
    line: r.start?.line ?? null,
    col: r.start?.col ?? null,
    endLine: r.end?.line ?? null,
    fixableBy: "manual"
  }));
}

export async function runSast(options = {}) {
  const deps = { ...defaultDeps(), ...(options.deps || {}) };
  const engine = resolveEngine(options, deps);
  const target = targetDir(options.target, deps);

  const bundled = options.bundledRules === false ? null : ruleDir(options.rulesDir, "rulesDir", deps);
  const extra = ruleDir(options.extraRulesDir, "extraRulesDir", deps);
  const configDirs = [bundled, extra].filter(Boolean);
  if (!configDirs.length) throw new SastSkipError("no local SAST rules configured");

  const args = buildSastArgs({
    engineName: engine.name,
    target,
    configDirs,
    timeoutMs: options.timeoutMs ?? DEFAULT_TOOL_TIMEOUT_MS,
    excludePatterns: options.excludePatterns || []
  });
  assertLocalArgs(args);

  const childEnv = safeEnv(deps.env, engine.name);
  const label = engineLabel(engine.name);
  const versionResult = await deps.runToolAsync(engine.binary, ["--version"], {
    env: childEnv,
    timeout: 15_000
  });
  const engineVersion = versionResult.error
    ? "unknown"
    : String(versionResult.stdout || "").trim().split("\n")[0].slice(0, 100);

  const result = await deps.runToolAsync(engine.binary, args, {
    env: childEnv,
    timeout: options.timeoutMs ?? DEFAULT_TOOL_TIMEOUT_MS
  });
  if (result.timedOut) {
    throw new SastScanError(`${label} timed out after ${Math.round((options.timeoutMs ?? DEFAULT_TOOL_TIMEOUT_MS) / 1000)}s - result inconclusive`);
  }
  const failure = processFailure(label, result, [1]);
  if (failure) throw new SastScanError(failure);

  let data;
  try {
    data = parseToolJson(label, result.stdout, null);
  } catch (err) {
    throw new SastScanError(`${label} returned invalid JSON: ${err.message}`);
  }
  const findings = toFindings(data);
  const fatal = (data.errors || []).find(e => e && e.level === "error");
  if (fatal) {
    const message = String(fatal.message || "unknown error").split("\n")[0].slice(0, 200);
    throw new SastScanError(`${label} reported an error: ${message}`, findings);
  }

  return {
    findings,
    engine: engine.name,
    engineVersion,
    rulesVersion: readRulesVersion(bundled, deps),
    rulesDigest: rulesDigest(configDirs, deps)
  };
}
