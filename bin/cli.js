#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { scanProject } from "../src/scanner.js";

const version = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../package.json"), "utf8")
).version;

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) {
  console.log(`vite-agent-cred-guard v${version}
Scan Vite projects for CVE-2026-140097, unsafe --host/allowedHosts configs, and _sw_rpc agent-credential backdoors.

Usage:
  npx vite-agent-cred-guard [options]

Options:
  --cwd <path>   Directory to scan (default: current working directory)
  --json         Emit machine-readable JSON
  --strict       Exit 1 on medium findings too (default: exit 1 on high/critical)
  -h, --help     Show help
  -v, --version  Show version`);
  process.exit(0);
}
if (args.includes("--version") || args.includes("-v")) {
  console.log(version);
  process.exit(0);
}

const jsonMode = args.includes("--json");
const strictMode = args.includes("--strict");
const cwdIdx = args.indexOf("--cwd");
const targetDir = cwdIdx !== -1 && args[cwdIdx + 1] ? resolve(args[cwdIdx + 1]) : process.cwd();

const result = scanProject(targetDir);

if (jsonMode) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(`vite-agent-cred-guard scan: ${result.cwd}`);
  if (result.viteVersions.length > 0) {
    console.log("Detected Vite:", result.viteVersions.map(v => `${v.version} (${v.source})`).join(", "));
  }
  if (result.findings.length === 0) {
    console.log("OK: No CVE-2026-140097, unsafe host exposure, or _sw_rpc indicators found.");
  } else {
    for (const f of result.findings) {
      console.log(`[${f.severity.toUpperCase()}] ${f.id} (${f.file}): ${f.title}`);
      console.log(`  Fix: ${f.remediation}`);
    }
    console.log(`Summary: ${result.summary.critical} critical, ${result.summary.high} high, ${result.summary.medium} medium`);
  }
}

const shouldFail = result.summary.critical > 0 || result.summary.high > 0 || (strictMode && result.summary.medium > 0);
process.exit(shouldFail ? 1 : 0);
