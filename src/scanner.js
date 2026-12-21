import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { isVulnerableViteVersion } from "./semver.js";

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".nuxt", "coverage", ".svelte-kit"]);

const BACKDOOR_RULES = [
  {
    id: "SW_RPC_ENDPOINT",
    severity: "critical",
    regex: /_sw_rpc/i,
    title: "Suspicious _sw_rpc dev-server backdoor indicator",
    remediation: "Inspect the file immediately. Lupovis disclosed active _sw_rpc Vite middleware backdoors targeting AI coding agent credentials.",
  },
  {
    id: "VITE_VIRTUAL_RCE_PROBE",
    severity: "high",
    regex: /(__vite-browser-external|__vite-optional-peer-dep)/,
    title: "Reference to CVE-2026-140097 virtual module vector",
    remediation: "Check that this reference is legitimate Vite internals and not an exploit payload or malicious plugin.",
  },
  {
    id: "AGENT_CRED_PATH_ACCESS",
    severity: "high",
    regex: /((~|\$HOME|homedir\(\))[^\n]{0,40}(\.claude|\.codex|\.aws\/credentials|\.config\/gh\/hosts\.yml)|\.claude\.json)/,
    title: "Direct reference to AI coding agent or cloud credential path",
    remediation: "Dev servers and Vite plugins should not read ~/.claude, ~/.codex, ~/.aws/credentials, or gh CLI tokens.",
  },
];

function safeRead(filePath) {
  try {
    return readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function collectFiles(rootDir, maxFiles = 1500) {
  const out = [];
  function walk(dir) {
    if (out.length >= maxFiles) return;
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      if (out.length >= maxFiles) return;
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) walk(join(dir, ent.name));
      } else if (ent.isFile()) {
        if (/\.(js|mjs|cjs|ts|mts|cts|jsx|tsx|json)$/i.test(ent.name)) {
          const full = join(dir, ent.name);
          try {
            if (statSync(full).size <= 512 * 1024) out.push(full);
          } catch {}
        }
      }
    }
  }
  walk(rootDir);
  return out;
}

function extractViteVersions(cwd) {
  const found = [];

  // 1. package-lock.json
  const pkgLockPath = join(cwd, "package-lock.json");
  const pkgLockRaw = safeRead(pkgLockPath);
  if (pkgLockRaw) {
    try {
      const lock = JSON.parse(pkgLockRaw);
      const v1 = lock.packages?.["node_modules/vite"]?.version;
      if (v1) found.push({ source: "package-lock.json", version: v1 });
      const v2 = lock.dependencies?.vite?.version;
      if (v2 && v2 !== v1) found.push({ source: "package-lock.json", version: v2 });
    } catch {}
  }

  // 2. pnpm-lock.yaml
  const pnpmRaw = safeRead(join(cwd, "pnpm-lock.yaml"));
  if (pnpmRaw) {
    const matches = new Set();
    for (const m of pnpmRaw.matchAll(/(?:^|\s|['"\/])vite@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/gm)) {
      matches.add(m[1]);
    }
    for (const ver of matches) found.push({ source: "pnpm-lock.yaml", version: ver });
  }

  // 3. yarn.lock
  const yarnRaw = safeRead(join(cwd, "yarn.lock"));
  if (yarnRaw) {
    const m = yarnRaw.match(/^"?vite@[^\n]+\n\s+version\s+"?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"?/m);
    if (m) found.push({ source: "yarn.lock", version: m[1] });
  }

  // 4. package.json fallback (only if no lockfile had vite)
  if (found.length === 0) {
    const pkgRaw = safeRead(join(cwd, "package.json"));
    if (pkgRaw) {
      try {
        const pkg = JSON.parse(pkgRaw);
        const ver = pkg.devDependencies?.vite ?? pkg.dependencies?.vite;
        if (ver) found.push({ source: "package.json", version: ver });
      } catch {}
    }
  }

  return found;
}

export function scanProject(cwd = process.cwd()) {
  const findings = [];

  // 1. Check Vite version for CVE-2026-140097
  const viteVersions = extractViteVersions(cwd);
  for (const item of viteVersions) {
    const check = isVulnerableViteVersion(item.version);
    if (check.vulnerable) {
      findings.push({
        id: "CVE-2026-140097",
        severity: "critical",
        file: item.source,
        title: `Vulnerable Vite version ${item.version} (CVE-2026-140097 / GHSA-p4f5-76q4-ffq7)`,
        detail: `Detected vite ${item.version} in ${item.source}. Unauthenticated RCE via __vite-browser-external / __vite-optional-peer-dep when dev server is network-exposed.`,
        remediation: `Upgrade vite to ${check.fixedIn} or newer.`,
      });
    }
  }

  // 2. Audit package.json scripts for --host exposure
  const pkgPath = join(cwd, "package.json");
  const pkgRaw = safeRead(pkgPath);
  if (pkgRaw) {
    try {
      const pkg = JSON.parse(pkgRaw);
      for (const [name, cmd] of Object.entries(pkg.scripts ?? {})) {
        if (typeof cmd !== "string") continue;
        if (/\bvite\b/.test(cmd) && /(--host\b(?!\s+(127\.0\.0\.1|localhost|::1))|-H\s+(0\.0\.0\.0|::))/.test(cmd)) {
          findings.push({
            id: "VITE_HOST_EXPOSED_SCRIPT",
            severity: "high",
            file: "package.json",
            title: `npm script "${name}" exposes Vite dev server to the network`,
            detail: `Script "${name}": ${cmd}`,
            remediation: "Bind Vite strictly to localhost (127.0.0.1) unless behind an authenticated tunnel.",
          });
        }
      }
    } catch {}
  }

  // 3. Audit vite.config.* for host: true / 0.0.0.0 / allowedHosts: true
  const configNames = ["vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.cjs", "vite.config.mts"];
  for (const cfg of configNames) {
    const cfgPath = join(cwd, cfg);
    if (!existsSync(cfgPath)) continue;
    const content = safeRead(cfgPath) ?? "";
    if (/\bhost\s*:\s*(true|['"](0\.0\.0\.0|::)['"])/.test(content)) {
      findings.push({
        id: "VITE_CONFIG_HOST_EXPOSED",
        severity: "high",
        file: cfg,
        title: `${cfg} binds Vite dev server to all interfaces (host: true / 0.0.0.0)`,
        detail: "Non-loopback binding exposes Vite dev endpoints and CVE-2026-140097 to LAN/network attackers.",
        remediation: "Remove host: true / 0.0.0.0 or restrict to '127.0.0.1'.",
      });
    }
    if (/\ballowedHosts\s*:\s*true\b/.test(content)) {
      findings.push({
        id: "VITE_CONFIG_ALLOWED_HOSTS_TRUE",
        severity: "medium",
        file: cfg,
        title: `${cfg} disables Host header checks (allowedHosts: true)`,
        detail: "allowedHosts: true weakens DNS rebinding protection on the Vite dev server.",
        remediation: "Use an explicit allowlist of trusted hostnames instead of allowedHosts: true.",
      });
    }
  }

  // 4. Scan project source & config files for _sw_rpc & agent credential theft patterns
  const files = collectFiles(cwd);
  for (const full of files) {
    const rel = relative(cwd, full);
    if (rel === "package-lock.json") continue;
    const content = safeRead(full);
    if (!content) continue;
    for (const rule of BACKDOOR_RULES) {
      if (rule.regex.test(content)) {
        findings.push({
          id: rule.id,
          severity: rule.severity,
          file: rel,
          title: rule.title,
          detail: `Matched ${rule.id} indicator in ${rel}`,
          remediation: rule.remediation,
        });
      }
    }
  }

  const summary = {
    critical: findings.filter(f => f.severity === "critical").length,
    high: findings.filter(f => f.severity === "high").length,
    medium: findings.filter(f => f.severity === "medium").length,
    total: findings.length,
  };

  return { cwd, viteVersions, findings, summary };
}
