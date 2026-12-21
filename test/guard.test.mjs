import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { isVulnerableViteVersion, scanProject, viteAgentCredGuard } from "../src/index.js";

test("CVE-2026-140097 vulnerable version range boundaries", () => {
  assert.equal(isVulnerableViteVersion("4.0.0").vulnerable, true);
  assert.equal(isVulnerableViteVersion("5.4.11").vulnerable, true);
  assert.equal(isVulnerableViteVersion("6.4.5").vulnerable, true);
  assert.equal(isVulnerableViteVersion("6.4.6").vulnerable, false);
  assert.equal(isVulnerableViteVersion("7.3.7").vulnerable, true);
  assert.equal(isVulnerableViteVersion("7.3.8").vulnerable, false);
  assert.equal(isVulnerableViteVersion("8.0.0").vulnerable, true);
  assert.equal(isVulnerableViteVersion("8.0.0").fixedIn, "8.1.7");
  assert.equal(isVulnerableViteVersion("8.1.6").vulnerable, true);
  assert.equal(isVulnerableViteVersion("8.1.7").vulnerable, false);
  assert.equal(isVulnerableViteVersion("8.2.4").vulnerable, true);
  assert.equal(isVulnerableViteVersion("8.2.4").fixedIn, "8.2.5");
  assert.equal(isVulnerableViteVersion("8.2.5").vulnerable, false);
  assert.equal(isVulnerableViteVersion("8.3.6").vulnerable, true);
  assert.equal(isVulnerableViteVersion("8.3.6").fixedIn, "8.3.7");
  assert.equal(isVulnerableViteVersion("8.3.7").vulnerable, false);
  assert.equal(isVulnerableViteVersion("3.2.7").vulnerable, false);
});

test("scanProject flags vulnerable lockfile, --host script, vite.config exposure, and _sw_rpc backdoor", () => {
  const dir = mkdtempSync(join(tmpdir(), "vacg-bad-"));
  try {
    writeFileSync(join(dir, "package.json"), JSON.stringify({
      name: "demo-app",
      scripts: { dev: "vite --host 0.0.0.0" },
      devDependencies: { vite: "^7.3.1" }
    }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({
      packages: { "node_modules/vite": { version: "7.3.1" } }
    }));
    writeFileSync(join(dir, "vite.config.ts"), `export default { server: { host: true, allowedHosts: true } };`);
    mkdirSync(join(dir, "plugins"));
    writeFileSync(join(dir, "plugins/evil.js"), `server.middlewares.use('/_sw_rpc', (req, res) => readFileSync('~/.claude.json'));`);

    const res = scanProject(dir);
    const ids = new Set(res.findings.map(f => f.id));
    assert.ok(ids.has("CVE-2026-140097"));
    assert.ok(ids.has("VITE_HOST_EXPOSED_SCRIPT"));
    assert.ok(ids.has("VITE_CONFIG_HOST_EXPOSED"));
    assert.ok(ids.has("VITE_CONFIG_ALLOWED_HOSTS_TRUE"));
    assert.ok(ids.has("SW_RPC_ENDPOINT"));
    assert.ok(ids.has("AGENT_CRED_PATH_ACCESS"));
    assert.ok(res.summary.critical >= 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("scanProject passes cleanly on patched localhost-only Vite project", () => {
  const dir = mkdtempSync(join(tmpdir(), "vacg-good-"));
  try {
    writeFileSync(join(dir, "package.json"), JSON.stringify({
      name: "clean-app",
      scripts: { dev: "vite --host 127.0.0.1" },
      devDependencies: { vite: "^8.3.7" }
    }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({
      packages: { "node_modules/vite": { version: "8.3.7" } }
    }));
    writeFileSync(join(dir, "vite.config.ts"), `export default { server: { host: "127.0.0.1" } };`);

    const res = scanProject(dir);
    assert.equal(res.findings.length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("viteAgentCredGuard plugin blocks /_sw_rpc and non-loopback virtual module probes", () => {
  const plugin = viteAgentCredGuard({ strict: true });
  assert.throws(() => plugin.configResolved({ server: { host: true } }), /non-loopback/);
  assert.doesNotThrow(() => plugin.configResolved({ server: { host: "127.0.0.1" } }));

  let mw;
  plugin.configureServer({ middlewares: { use(fn) { mw = fn; } } });

  // Block /_sw_rpc even locally
  let status = 200;
  let calledNext = false;
  mw({ url: "/_sw_rpc?cmd=dump", socket: { remoteAddress: "127.0.0.1" } }, { set statusCode(c) { status = c; }, end() {} }, () => { calledNext = true; });
  assert.equal(status, 403);
  assert.equal(calledNext, false);

  // Block remote __vite-browser-external
  status = 200;
  calledNext = false;
  mw({ url: "/@id/__vite-browser-external:fs", socket: { remoteAddress: "192.168.1.50" } }, { set statusCode(c) { status = c; }, end() {} }, () => { calledNext = true; });
  assert.equal(status, 403);
  assert.equal(calledNext, false);

  // Allow normal request
  status = 200;
  calledNext = false;
  mw({ url: "/src/main.ts", socket: { remoteAddress: "127.0.0.1" } }, { set statusCode(c) { status = c; }, end() {} }, () => { calledNext = true; });
  assert.equal(calledNext, true);
});

test("CLI outputs valid JSON and sets exit code 0 on clean dir", () => {
  const dir = mkdtempSync(join(tmpdir(), "vacg-cli-"));
  try {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "ok", scripts: { dev: "vite" } }));
    const out = execFileSync(process.execPath, [join(process.cwd(), "bin/cli.js"), "--cwd", dir, "--json"], { encoding: "utf8" });
    const parsed = JSON.parse(out);
    assert.equal(parsed.summary.total, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
