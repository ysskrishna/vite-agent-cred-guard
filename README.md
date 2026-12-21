# vite-agent-cred-guard

Zero-dependency CLI and Vite plugin that audits projects for **CVE-2026-140097** (GHSA-p4f5-76q4-ffq7), unsafe `--host` / `allowedHosts: true` dev-server exposure, and **`_sw_rpc`** backdoors targeting AI coding agent credentials (Claude Code, Codex, cloud keys).

## Quick Start (CLI)

```bash
npx vite-agent-cred-guard
# Machine-readable JSON for CI:
npx vite-agent-cred-guard --json --strict
```

## Runtime Vite Plugin

```ts
import { defineConfig } from "vite";
import { viteAgentCredGuard } from "vite-agent-cred-guard";

export default defineConfig({
  plugins: [viteAgentCredGuard({ strict: false })],
});
```

## What It Checks
1. **CVE-2026-140097 lockfile ranges:** Flags Vite `4.0.0–6.4.5`, `7.0.0–7.3.7`, and `8.0.0–8.3.6` across `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and `package.json`.
2. **Unsafe network exposure:** Flags `vite --host` / `0.0.0.0` scripts and `host: true` / `allowedHosts: true` in `vite.config.*`.
3. **`_sw_rpc` & agent-credential indicators:** Flags `_sw_rpc` routes, `__vite-browser-external` / `__vite-optional-peer-dep` probes, and suspicious reads of `~/.claude`, `.claude.json`, `~/.codex`, `~/.aws/credentials`, and `~/.config/gh/hosts.yml`.
4. **Runtime middleware guard:** Returns `403` on `/_sw_rpc` requests and blocks remote requests to `__vite-browser-external` / `__vite-optional-peer-dep`.

## License
MIT
