# Vite Agent Credential Guard

[![CI](https://github.com/ysskrishna/vite-agent-cred-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/ysskrishna/vite-agent-cred-guard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/vite-agent-cred-guard.svg?style=flat-square)](https://www.npmjs.com/package/vite-agent-cred-guard)
[![npm downloads](https://img.shields.io/npm/dm/vite-agent-cred-guard.svg?style=flat-square)](https://www.npmjs.com/package/vite-agent-cred-guard)
[![Context7](https://img.shields.io/badge/Context7-docs-18181B)](https://context7.com/ysskrishna/vite-agent-cred-guard)
[![Ask DeepWiki](https://img.shields.io/badge/DeepWiki-ask-18181B)](https://deepwiki.com/ysskrishna/vite-agent-cred-guard)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/ysskrishna/vite-agent-cred-guard/blob/main/LICENSE)
[![Author site](https://img.shields.io/badge/author-ysskrishna.space-informational)](https://ysskrishna.space)

Zero-dependency CLI and Vite plugin that audits projects for **CVE-2026-140097** (GHSA-p4f5-76q4-ffq7), unsafe `--host` / `allowedHosts: true` dev-server exposure, and **`_sw_rpc`** backdoors targeting AI coding agent credentials (Claude Code, Codex, cloud keys).

## Features

- **CVE-2026-140097 lockfile ranges.** Flags Vite `4.0.0` to `6.4.5` (fixed in `6.4.6`), `7.0.0` to `7.3.7` (fixed in `7.3.8`), `8.0.0` to `8.1.6` (fixed in `8.1.7`), `8.2.0` to `8.2.4` (fixed in `8.2.5`), and `8.3.0` to `8.3.6` (fixed in `8.3.7`) in `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and `package.json`. `8.1.7` and `8.2.5` are not flagged.
- **Unsafe network exposure.** Flags `vite --host` / `0.0.0.0` scripts and `host: true` / `allowedHosts: true` in `vite.config.*`.
- **`_sw_rpc` and credential-path indicators.** Flags `_sw_rpc` routes, `__vite-browser-external` / `__vite-optional-peer-dep` probes, and reads of `~/.claude`, `.claude.json`, `~/.codex`, `~/.aws/credentials`, and `~/.config/gh/hosts.yml`.
- **Runtime middleware guard.** Returns `403` on `/_sw_rpc` requests and blocks remote requests to `__vite-browser-external` / `__vite-optional-peer-dep`.

## Installation

Requires Node.js 18 or newer. There are no package dependencies.

```bash
npm i -D vite-agent-cred-guard
```

## Usage

Scan the current directory, or another project with `--cwd`. `--json` prints the scan result. `--strict` also fails the process when a medium finding is present. By default the process exits 1 only for high and critical findings.

```bash
npx vite-agent-cred-guard
npx vite-agent-cred-guard --json --strict
npx vite-agent-cred-guard --cwd /path/to/project
```

Add the Vite plugin in the application config. `strict: true` throws instead of warning when the dev server is network-exposed. `allowNonLoopback: true` skips those host checks.

```ts
import { defineConfig } from "vite";
import { viteAgentCredGuard } from "vite-agent-cred-guard";

export default defineConfig({
  plugins: [viteAgentCredGuard({ strict: false })],
});
```

## Development

```bash
git clone https://github.com/ysskrishna/vite-agent-cred-guard.git
cd vite-agent-cred-guard
npm test
node bin/cli.js --help
```

`npm test` runs `node --test test/*.test.mjs`. CI runs the same command on Node.js 18, 20, and 22.

## Project links

- [Source code](https://github.com/ysskrishna/vite-agent-cred-guard)
- [npm package](https://www.npmjs.com/package/vite-agent-cred-guard)
- [Issue tracker](https://github.com/ysskrishna/vite-agent-cred-guard/issues)
- [Changelog](CHANGELOG.md)

## Built and maintained by

Vite Agent Credential Guard is built and maintained by:

| | Name | GitHub | Role |
|---|------|--------|------|
| <img src="https://github.com/ysskrishna.png?size=120" width="60" height="60" alt="Y. Siva Sai Krishna"> | **Y. Siva Sai Krishna** | [@ysskrishna](https://github.com/ysskrishna) | Creator |

## Changelog

See [CHANGELOG](CHANGELOG.md) for release history.

## Support

If you find this tool helpful:

- ⭐ Star the repository
- 🐛 [Report issues](https://github.com/ysskrishna/vite-agent-cred-guard/issues)
- 🔀 Submit pull requests
- 💝 [Sponsor on GitHub](https://github.com/sponsors/ysskrishna)

## License

MIT © [Y. Siva Sai Krishna](https://github.com/ysskrishna) - see [LICENSE](LICENSE) for details.

---

<p align="left">
  <a href="https://github.com/ysskrishna">Author's GitHub</a> •
  <a href="https://linkedin.com/in/ysskrishna">Author's LinkedIn</a> •
  <a href="https://ysskrishna.space">Author's site</a> •
  <a href="https://github.com/ysskrishna/vite-agent-cred-guard/issues">Report Issues</a>
</p>
