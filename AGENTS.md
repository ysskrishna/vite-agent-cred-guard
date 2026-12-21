# Working in Vite Agent Credential Guard

## Scope

This repository is a zero-dependency Node.js CLI and Vite plugin. It reports
CVE-2026-140097 (vulnerable Vite ranges), unsafe dev-server `host` and
`allowedHosts` settings, and source indicators of `_sw_rpc` backdoors and
credential paths. The plugin also rejects those probes on the Vite dev server.

It does not upgrade Vite, rewrite lockfiles, or stop credential reads outside
the dev server. Keep the scanner and the plugin free of runtime dependencies.

## Architecture

- CLI: `bin/cli.js`. Flags are `--cwd`, `--json`, `--strict`, `--help`, and
  `--version`. The version string is read from `package.json`. The process
  exits 1 on critical or high findings, and on medium findings only with
  `--strict`.
- Scanner: `src/scanner.js` exports `scanProject`. It reads Vite from
  `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock`, and falls back to
  `package.json` only when no lockfile recorded Vite. It checks
  `vite.config.ts`, `vite.config.js`, `vite.config.mjs`, `vite.config.cjs`,
  and `vite.config.mts`.
- Source walk skips `node_modules`, `.git`, `dist`, `build`, `.next`, `.nuxt`,
  `coverage`, and `.svelte-kit`. It stops at 1500 files and skips files larger
  than 512 KiB. It reads JavaScript, TypeScript, and JSON only.
- Version check: `src/semver.js`. Affected ranges are `4.0.0` to `6.4.5`
  (fixed in `6.4.6`), `7.0.0` to `7.3.7` (fixed in `7.3.8`), `8.0.0` to `8.1.6`
  (fixed in `8.1.7`), `8.2.0` to `8.2.4` (fixed in `8.2.5`), and `8.3.0` to
  `8.3.6` (fixed in `8.3.7`). `8.1.7` and `8.2.5` are not affected.
- Plugin: `src/plugin.js` exports `viteAgentCredGuard`. Options are `strict`
  and `allowNonLoopback`. The plugin uses `enforce: "pre"`. It warns, or throws
  when `strict` is set, if `server.host` is `true`, `0.0.0.0`, or `::`, or if
  `server.allowedHosts` is `true`. Middleware returns 403 for `/_sw_rpc` and
  for non-loopback requests whose URL contains `__vite-browser-external` or
  `__vite-optional-peer-dep`.
- Public entry: `src/index.js` and `src/index.d.ts`.

## Checks

Requires Node.js 18 or newer. There is no install step.

```sh
npm test
```

That runs `node --test test/*.test.mjs`. CI (`.github/workflows/ci.yml`) runs
the same command on Node.js 18, 20, and 22.

## Releases

The package version lives in `package.json`. Put shipped notes under a dated
version heading in `CHANGELOG.md`, and work in progress under `## [Unreleased]`.
`.github/workflows/publish.yml` validates full version tags and publishes to npm.
Do not tag or publish unless the maintainer asks. Security reports follow `SECURITY.md`.
