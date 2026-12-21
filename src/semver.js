/**
 * Minimal zero-dependency semver helper for CVE-2026-140097 checks.
 * Affected Vite ranges (GHSA-p4f5-76q4-ffq7 / CVE-2026-140097):
 *   - 4.0.0 <= v < 6.4.6   fixed in 6.4.6
 *   - 7.0.0 <= v < 7.3.8   fixed in 7.3.8
 *   - 8.0.0 <= v < 8.1.7   fixed in 8.1.7
 *   - 8.2.0 <= v < 8.2.5   fixed in 8.2.5
 *   - 8.3.0 <= v < 8.3.7   fixed in 8.3.7
 * 8.1.7, 8.2.5, and anything at or above 8.3.7 are not in those ranges.
 */
export function parseSemver(raw) {
  if (typeof raw !== "string") return null;
  const m = raw.trim().match(/(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?/);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre: m[4] ?? null };
}

export function compareSemver(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.pre && !b.pre) return -1;
  if (!a.pre && b.pre) return 1;
  return 0;
}

export function isVulnerableViteVersion(versionStr) {
  const v = parseSemver(versionStr);
  if (!v) return { vulnerable: false, fixedIn: null };
  // 4.0.0 .. 6.4.5 (fixed in 6.4.6)
  if (v.major >= 4 && v.major <= 6) {
    if (v.major < 6 || v.minor < 4 || (v.minor === 4 && v.patch <= 5)) {
      return { vulnerable: true, fixedIn: "6.4.6" };
    }
  }
  // 7.0.0 .. 7.3.7 (fixed in 7.3.8)
  if (v.major === 7) {
    if (v.minor < 3 || (v.minor === 3 && v.patch < 8)) {
      return { vulnerable: true, fixedIn: "7.3.8" };
    }
  }
  // Vite 8 has three separate ranges. 8.1.7 and 8.2.5 are patched releases.
  if (v.major === 8) {
    if (v.minor === 0 || (v.minor === 1 && v.patch < 7)) {
      return { vulnerable: true, fixedIn: "8.1.7" };
    }
    if (v.minor === 2 && v.patch < 5) {
      return { vulnerable: true, fixedIn: "8.2.5" };
    }
    if (v.minor === 3 && v.patch < 7) {
      return { vulnerable: true, fixedIn: "8.3.7" };
    }
  }
  return { vulnerable: false, fixedIn: null };
}
