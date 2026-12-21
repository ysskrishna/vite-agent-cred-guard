export interface Finding {
  id: string;
  severity: "critical" | "high" | "medium";
  file: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface ScanResult {
  cwd: string;
  viteVersions: { source: string; version: string }[];
  findings: Finding[];
  summary: { critical: number; high: number; medium: number; total: number };
}

export function scanProject(cwd?: string): ScanResult;
export function isVulnerableViteVersion(versionStr: string): { vulnerable: boolean; fixedIn: string | null };
export function viteAgentCredGuard(options?: { strict?: boolean; allowNonLoopback?: boolean }): {
  name: string;
  enforce: "pre";
  configResolved(config: any): void;
  configureServer(server: any): void;
};
