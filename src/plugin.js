/**
 * Runtime Vite plugin that blocks _sw_rpc backdoor probes, guards
 * CVE-2026-140097 virtual module abuse from non-loopback peers, and warns
 * (or fails fast in strict mode) when server.host is network-exposed.
 */
const LOOPBACK = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);

export function viteAgentCredGuard(options = {}) {
  const { strict = false, allowNonLoopback = false } = options;

  return {
    name: "vite-agent-cred-guard",
    enforce: "pre",
    configResolved(config) {
      const host = config.server?.host;
      const exposed = host === true || host === "0.0.0.0" || host === "::";
      const openHosts = config.server?.allowedHosts === true;
      if (exposed && !allowNonLoopback) {
        const msg = "[vite-agent-cred-guard] Vite dev server is bound to a non-loopback host (" + String(host) + "). This increases CVE-2026-140097 and credential-theft risk.";
        if (strict) throw new Error(msg);
        console.warn(msg);
      }
      if (openHosts && !allowNonLoopback) {
        const msg = "[vite-agent-cred-guard] server.allowedHosts is set to true (DNS rebinding risk).";
        if (strict) throw new Error(msg);
        console.warn(msg);
      }
    },
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const url = req.url ?? "";
        const remote = req.socket?.remoteAddress ?? "";
        const isLocal = !remote || LOOPBACK.has(remote);

        if (/\/_sw_rpc\b/i.test(url)) {
          res.statusCode = 403;
          res.end("Blocked by vite-agent-cred-guard (_sw_rpc indicator)");
          return;
        }
        if (!isLocal && /(__vite-browser-external|__vite-optional-peer-dep)/.test(url)) {
          res.statusCode = 403;
          res.end("Blocked by vite-agent-cred-guard (CVE-2026-140097 protection)");
          return;
        }
        next();
      });
    },
  };
}
