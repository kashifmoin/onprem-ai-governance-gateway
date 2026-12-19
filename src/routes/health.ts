import { sendJson } from "../http/context.js";
import type { Router } from "../http/router.js";

export function registerHealthRoutes(router: Router): void {
  router.register("GET", "/health", (ctx) => {
    sendJson(ctx.res, 200, {
      status: "ok",
      service: "onprem-ai-governance-gateway",
      timestamp: new Date().toISOString()
    });
  });

  router.register("GET", "/ready", (ctx) => {
    const storeOk = ctx.deps.store.ping();
    sendJson(ctx.res, storeOk ? 200 : 503, {
      status: storeOk ? "ready" : "degraded",
      storage: ctx.deps.store.driver,
      timestamp: new Date().toISOString()
    });
  });
}
