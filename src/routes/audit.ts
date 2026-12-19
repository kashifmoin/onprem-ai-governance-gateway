import { z } from "zod";
import { HttpError, sendJson } from "../http/context.js";
import { requireRole } from "../http/middleware.js";
import type { Router } from "../http/router.js";

const AuditQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(500).optional(),
  actorId: z.string().min(1).max(128).optional(),
  action: z.string().min(1).max(128).optional(),
  outcome: z.enum(["allow", "deny", "error"]).optional()
});

export function registerAuditRoutes(router: Router): void {
  router.register("GET", "/api/v1/audit/logs", (ctx) => {
    requireRole(ctx, ["admin", "auditor"]);

    const queryObj = Object.fromEntries(ctx.url.searchParams.entries());
    const parsed = AuditQuerySchema.safeParse(queryObj);
    if (!parsed.success) {
      throw new HttpError(400, "VALIDATION_ERROR", "Invalid audit log filter parameters.", parsed.error.flatten());
    }

    const events = ctx.deps.store.listAuditEvents(parsed.data);
    sendJson(ctx.res, 200, {
      count: events.length,
      events
    });
  });

  router.register("GET", "/api/v1/audit/verify", (ctx) => {
    requireRole(ctx, ["admin", "auditor"]);
    const verification = ctx.deps.store.verifyAuditIntegrity();
    sendJson(ctx.res, verification.valid ? 200 : 409, verification);
  });
}
