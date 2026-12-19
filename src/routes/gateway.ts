import { z } from "zod";
import {
  applyRateLimitHeaders,
  HttpError,
  readJsonBody,
  sendJson
} from "../http/context.js";
import { requireAuth, requireRole } from "../http/middleware.js";
import type { Router } from "../http/router.js";
import { evaluateInferencePolicy } from "../security/policyGuard.js";

const RoleEnum = z.enum(["admin", "auditor", "operator", "member"]);

const CreatePolicySchema = z.object({
  name: z.string().min(3).max(120),
  description: z.string().min(3).max(500),
  allowedModels: z.array(z.string().min(2).max(100)).min(1).max(20),
  maxPromptTokens: z.number().int().min(16).max(32768),
  maxOutputTokens: z.number().int().min(16).max(8192),
  blockPii: z.boolean().default(true),
  blockPromptInjection: z.boolean().default(true),
  allowedRoles: z.array(RoleEnum).min(1).max(4),
  enabled: z.boolean().default(true)
});

const UpdatePolicySchema = CreatePolicySchema.partial().refine(
  (obj) => Object.keys(obj).length > 0,
  "At least one field must be provided for policy update."
);

const InferSchema = z.object({
  policyId: z.string().uuid().optional(),
  model: z.string().min(2).max(100),
  prompt: z.string().min(1).max(32000),
  maxOutputTokens: z.number().int().min(1).max(8192).default(512),
  temperature: z.number().min(0).max(2).default(0.2)
});

export function registerGatewayRoutes(router: Router): void {
  router.register("GET", "/api/v1/gateway/policies", (ctx) => {
    requireAuth(ctx);
    sendJson(ctx.res, 200, { policies: ctx.deps.store.listPolicies() });
  });

  router.register("POST", "/api/v1/gateway/policies", async (ctx) => {
    const actor = requireRole(ctx, ["admin", "operator"]);
    const rawBody = await readJsonBody(ctx.req, ctx.deps.config.MAX_BODY_BYTES);
    const parsed = CreatePolicySchema.safeParse(rawBody);
    if (!parsed.success) {
      throw new HttpError(400, "VALIDATION_ERROR", "Invalid policy payload.", parsed.error.flatten());
    }

    const created = ctx.deps.store.createPolicy({
      ...parsed.data,
      createdBy: actor.sub
    });

    ctx.deps.store.appendAuditEvent({
      actorId: actor.sub,
      actorEmail: actor.email,
      actorRole: actor.role,
      action: "policy.created",
      resource: `policy:${created.id}`,
      outcome: "allow",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: {
        policyName: created.name,
        allowedModels: created.allowedModels,
        blockPii: created.blockPii,
        blockPromptInjection: created.blockPromptInjection
      }
    });

    sendJson(ctx.res, 201, { policy: created });
  });

  router.register("PATCH", "/api/v1/gateway/policies/:id", async (ctx) => {
    const actor = requireRole(ctx, ["admin", "operator"]);
    const policyId = ctx.params.id ?? "";
    const rawBody = await readJsonBody(ctx.req, ctx.deps.config.MAX_BODY_BYTES);
    const parsed = UpdatePolicySchema.safeParse(rawBody);
    if (!parsed.success) {
      throw new HttpError(400, "VALIDATION_ERROR", "Invalid policy update payload.", parsed.error.flatten());
    }

    const updated = ctx.deps.store.updatePolicy(policyId, parsed.data);
    if (!updated) {
      throw new HttpError(404, "POLICY_NOT_FOUND", `Policy '${policyId}' not found.`);
    }

    ctx.deps.store.appendAuditEvent({
      actorId: actor.sub,
      actorEmail: actor.email,
      actorRole: actor.role,
      action: "policy.updated",
      resource: `policy:${updated.id}`,
      outcome: "allow",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { updatedFields: Object.keys(parsed.data) }
    });

    sendJson(ctx.res, 200, { policy: updated });
  });

  router.register("DELETE", "/api/v1/gateway/policies/:id", (ctx) => {
    const actor = requireRole(ctx, ["admin"]);
    const policyId = ctx.params.id ?? "";
    const deleted = ctx.deps.store.deletePolicy(policyId);
    if (!deleted) {
      throw new HttpError(404, "POLICY_NOT_FOUND", `Policy '${policyId}' not found.`);
    }

    ctx.deps.store.appendAuditEvent({
      actorId: actor.sub,
      actorEmail: actor.email,
      actorRole: actor.role,
      action: "policy.deleted",
      resource: `policy:${policyId}`,
      outcome: "allow",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { policyId }
    });

    sendJson(ctx.res, 200, { deleted: true, id: policyId });
  });

  router.register("POST", "/api/v1/gateway/infer", async (ctx) => {
    const actor = requireAuth(ctx);

    const rate = ctx.deps.gatewayLimiter.consume(`gateway:${actor.sub}`);
    applyRateLimitHeaders(ctx.res, rate);
    if (!rate.allowed) {
      ctx.deps.store.appendAuditEvent({
        actorId: actor.sub,
        actorEmail: actor.email,
        actorRole: actor.role,
        action: "gateway.infer_rate_limited",
        resource: "POST /api/v1/gateway/infer",
        outcome: "deny",
        ipAddress: ctx.ipAddress,
        requestId: ctx.requestId,
        metadata: { retryAfterSeconds: rate.retryAfterSeconds }
      });
      throw new HttpError(429, "RATE_LIMIT_EXCEEDED", "Gateway inference quota exceeded. Retry later.");
    }

    const rawBody = await readJsonBody(ctx.req, ctx.deps.config.MAX_BODY_BYTES);
    const parsed = InferSchema.safeParse(rawBody);
    if (!parsed.success) {
      throw new HttpError(400, "VALIDATION_ERROR", "Invalid inference request.", parsed.error.flatten());
    }

    const policy = parsed.data.policyId
      ? ctx.deps.store.getPolicy(parsed.data.policyId)
      : ctx.deps.store.listPolicies().find((item) => item.enabled) ?? null;

    if (!policy) {
      ctx.deps.store.appendAuditEvent({
        actorId: actor.sub,
        actorEmail: actor.email,
        actorRole: actor.role,
        action: "gateway.infer_denied",
        resource: "POST /api/v1/gateway/infer",
        outcome: "deny",
        ipAddress: ctx.ipAddress,
        requestId: ctx.requestId,
        metadata: { code: "NO_ACTIVE_POLICY", requestedPolicyId: parsed.data.policyId ?? null }
      });
      throw new HttpError(403, "NO_ACTIVE_POLICY", "No active governance policy permits inference.");
    }

    const evaluation = evaluateInferencePolicy(policy, actor.role, parsed.data);
    if (!evaluation.allowed) {
      ctx.deps.store.appendAuditEvent({
        actorId: actor.sub,
        actorEmail: actor.email,
        actorRole: actor.role,
        action: "gateway.infer_blocked",
        resource: `policy:${policy.id}`,
        outcome: "deny",
        ipAddress: ctx.ipAddress,
        requestId: ctx.requestId,
        metadata: {
          code: evaluation.code,
          findings: evaluation.findings,
          model: parsed.data.model,
          estimatedPromptTokens: evaluation.estimatedPromptTokens
        }
      });
      throw new HttpError(403, evaluation.code, evaluation.reason, { findings: evaluation.findings });
    }

    const completion = await ctx.deps.inferenceProvider.complete(parsed.data);
    ctx.deps.store.appendAuditEvent({
      actorId: actor.sub,
      actorEmail: actor.email,
      actorRole: actor.role,
      action: "gateway.infer_allowed",
      resource: `policy:${policy.id}`,
      outcome: "allow",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: {
        model: completion.model,
        provider: completion.provider,
        promptTokens: completion.promptTokens,
        completionTokens: completion.completionTokens,
        latencyMs: completion.latencyMs
      }
    });

    sendJson(ctx.res, 200, {
      requestId: ctx.requestId,
      policyId: policy.id,
      model: completion.model,
      provider: completion.provider,
      output: completion.output,
      usage: {
        promptTokens: completion.promptTokens,
        completionTokens: completion.completionTokens,
        totalTokens: completion.promptTokens + completion.completionTokens
      },
      latencyMs: completion.latencyMs
    });
  });
}
