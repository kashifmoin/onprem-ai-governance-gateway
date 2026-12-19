import { z } from "zod";
import {
  applyRateLimitHeaders,
  HttpError,
  readJsonBody,
  sendJson
} from "../http/context.js";
import { requireAuth, requireRole } from "../http/middleware.js";
import type { Router } from "../http/router.js";
import { signAccessToken } from "../security/jwt.js";
import { hashPassword, verifyDummyPassword, verifyPassword } from "../security/password.js";
import { toPublicUser } from "../store/interface.js";

const LoginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(256)
});

const CreateUserSchema = z.object({
  email: z.string().email().max(254),
  displayName: z.string().min(2).max(120),
  role: z.enum(["admin", "auditor", "operator", "member"]),
  department: z.string().min(2).max(80),
  password: z.string().min(12, "Password must be at least 12 characters").max(256)
});

export function registerAuthRoutes(router: Router): void {
  router.register("POST", "/api/v1/auth/login", async (ctx) => {
    const rate = ctx.deps.authLimiter.consume(`auth:${ctx.ipAddress}`);
    applyRateLimitHeaders(ctx.res, rate);
    if (!rate.allowed) {
      ctx.deps.store.appendAuditEvent({
        actorId: null,
        actorEmail: null,
        actorRole: null,
        action: "auth.login_rate_limited",
        resource: "POST /api/v1/auth/login",
        outcome: "deny",
        ipAddress: ctx.ipAddress,
        requestId: ctx.requestId,
        metadata: { retryAfterSeconds: rate.retryAfterSeconds }
      });
      throw new HttpError(429, "RATE_LIMIT_EXCEEDED", "Too many authentication attempts. Retry later.");
    }

    const rawBody = await readJsonBody(ctx.req, ctx.deps.config.MAX_BODY_BYTES);
    const parsed = LoginSchema.safeParse(rawBody);
    if (!parsed.success) {
      throw new HttpError(400, "VALIDATION_ERROR", "Invalid login payload.", parsed.error.flatten());
    }

    const normalizedEmail = parsed.data.email.trim().toLowerCase();
    const user = ctx.deps.store.findUserByEmail(normalizedEmail);
    if (!user || !user.active) {
      verifyDummyPassword(parsed.data.password);
      ctx.deps.store.appendAuditEvent({
        actorId: null,
        actorEmail: normalizedEmail,
        actorRole: null,
        action: "auth.login_failed",
        resource: "POST /api/v1/auth/login",
        outcome: "deny",
        ipAddress: ctx.ipAddress,
        requestId: ctx.requestId,
        metadata: { reason: "invalid_credentials" }
      });
      throw new HttpError(401, "INVALID_CREDENTIALS", "Invalid email or password.");
    }

    const valid = verifyPassword(parsed.data.password, user.passwordHash);
    if (!valid) {
      ctx.deps.store.appendAuditEvent({
        actorId: user.id,
        actorEmail: user.email,
        actorRole: user.role,
        action: "auth.login_failed",
        resource: "POST /api/v1/auth/login",
        outcome: "deny",
        ipAddress: ctx.ipAddress,
        requestId: ctx.requestId,
        metadata: { reason: "invalid_credentials" }
      });
      throw new HttpError(401, "INVALID_CREDENTIALS", "Invalid email or password.");
    }

    const signed = signAccessToken(
      {
        sub: user.id,
        email: user.email,
        role: user.role,
        department: user.department,
        ttlSeconds: ctx.deps.config.JWT_TTL_SECONDS
      },
      ctx.deps.config.JWT_SECRET
    );

    ctx.deps.store.appendAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      actorRole: user.role,
      action: "auth.login_success",
      resource: "POST /api/v1/auth/login",
      outcome: "allow",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { jti: signed.payload.jti }
    });

    sendJson(ctx.res, 200, {
      tokenType: "Bearer",
      accessToken: signed.token,
      expiresIn: ctx.deps.config.JWT_TTL_SECONDS,
      user: toPublicUser(user)
    });
  });

  router.register("POST", "/api/v1/auth/logout", (ctx) => {
    const auth = requireAuth(ctx);
    ctx.deps.store.revokeToken(auth.jti, auth.exp);
    ctx.deps.store.appendAuditEvent({
      actorId: auth.sub,
      actorEmail: auth.email,
      actorRole: auth.role,
      action: "auth.logout",
      resource: "POST /api/v1/auth/logout",
      outcome: "allow",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { revokedJti: auth.jti }
    });

    sendJson(ctx.res, 200, { status: "revoked" });
  });

  router.register("GET", "/api/v1/auth/me", (ctx) => {
    const auth = requireAuth(ctx);
    const user = ctx.deps.store.findUserById(auth.sub);
    if (!user) {
      throw new HttpError(404, "USER_NOT_FOUND", "Authenticated user not found.");
    }
    sendJson(ctx.res, 200, { user: toPublicUser(user) });
  });

  router.register("GET", "/api/v1/auth/users", (ctx) => {
    requireRole(ctx, ["admin"]);
    sendJson(ctx.res, 200, { users: ctx.deps.store.listUsers() });
  });

  router.register("POST", "/api/v1/auth/users", async (ctx) => {
    const admin = requireRole(ctx, ["admin"]);
    const rawBody = await readJsonBody(ctx.req, ctx.deps.config.MAX_BODY_BYTES);
    const parsed = CreateUserSchema.safeParse(rawBody);
    if (!parsed.success) {
      throw new HttpError(400, "VALIDATION_ERROR", "Invalid user creation payload.", parsed.error.flatten());
    }

    const existing = ctx.deps.store.findUserByEmail(parsed.data.email);
    if (existing) {
      throw new HttpError(409, "USER_EXISTS", "A user with this email already exists.");
    }

    const created = ctx.deps.store.createUser({
      email: parsed.data.email,
      displayName: parsed.data.displayName,
      role: parsed.data.role,
      department: parsed.data.department,
      passwordHash: hashPassword(parsed.data.password)
    });

    ctx.deps.store.appendAuditEvent({
      actorId: admin.sub,
      actorEmail: admin.email,
      actorRole: admin.role,
      action: "auth.user_created",
      resource: `user:${created.id}`,
      outcome: "allow",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { targetEmail: created.email, targetRole: created.role }
    });

    sendJson(ctx.res, 201, { user: toPublicUser(created) });
  });
}
