import { TokenVerificationError, verifyAccessToken } from "../security/jwt.js";
import type { Role, TokenPayload } from "../types.js";
import { HttpError, type RequestContext } from "./context.js";

/**
 * Authenticates requests via signed Bearer HS256 JWT and verifies token revocation + active user status.
 */
export function requireAuth(ctx: RequestContext): TokenPayload {
  const header = ctx.req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    ctx.deps.store.appendAuditEvent({
      actorId: null,
      actorEmail: null,
      actorRole: null,
      action: "auth.unauthorized",
      resource: `${ctx.req.method ?? "UNKNOWN"} ${ctx.url.pathname}`,
      outcome: "deny",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { reason: "missing_bearer_token" }
    });
    throw new HttpError(401, "UNAUTHORIZED", "Missing or malformed Authorization Bearer token.");
  }

  const token = header.slice("Bearer ".length).trim();
  let payload: TokenPayload;
  try {
    payload = verifyAccessToken(token, ctx.deps.config.JWT_SECRET);
  } catch (err) {
    const reason = err instanceof TokenVerificationError ? err.message : "Invalid token.";
    ctx.deps.store.appendAuditEvent({
      actorId: null,
      actorEmail: null,
      actorRole: null,
      action: "auth.token_rejected",
      resource: `${ctx.req.method ?? "UNKNOWN"} ${ctx.url.pathname}`,
      outcome: "deny",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { reason }
    });
    throw new HttpError(401, "INVALID_TOKEN", reason);
  }

  if (ctx.deps.store.isTokenRevoked(payload.jti)) {
    ctx.deps.store.appendAuditEvent({
      actorId: payload.sub,
      actorEmail: payload.email,
      actorRole: payload.role,
      action: "auth.token_revoked",
      resource: `${ctx.req.method ?? "UNKNOWN"} ${ctx.url.pathname}`,
      outcome: "deny",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { jti: payload.jti }
    });
    throw new HttpError(401, "TOKEN_REVOKED", "Token has been revoked.");
  }

  const user = ctx.deps.store.findUserById(payload.sub);
  if (!user || !user.active) {
    throw new HttpError(401, "ACCOUNT_INACTIVE", "User account is inactive or no longer exists.");
  }

  ctx.auth = payload;
  return payload;
}

/**
 * Enforces explicit RBAC role membership on authenticated endpoints.
 */
export function requireRole(ctx: RequestContext, allowedRoles: readonly Role[]): TokenPayload {
  const payload = ctx.auth ?? requireAuth(ctx);
  if (!allowedRoles.includes(payload.role)) {
    ctx.deps.store.appendAuditEvent({
      actorId: payload.sub,
      actorEmail: payload.email,
      actorRole: payload.role,
      action: "rbac.forbidden",
      resource: `${ctx.req.method ?? "UNKNOWN"} ${ctx.url.pathname}`,
      outcome: "deny",
      ipAddress: ctx.ipAddress,
      requestId: ctx.requestId,
      metadata: { requiredRoles: allowedRoles, actualRole: payload.role }
    });
    throw new HttpError(403, "FORBIDDEN", `Insufficient role privileges. Required: ${allowedRoles.join(", ")}.`);
  }
  return payload;
}
