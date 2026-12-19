import http, { type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AppConfig } from "./config.js";
import {
  applySecurityHeaders,
  createRequestContext,
  HttpError,
  sendJson,
  type GatewayDeps
} from "./http/context.js";
import { Router } from "./http/router.js";
import { registerAuditRoutes } from "./routes/audit.js";
import { registerAuthRoutes } from "./routes/auth.js";
import { registerGatewayRoutes } from "./routes/gateway.js";
import { registerHealthRoutes } from "./routes/health.js";
import { hashPassword } from "./security/password.js";
import { FixedWindowRateLimiter } from "./security/rateLimit.js";
import {
  LocalMockInferenceProvider,
  UpstreamHttpInferenceProvider,
  type InferenceProvider
} from "./services/inferenceProvider.js";
import type { GovernanceStore } from "./store/interface.js";
import { InMemoryStore } from "./store/memoryStore.js";
import { SqliteStore } from "./store/sqliteStore.js";

export interface CreateAppOptions {
  config: AppConfig;
  store?: GovernanceStore;
  authLimiter?: FixedWindowRateLimiter;
  gatewayLimiter?: FixedWindowRateLimiter;
  inferenceProvider?: InferenceProvider;
}

export interface GatewayApp {
  server: Server;
  deps: GatewayDeps;
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  close: () => Promise<void>;
}

export function bootstrapStoreDefaults(store: GovernanceStore, config: AppConfig): void {
  if (store.countUsers() === 0 && config.BOOTSTRAP_ADMIN_EMAIL && config.BOOTSTRAP_ADMIN_PASSWORD) {
    const admin = store.createUser({
      email: config.BOOTSTRAP_ADMIN_EMAIL,
      displayName: "Platform Administrator",
      role: "admin",
      department: "Platform Security",
      passwordHash: hashPassword(config.BOOTSTRAP_ADMIN_PASSWORD)
    });

    if (store.listPolicies().length === 0) {
      store.createPolicy({
        name: "default-enterprise-onprem",
        description: "Baseline zero-egress policy enforcing local model allowlist, PII blocking, and injection checks.",
        allowedModels: ["llama3.2:8b-local", "qwen2.5:14b-local", "mistral-nemo:12b-local"],
        maxPromptTokens: 4096,
        maxOutputTokens: 1024,
        blockPii: true,
        blockPromptInjection: true,
        allowedRoles: ["admin", "operator", "auditor", "member"],
        enabled: true,
        createdBy: admin.id
      });
    }
  }
}

export function createGatewayApp(options: CreateAppOptions): GatewayApp {
  const { config } = options;
  const store =
    options.store ??
    (config.STORAGE_DRIVER === "sqlite" ? new SqliteStore(config.SQLITE_PATH) : new InMemoryStore());

  bootstrapStoreDefaults(store, config);

  const authLimiter =
    options.authLimiter ?? new FixedWindowRateLimiter(config.AUTH_RATE_LIMIT_MAX, config.AUTH_RATE_LIMIT_WINDOW_MS);
  const gatewayLimiter =
    options.gatewayLimiter ??
    new FixedWindowRateLimiter(config.GATEWAY_RATE_LIMIT_MAX, config.GATEWAY_RATE_LIMIT_WINDOW_MS);
  const inferenceProvider =
    options.inferenceProvider ??
    (config.UPSTREAM_LLM_URL
      ? new UpstreamHttpInferenceProvider(config.UPSTREAM_LLM_URL, config.UPSTREAM_TIMEOUT_MS)
      : new LocalMockInferenceProvider());

  const deps: GatewayDeps = {
    config,
    store,
    authLimiter,
    gatewayLimiter,
    inferenceProvider
  };

  const router = new Router();
  registerHealthRoutes(router);
  registerAuthRoutes(router);
  registerGatewayRoutes(router);
  registerAuditRoutes(router);

  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = req.method ?? "GET";
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const matched = router.match(method, url.pathname);

    if (!matched) {
      const reqId = "unrouted";
      applySecurityHeaders(res, reqId);
      sendJson(res, 404, {
        error: {
          code: "NOT_FOUND",
          message: `Route '${method} ${url.pathname}' does not exist.`
        }
      });
      return;
    }

    const ctx = createRequestContext(req, res, url, matched.params, deps);
    try {
      await matched.handler(ctx);
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.statusCode, {
          error: {
            code: err.code,
            message: err.message,
            requestId: ctx.requestId,
            ...(err.details !== undefined ? { details: err.details } : {})
          }
        });
        return;
      }

      store.appendAuditEvent({
        actorId: ctx.auth?.sub ?? null,
        actorEmail: ctx.auth?.email ?? null,
        actorRole: ctx.auth?.role ?? null,
        action: "gateway.unhandled_error",
        resource: `${method} ${url.pathname}`,
        outcome: "error",
        ipAddress: ctx.ipAddress,
        requestId: ctx.requestId,
        metadata: { errorName: err instanceof Error ? err.name : "UnknownError" }
      });

      sendJson(res, 500, {
        error: {
          code: "INTERNAL_SERVER_ERROR",
          message: "An unexpected internal error occurred.",
          requestId: ctx.requestId
        }
      });
    }
  };

  const server = http.createServer((req, res) => {
    void handler(req, res);
  });

  const close = async (): Promise<void> => {
    await new Promise<void>((resolve, reject) => {
      if (!server.listening) {
        resolve();
        return;
      }
      server.close((err) => (err ? reject(err) : resolve()));
    });
    store.close();
  };

  return { server, deps, handler, close };
}
