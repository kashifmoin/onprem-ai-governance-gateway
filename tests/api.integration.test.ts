import crypto from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createGatewayApp, type GatewayApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { SqliteStore } from "../src/store/sqliteStore.js";

const ADMIN_EMAIL = "admin@example.com";
const ADMIN_PASS = "AdminGovernancePass#2026!";

describe("On-Premise AI Governance Gateway HTTP Integration", () => {
  let app: GatewayApp;
  let baseUrl: string;

  beforeEach(async () => {
    const config = loadConfig({
      NODE_ENV: "test",
      HOST: "127.0.0.1",
      PORT: "0",
      JWT_SECRET: crypto.randomBytes(32).toString("hex"),
      STORAGE_DRIVER: "sqlite",
      SQLITE_PATH: ":memory:",
      AUTH_RATE_LIMIT_MAX: "5",
      AUTH_RATE_LIMIT_WINDOW_MS: "60000",
      GATEWAY_RATE_LIMIT_MAX: "20",
      GATEWAY_RATE_LIMIT_WINDOW_MS: "60000",
      MAX_BODY_BYTES: "8192",
      BOOTSTRAP_ADMIN_EMAIL: ADMIN_EMAIL,
      BOOTSTRAP_ADMIN_PASSWORD: ADMIN_PASS
    });

    app = createGatewayApp({ config, store: new SqliteStore(":memory:") });
    await new Promise<void>((resolve) => {
      app.server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = app.server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    await app.close();
  });

  async function login(email: string, password: string): Promise<{ status: number; body: Record<string, unknown> }> {
    const res = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email, password })
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  }

  it("exposes minimal public health & readiness endpoints with hardened security headers", async () => {
    const healthRes = await fetch(`${baseUrl}/health`);
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(healthRes.headers.get("x-frame-options")).toBe("DENY");
    expect(healthRes.headers.get("cache-control")).toBe("no-store");
    expect(await healthRes.json()).toMatchObject({ status: "ok", service: "onprem-ai-governance-gateway" });

    const readyRes = await fetch(`${baseUrl}/ready`);
    expect(readyRes.status).toBe(200);
    expect(await readyRes.json()).toMatchObject({ status: "ready", storage: "sqlite" });
  });

  it("rejects EVERY unauthenticated write and protected read endpoint with 401", async () => {
    const protectedEndpoints: Array<{ method: string; path: string; body?: unknown }> = [
      { method: "POST", path: "/api/v1/auth/logout" },
      { method: "GET", path: "/api/v1/auth/me" },
      { method: "GET", path: "/api/v1/auth/users" },
      { method: "POST", path: "/api/v1/auth/users", body: {} },
      { method: "GET", path: "/api/v1/gateway/policies" },
      { method: "POST", path: "/api/v1/gateway/policies", body: {} },
      { method: "PATCH", path: "/api/v1/gateway/policies/test-id", body: {} },
      { method: "DELETE", path: "/api/v1/gateway/policies/test-id" },
      { method: "POST", path: "/api/v1/gateway/infer", body: { model: "llama3.2:8b-local", prompt: "hi" } },
      { method: "GET", path: "/api/v1/audit/logs" },
      { method: "GET", path: "/api/v1/audit/verify" }
    ];

    for (const ep of protectedEndpoints) {
      const res = await fetch(`${baseUrl}${ep.path}`, {
        method: ep.method,
        headers: ep.body ? { "content-type": "application/json" } : undefined,
        body: ep.body ? JSON.stringify(ep.body) : undefined
      });
      expect(res.status, `${ep.method} ${ep.path} must require auth`).toBe(401);
    }
  });

  it("runs full RBAC lifecycle: login, user provisioning, policy CRUD, guarded inference, logout revocation, and audit chain verification", async () => {
    // 1. Admin login
    const adminLogin = await login(ADMIN_EMAIL, ADMIN_PASS);
    expect(adminLogin.status).toBe(200);
    const adminToken = adminLogin.body.accessToken as string;
    expect(adminToken).toBeTruthy();

    // 2. Provision a 'member' user and an 'auditor' user
    const createMemberRes = await fetch(`${baseUrl}/api/v1/auth/users`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${adminToken}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "analyst@example.com",
        displayName: "Junior Analyst",
        role: "member",
        department: "Analytics",
        password: "AnalystSecurePass#2026!"
      })
    });
    expect(createMemberRes.status).toBe(201);
    const createdMember = (await createMemberRes.json()) as { user: Record<string, unknown> };
    expect(createdMember.user).not.toHaveProperty("passwordHash");

    const createAuditorRes = await fetch(`${baseUrl}/api/v1/auth/users`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${adminToken}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "auditor@example.com",
        displayName: "Compliance Auditor",
        role: "auditor",
        department: "Risk & Audit",
        password: "AuditorSecurePass#2026!"
      })
    });
    expect(createAuditorRes.status).toBe(201);

    // 3. Login as member and verify RBAC blocks admin/operator/auditor endpoints (403)
    const memberLogin = await login("analyst@example.com", "AnalystSecurePass#2026!");
    expect(memberLogin.status).toBe(200);
    const memberToken = memberLogin.body.accessToken as string;

    const forbiddenPolicyCreate = await fetch(`${baseUrl}/api/v1/gateway/policies`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${memberToken}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        name: "rogue-policy",
        description: "Should be denied",
        allowedModels: ["llama3.2:8b-local"],
        maxPromptTokens: 512,
        maxOutputTokens: 256,
        allowedRoles: ["member"]
      })
    });
    expect(forbiddenPolicyCreate.status).toBe(403);

    const forbiddenAuditRead = await fetch(`${baseUrl}/api/v1/audit/logs`, {
      headers: { authorization: `Bearer ${memberToken}` }
    });
    expect(forbiddenAuditRead.status).toBe(403);

    // 4. Member runs clean inference -> 200 OK
    const cleanInferRes = await fetch(`${baseUrl}/api/v1/gateway/infer`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${memberToken}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        model: "llama3.2:8b-local",
        prompt: "Draft a concise incident postmortem checklist for Kubernetes clusters.",
        maxOutputTokens: 256
      })
    });
    expect(cleanInferRes.status).toBe(200);
    expect(cleanInferRes.headers.get("x-ratelimit-limit")).toBe("20");
    const inferBody = (await cleanInferRes.json()) as { provider: string; output: string };
    expect(inferBody.provider).toBe("local-mock");
    expect(inferBody.output).toContain("llama3.2:8b-local");

    // 5. Member sends prompt containing PII -> 403 PII_DETECTED
    const piiInferRes = await fetch(`${baseUrl}/api/v1/gateway/infer`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${memberToken}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        model: "llama3.2:8b-local",
        prompt: "Please email customer@example.com about SSN 123-45-6789."
      })
    });
    expect(piiInferRes.status).toBe(403);
    expect(await piiInferRes.json()).toMatchObject({ error: { code: "PII_DETECTED" } });

    // 6. Admin creates, updates, and deletes a custom policy
    const customPolicyRes = await fetch(`${baseUrl}/api/v1/gateway/policies`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${adminToken}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        name: "code-review-sandbox",
        description: "Strict code review policy",
        allowedModels: ["qwen2.5:14b-local"],
        maxPromptTokens: 2048,
        maxOutputTokens: 512,
        blockPii: true,
        blockPromptInjection: true,
        allowedRoles: ["admin", "operator"],
        enabled: true
      })
    });
    expect(customPolicyRes.status).toBe(201);
    const createdPolicy = ((await customPolicyRes.json()) as { policy: { id: string } }).policy;

    const patchPolicyRes = await fetch(`${baseUrl}/api/v1/gateway/policies/${createdPolicy.id}`, {
      method: "PATCH",
      headers: {
        authorization: `Bearer ${adminToken}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({ maxOutputTokens: 768 })
    });
    expect(patchPolicyRes.status).toBe(200);
    expect(await patchPolicyRes.json()).toMatchObject({ policy: { maxOutputTokens: 768 } });

    const deletePolicyRes = await fetch(`${baseUrl}/api/v1/gateway/policies/${createdPolicy.id}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${adminToken}` }
    });
    expect(deletePolicyRes.status).toBe(200);

    // 7. Member logs out -> token immediately revoked
    const logoutRes = await fetch(`${baseUrl}/api/v1/auth/logout`, {
      method: "POST",
      headers: { authorization: `Bearer ${memberToken}` }
    });
    expect(logoutRes.status).toBe(200);

    const postLogoutMe = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { authorization: `Bearer ${memberToken}` }
    });
    expect(postLogoutMe.status).toBe(401);
    expect(await postLogoutMe.json()).toMatchObject({ error: { code: "TOKEN_REVOKED" } });

    // 8. Auditor verifies tamper-evident audit hash chain
    const auditorLogin = await login("auditor@example.com", "AuditorSecurePass#2026!");
    expect(auditorLogin.status).toBe(200);
    const auditorToken = auditorLogin.body.accessToken as string;

    const auditLogsRes = await fetch(`${baseUrl}/api/v1/audit/logs?limit=50`, {
      headers: { authorization: `Bearer ${auditorToken}` }
    });
    expect(auditLogsRes.status).toBe(200);
    const auditLogsBody = (await auditLogsRes.json()) as { count: number };
    expect(auditLogsBody.count).toBeGreaterThanOrEqual(8);

    const verifyRes = await fetch(`${baseUrl}/api/v1/audit/verify`, {
      headers: { authorization: `Bearer ${auditorToken}` }
    });
    expect(verifyRes.status).toBe(200);
    expect(await verifyRes.json()).toMatchObject({ valid: true, brokenAtId: null });
  });

  it("enforces login brute-force rate limiting (429) and body size cap (413)", async () => {
    for (let i = 0; i < 5; i += 1) {
      const attempt = await login(ADMIN_EMAIL, "WrongPassword#2026!");
      expect(attempt.status).toBe(401);
    }

    const rateLimited = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: ADMIN_EMAIL, password: "WrongPassword#2026!" })
    });
    expect(rateLimited.status).toBe(429);
    expect(rateLimited.headers.get("retry-after")).toBeTruthy();

    // Oversized JSON body -> 413
    const hugeRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: ADMIN_EMAIL, password: "x".repeat(12000) })
    });
    // Note: rate limiter runs first on login; verify body limit on authenticated policy endpoint
    expect([413, 429]).toContain(hugeRes.status);
  });

  it("rejects oversized authenticated payloads with 413 Payload Too Large", async () => {
    const adminLogin = await login(ADMIN_EMAIL, ADMIN_PASS);
    const adminToken = adminLogin.body.accessToken as string;

    const oversized = await fetch(`${baseUrl}/api/v1/gateway/infer`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${adminToken}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        model: "llama3.2:8b-local",
        prompt: "A".repeat(12000)
      })
    });
    expect(oversized.status).toBe(413);
    expect(await oversized.json()).toMatchObject({ error: { code: "PAYLOAD_TOO_LARGE" } });
  });
});
