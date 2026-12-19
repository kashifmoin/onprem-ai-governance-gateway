import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hashPassword } from "../src/security/password.js";
import type { GovernanceStore } from "../src/store/interface.js";
import { InMemoryStore } from "../src/store/memoryStore.js";
import { SqliteStore } from "../src/store/sqliteStore.js";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function runStoreContract(label: string, factory: () => GovernanceStore) {
  describe(`GovernanceStore contract (${label})`, () => {
    it("supports users, revocation, policies CRUD, and tamper-evident audit chains", () => {
      const store = factory();
      try {
        expect(store.ping()).toBe(true);

        const user = store.createUser({
          email: "Admin@Example.com",
          displayName: "Security Admin",
          role: "admin",
          department: "Security",
          passwordHash: hashPassword("EnterpriseAdminPass#2026!")
        });

        expect(user.email).toBe("admin@example.com");
        expect(store.findUserByEmail("ADMIN@example.com")?.id).toBe(user.id);
        expect(store.countUsers()).toBe(1);
        expect(store.listUsers()[0]).not.toHaveProperty("passwordHash");

        // Duplicate email must fail
        expect(() =>
          store.createUser({
            email: "admin@example.com",
            displayName: "Dup",
            role: "member",
            department: "Ops",
            passwordHash: hashPassword("AnotherStrongPass#2026!")
          })
        ).toThrow(/already exists/i);

        // Token revocation
        const now = Math.floor(Date.now() / 1000);
        expect(store.isTokenRevoked("jti-1", now)).toBe(false);
        store.revokeToken("jti-1", now + 600);
        expect(store.isTokenRevoked("jti-1", now + 10)).toBe(true);
        expect(store.isTokenRevoked("jti-1", now + 601)).toBe(false);

        // Policy CRUD
        const created = store.createPolicy({
          name: "default-policy",
          description: "Baseline policy",
          allowedModels: ["llama3.2:8b-local"],
          maxPromptTokens: 1024,
          maxOutputTokens: 512,
          blockPii: true,
          blockPromptInjection: true,
          allowedRoles: ["admin", "member"],
          enabled: true,
          createdBy: user.id
        });
        expect(store.getPolicy(created.id)?.name).toBe("default-policy");

        const updated = store.updatePolicy(created.id, { maxOutputTokens: 256, enabled: false });
        expect(updated?.maxOutputTokens).toBe(256);
        expect(updated?.enabled).toBe(false);
        expect(store.listPolicies()).toHaveLength(1);
        expect(store.deletePolicy(created.id)).toBe(true);
        expect(store.getPolicy(created.id)).toBeNull();

        // Audit hash chain
        const e1 = store.appendAuditEvent({
          actorId: user.id,
          actorEmail: user.email,
          actorRole: user.role,
          action: "auth.login_success",
          resource: "POST /api/v1/auth/login",
          outcome: "allow",
          ipAddress: "127.0.0.1",
          requestId: "req-1",
          metadata: { attempt: 1 }
        });

        const e2 = store.appendAuditEvent({
          actorId: user.id,
          actorEmail: user.email,
          actorRole: user.role,
          action: "policy.created",
          resource: "policy:abc",
          outcome: "allow",
          ipAddress: "127.0.0.1",
          requestId: "req-2",
          metadata: { policy: "default-policy" }
        });

        expect(e2.prevHash).toBe(e1.eventHash);
        expect(store.listAuditEvents({ action: "policy.created" })).toHaveLength(1);

        const verification = store.verifyAuditIntegrity();
        expect(verification.valid).toBe(true);
        expect(verification.checkedCount).toBe(2);
      } finally {
        store.close();
      }
    });
  });
}

runStoreContract("InMemoryStore", () => new InMemoryStore());
runStoreContract("SqliteStore :memory:", () => new SqliteStore(":memory:"));
runStoreContract("SqliteStore file-backed WAL", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gov-gateway-"));
  tempDirs.push(dir);
  return new SqliteStore(path.join(dir, "gateway.sqlite"));
});
