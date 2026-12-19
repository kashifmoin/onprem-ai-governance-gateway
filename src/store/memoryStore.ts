import crypto from "node:crypto";
import type {
  AuditChainVerification,
  AuditEvent,
  AuditEventInput,
  PolicyCreateInput,
  PolicyRule,
  PolicyUpdateInput,
  PublicUser,
  UserRecord
} from "../types.js";
import { computeAuditEventHash, GENESIS_HASH, verifyAuditChain } from "./auditHash.js";
import { toPublicUser, type AuditQueryOptions, type CreateUserInput, type GovernanceStore } from "./interface.js";

export class InMemoryStore implements GovernanceStore {
  readonly driver = "memory" as const;

  private readonly usersById = new Map<string, UserRecord>();
  private readonly usersByEmail = new Map<string, UserRecord>();
  private readonly policies = new Map<string, PolicyRule>();
  private readonly revokedTokens = new Map<string, number>();
  private readonly auditEvents: AuditEvent[] = [];

  createUser(input: CreateUserInput): UserRecord {
    const normalizedEmail = input.email.trim().toLowerCase();
    if (this.usersByEmail.has(normalizedEmail)) {
      throw new Error(`User with email '${normalizedEmail}' already exists.`);
    }

    const now = new Date().toISOString();
    const record: UserRecord = {
      id: crypto.randomUUID(),
      email: normalizedEmail,
      displayName: input.displayName.trim(),
      role: input.role,
      department: input.department.trim(),
      passwordHash: input.passwordHash,
      active: input.active ?? true,
      createdAt: now,
      updatedAt: now
    };

    this.usersById.set(record.id, record);
    this.usersByEmail.set(record.email, record);
    return { ...record };
  }

  findUserByEmail(email: string): UserRecord | null {
    const found = this.usersByEmail.get(email.trim().toLowerCase());
    return found ? { ...found } : null;
  }

  findUserById(id: string): UserRecord | null {
    const found = this.usersById.get(id);
    return found ? { ...found } : null;
  }

  listUsers(): PublicUser[] {
    return Array.from(this.usersById.values()).map(toPublicUser);
  }

  countUsers(): number {
    return this.usersById.size;
  }

  revokeToken(jti: string, expiresAtSeconds: number): void {
    this.revokedTokens.set(jti, expiresAtSeconds);
  }

  isTokenRevoked(jti: string, nowSeconds: number = Math.floor(Date.now() / 1000)): boolean {
    const exp = this.revokedTokens.get(jti);
    if (exp === undefined) {
      return false;
    }
    if (exp <= nowSeconds) {
      this.revokedTokens.delete(jti);
      return false;
    }
    return true;
  }

  createPolicy(input: PolicyCreateInput): PolicyRule {
    const now = new Date().toISOString();
    const rule: PolicyRule = {
      id: crypto.randomUUID(),
      name: input.name.trim(),
      description: input.description.trim(),
      allowedModels: [...input.allowedModels],
      maxPromptTokens: input.maxPromptTokens,
      maxOutputTokens: input.maxOutputTokens,
      blockPii: input.blockPii,
      blockPromptInjection: input.blockPromptInjection,
      allowedRoles: [...input.allowedRoles],
      enabled: input.enabled,
      createdBy: input.createdBy,
      createdAt: now,
      updatedAt: now
    };
    this.policies.set(rule.id, rule);
    return structuredClone(rule);
  }

  getPolicy(id: string): PolicyRule | null {
    const found = this.policies.get(id);
    return found ? structuredClone(found) : null;
  }

  listPolicies(): PolicyRule[] {
    return Array.from(this.policies.values()).map((rule) => structuredClone(rule));
  }

  updatePolicy(id: string, patch: PolicyUpdateInput): PolicyRule | null {
    const existing = this.policies.get(id);
    if (!existing) {
      return null;
    }

    const updated: PolicyRule = {
      ...existing,
      name: patch.name !== undefined ? patch.name.trim() : existing.name,
      description: patch.description !== undefined ? patch.description.trim() : existing.description,
      allowedModels: patch.allowedModels !== undefined ? [...patch.allowedModels] : existing.allowedModels,
      maxPromptTokens: patch.maxPromptTokens ?? existing.maxPromptTokens,
      maxOutputTokens: patch.maxOutputTokens ?? existing.maxOutputTokens,
      blockPii: patch.blockPii ?? existing.blockPii,
      blockPromptInjection: patch.blockPromptInjection ?? existing.blockPromptInjection,
      allowedRoles: patch.allowedRoles !== undefined ? [...patch.allowedRoles] : existing.allowedRoles,
      enabled: patch.enabled ?? existing.enabled,
      updatedAt: new Date().toISOString()
    };

    this.policies.set(id, updated);
    return structuredClone(updated);
  }

  deletePolicy(id: string): boolean {
    return this.policies.delete(id);
  }

  appendAuditEvent(input: AuditEventInput): AuditEvent {
    const id = this.auditEvents.length + 1;
    const timestamp = new Date().toISOString();
    const prevHash = this.auditEvents.length > 0 ? this.auditEvents[this.auditEvents.length - 1]!.eventHash : GENESIS_HASH;
    const eventHash = computeAuditEventHash(id, timestamp, prevHash, input);

    const event: AuditEvent = {
      id,
      timestamp,
      prevHash,
      eventHash,
      ...structuredClone(input)
    };
    this.auditEvents.push(event);
    return structuredClone(event);
  }

  listAuditEvents(options: AuditQueryOptions = {}): AuditEvent[] {
    const limit = Math.min(Math.max(options.limit ?? 100, 1), 500);
    const filtered = this.auditEvents.filter((ev) => {
      if (options.actorId && ev.actorId !== options.actorId) return false;
      if (options.action && ev.action !== options.action) return false;
      if (options.outcome && ev.outcome !== options.outcome) return false;
      return true;
    });
    return filtered.slice(-limit).reverse().map((ev) => structuredClone(ev));
  }

  verifyAuditIntegrity(): AuditChainVerification {
    return verifyAuditChain(this.auditEvents);
  }

  ping(): boolean {
    return true;
  }

  close(): void {
    // No-op for memory store
  }
}
