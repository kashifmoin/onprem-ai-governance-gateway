import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  AuditChainVerification,
  AuditEvent,
  AuditEventInput,
  AuditOutcome,
  PolicyCreateInput,
  PolicyRule,
  PolicyUpdateInput,
  PublicUser,
  Role,
  UserRecord
} from "../types.js";
import { computeAuditEventHash, GENESIS_HASH, verifyAuditChain } from "./auditHash.js";
import { toPublicUser, type AuditQueryOptions, type CreateUserInput, type GovernanceStore } from "./interface.js";

interface UserRow {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  department: string;
  password_hash: string;
  active: number;
  created_at: string;
  updated_at: string;
}

interface PolicyRow {
  id: string;
  name: string;
  description: string;
  allowed_models_json: string;
  max_prompt_tokens: number;
  max_output_tokens: number;
  block_pii: number;
  block_prompt_injection: number;
  allowed_roles_json: string;
  enabled: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}

interface AuditRow {
  id: number;
  timestamp: string;
  actor_id: string | null;
  actor_email: string | null;
  actor_role: Role | null;
  action: string;
  resource: string;
  outcome: AuditOutcome;
  ip_address: string;
  request_id: string;
  metadata_json: string;
  prev_hash: string;
  event_hash: string;
}

function mapUserRow(row: UserRow): UserRecord {
  return {
    id: row.id,
    email: row.email,
    displayName: row.display_name,
    role: row.role,
    department: row.department,
    passwordHash: row.password_hash,
    active: row.active === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function mapPolicyRow(row: PolicyRow): PolicyRule {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    allowedModels: JSON.parse(row.allowed_models_json) as string[],
    maxPromptTokens: row.max_prompt_tokens,
    maxOutputTokens: row.max_output_tokens,
    blockPii: row.block_pii === 1,
    blockPromptInjection: row.block_prompt_injection === 1,
    allowedRoles: JSON.parse(row.allowed_roles_json) as Role[],
    enabled: row.enabled === 1,
    createdBy: row.created_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function mapAuditRow(row: AuditRow): AuditEvent {
  return {
    id: row.id,
    timestamp: row.timestamp,
    actorId: row.actor_id,
    actorEmail: row.actor_email,
    actorRole: row.actor_role,
    action: row.action,
    resource: row.resource,
    outcome: row.outcome,
    ipAddress: row.ip_address,
    requestId: row.request_id,
    metadata: JSON.parse(row.metadata_json) as Record<string, unknown>,
    prevHash: row.prev_hash,
    eventHash: row.event_hash
  };
}

/**
 * Persistent SQLite store powered by Node's built-in node:sqlite (zero native compilation).
 * Uses WAL mode, foreign keys, and strictly parameterized prepared statements.
 */
export class SqliteStore implements GovernanceStore {
  readonly driver = "sqlite" as const;
  private readonly db: DatabaseSync;

  constructor(filePath: string = ":memory:") {
    if (filePath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
    }
    this.db = new DatabaseSync(filePath);
    if (filePath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'auditor', 'operator', 'member')),
        department TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS revoked_tokens (
        jti TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS policies (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        allowed_models_json TEXT NOT NULL,
        max_prompt_tokens INTEGER NOT NULL,
        max_output_tokens INTEGER NOT NULL,
        block_pii INTEGER NOT NULL DEFAULT 1,
        block_prompt_injection INTEGER NOT NULL DEFAULT 1,
        allowed_roles_json TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        actor_id TEXT,
        actor_email TEXT,
        actor_role TEXT,
        action TEXT NOT NULL,
        resource TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN ('allow', 'deny', 'error')),
        ip_address TEXT NOT NULL,
        request_id TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_actor_id ON audit_events(actor_id);
      CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
      CREATE INDEX IF NOT EXISTS idx_audit_outcome ON audit_events(outcome);
    `);
  }

  createUser(input: CreateUserInput): UserRecord {
    const normalizedEmail = input.email.trim().toLowerCase();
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

    try {
      this.db
        .prepare(
          `INSERT INTO users (id, email, display_name, role, department, password_hash, active, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          record.id,
          record.email,
          record.displayName,
          record.role,
          record.department,
          record.passwordHash,
          record.active ? 1 : 0,
          record.createdAt,
          record.updatedAt
        );
    } catch (error) {
      if (error instanceof Error && /UNIQUE constraint failed/i.test(error.message)) {
        throw new Error(`User with email '${normalizedEmail}' already exists.`);
      }
      throw error;
    }

    return record;
  }

  findUserByEmail(email: string): UserRecord | null {
    const row = this.db
      .prepare("SELECT * FROM users WHERE email = ?")
      .get(email.trim().toLowerCase()) as UserRow | undefined;
    return row ? mapUserRow(row) : null;
  }

  findUserById(id: string): UserRecord | null {
    const row = this.db.prepare("SELECT * FROM users WHERE id = ?").get(id) as UserRow | undefined;
    return row ? mapUserRow(row) : null;
  }

  listUsers(): PublicUser[] {
    const rows = this.db.prepare("SELECT * FROM users ORDER BY created_at ASC").all() as unknown as UserRow[];
    return rows.map((row) => toPublicUser(mapUserRow(row)));
  }

  countUsers(): number {
    const row = this.db.prepare("SELECT COUNT(*) as total FROM users").get() as { total: number };
    return Number(row.total);
  }

  revokeToken(jti: string, expiresAtSeconds: number): void {
    this.db
      .prepare("INSERT OR REPLACE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)")
      .run(jti, expiresAtSeconds);
  }

  isTokenRevoked(jti: string, nowSeconds: number = Math.floor(Date.now() / 1000)): boolean {
    const row = this.db.prepare("SELECT expires_at FROM revoked_tokens WHERE jti = ?").get(jti) as
      | { expires_at: number }
      | undefined;
    if (!row) {
      return false;
    }
    if (row.expires_at <= nowSeconds) {
      this.db.prepare("DELETE FROM revoked_tokens WHERE jti = ?").run(jti);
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

    this.db
      .prepare(
        `INSERT INTO policies (
          id, name, description, allowed_models_json, max_prompt_tokens, max_output_tokens,
          block_pii, block_prompt_injection, allowed_roles_json, enabled, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        rule.id,
        rule.name,
        rule.description,
        JSON.stringify(rule.allowedModels),
        rule.maxPromptTokens,
        rule.maxOutputTokens,
        rule.blockPii ? 1 : 0,
        rule.blockPromptInjection ? 1 : 0,
        JSON.stringify(rule.allowedRoles),
        rule.enabled ? 1 : 0,
        rule.createdBy,
        rule.createdAt,
        rule.updatedAt
      );

    return rule;
  }

  getPolicy(id: string): PolicyRule | null {
    const row = this.db.prepare("SELECT * FROM policies WHERE id = ?").get(id) as PolicyRow | undefined;
    return row ? mapPolicyRow(row) : null;
  }

  listPolicies(): PolicyRule[] {
    const rows = this.db.prepare("SELECT * FROM policies ORDER BY created_at ASC").all() as unknown as PolicyRow[];
    return rows.map(mapPolicyRow);
  }

  updatePolicy(id: string, patch: PolicyUpdateInput): PolicyRule | null {
    const existing = this.getPolicy(id);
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

    this.db
      .prepare(
        `UPDATE policies SET
          name = ?, description = ?, allowed_models_json = ?, max_prompt_tokens = ?,
          max_output_tokens = ?, block_pii = ?, block_prompt_injection = ?,
          allowed_roles_json = ?, enabled = ?, updated_at = ?
        WHERE id = ?`
      )
      .run(
        updated.name,
        updated.description,
        JSON.stringify(updated.allowedModels),
        updated.maxPromptTokens,
        updated.maxOutputTokens,
        updated.blockPii ? 1 : 0,
        updated.blockPromptInjection ? 1 : 0,
        JSON.stringify(updated.allowedRoles),
        updated.enabled ? 1 : 0,
        updated.updatedAt,
        id
      );

    return updated;
  }

  deletePolicy(id: string): boolean {
    const result = this.db.prepare("DELETE FROM policies WHERE id = ?").run(id);
    return Number(result.changes) > 0;
  }

  appendAuditEvent(input: AuditEventInput): AuditEvent {
    const lastRow = this.db
      .prepare("SELECT id, event_hash FROM audit_events ORDER BY id DESC LIMIT 1")
      .get() as { id: number; event_hash: string } | undefined;

    const nextId = lastRow ? Number(lastRow.id) + 1 : 1;
    const prevHash = lastRow ? lastRow.event_hash : GENESIS_HASH;
    const timestamp = new Date().toISOString();
    const eventHash = computeAuditEventHash(nextId, timestamp, prevHash, input);

    this.db
      .prepare(
        `INSERT INTO audit_events (
          id, timestamp, actor_id, actor_email, actor_role, action, resource,
          outcome, ip_address, request_id, metadata_json, prev_hash, event_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        nextId,
        timestamp,
        input.actorId,
        input.actorEmail,
        input.actorRole,
        input.action,
        input.resource,
        input.outcome,
        input.ipAddress,
        input.requestId,
        JSON.stringify(input.metadata),
        prevHash,
        eventHash
      );

    return {
      id: nextId,
      timestamp,
      prevHash,
      eventHash,
      ...structuredClone(input)
    };
  }

  listAuditEvents(options: AuditQueryOptions = {}): AuditEvent[] {
    const limit = Math.min(Math.max(options.limit ?? 100, 1), 500);
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (options.actorId) {
      clauses.push("actor_id = ?");
      params.push(options.actorId);
    }
    if (options.action) {
      clauses.push("action = ?");
      params.push(options.action);
    }
    if (options.outcome) {
      clauses.push("outcome = ?");
      params.push(options.outcome);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    params.push(limit);

    const rows = this.db
      .prepare(`SELECT * FROM audit_events ${whereSql} ORDER BY id DESC LIMIT ?`)
      .all(...params) as unknown as AuditRow[];

    return rows.map(mapAuditRow);
  }

  verifyAuditIntegrity(): AuditChainVerification {
    const rows = this.db.prepare("SELECT * FROM audit_events ORDER BY id ASC").all() as unknown as AuditRow[];
    return verifyAuditChain(rows.map(mapAuditRow));
  }

  ping(): boolean {
    const row = this.db.prepare("SELECT 1 as ok").get() as { ok: number } | undefined;
    return row?.ok === 1;
  }

  close(): void {
    this.db.close();
  }
}
