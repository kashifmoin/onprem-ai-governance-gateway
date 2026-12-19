import type {
  AuditChainVerification,
  AuditEvent,
  AuditEventInput,
  PolicyCreateInput,
  PolicyRule,
  PolicyUpdateInput,
  PublicUser,
  Role,
  UserRecord
} from "../types.js";

export interface CreateUserInput {
  email: string;
  displayName: string;
  role: Role;
  department: string;
  passwordHash: string;
  active?: boolean;
}

export interface AuditQueryOptions {
  limit?: number;
  actorId?: string;
  action?: string;
  outcome?: "allow" | "deny" | "error";
}

export interface GovernanceStore {
  readonly driver: "memory" | "sqlite";

  // Users
  createUser(input: CreateUserInput): UserRecord;
  findUserByEmail(email: string): UserRecord | null;
  findUserById(id: string): UserRecord | null;
  listUsers(): PublicUser[];
  countUsers(): number;

  // Token revocation
  revokeToken(jti: string, expiresAtSeconds: number): void;
  isTokenRevoked(jti: string, nowSeconds?: number): boolean;

  // Governance policies
  createPolicy(input: PolicyCreateInput): PolicyRule;
  getPolicy(id: string): PolicyRule | null;
  listPolicies(): PolicyRule[];
  updatePolicy(id: string, patch: PolicyUpdateInput): PolicyRule | null;
  deletePolicy(id: string): boolean;

  // Tamper-evident audit logs
  appendAuditEvent(input: AuditEventInput): AuditEvent;
  listAuditEvents(options?: AuditQueryOptions): AuditEvent[];
  verifyAuditIntegrity(): AuditChainVerification;

  // Readiness & teardown
  ping(): boolean;
  close(): void;
}

export function toPublicUser(user: UserRecord): PublicUser {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    role: user.role,
    department: user.department,
    active: user.active,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt
  };
}
