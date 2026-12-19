export type Role = "admin" | "auditor" | "operator" | "member";

export const ROLE_HIERARCHY: readonly Role[] = ["member", "operator", "auditor", "admin"] as const;

export interface UserRecord {
  id: string;
  email: string;
  displayName: string;
  role: Role;
  department: string;
  passwordHash: string;
  active: boolean;
  createdAt: string;
  updatedAt: string;
}

export type PublicUser = Omit<UserRecord, "passwordHash">;

export interface TokenPayload {
  sub: string;
  email: string;
  role: Role;
  department: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface PolicyRule {
  id: string;
  name: string;
  description: string;
  allowedModels: string[];
  maxPromptTokens: number;
  maxOutputTokens: number;
  blockPii: boolean;
  blockPromptInjection: boolean;
  allowedRoles: Role[];
  enabled: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface PolicyCreateInput {
  name: string;
  description: string;
  allowedModels: string[];
  maxPromptTokens: number;
  maxOutputTokens: number;
  blockPii: boolean;
  blockPromptInjection: boolean;
  allowedRoles: Role[];
  enabled: boolean;
  createdBy: string;
}

export interface PolicyUpdateInput {
  name?: string;
  description?: string;
  allowedModels?: string[];
  maxPromptTokens?: number;
  maxOutputTokens?: number;
  blockPii?: boolean;
  blockPromptInjection?: boolean;
  allowedRoles?: Role[];
  enabled?: boolean;
}

export type AuditOutcome = "allow" | "deny" | "error";

export interface AuditEventInput {
  actorId: string | null;
  actorEmail: string | null;
  actorRole: Role | null;
  action: string;
  resource: string;
  outcome: AuditOutcome;
  ipAddress: string;
  requestId: string;
  metadata: Record<string, unknown>;
}

export interface AuditEvent extends AuditEventInput {
  id: number;
  timestamp: string;
  prevHash: string;
  eventHash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  checkedCount: number;
  brokenAtId: number | null;
  reason: string | null;
}

export interface InferenceRequest {
  policyId?: string;
  model: string;
  prompt: string;
  maxOutputTokens: number;
  temperature: number;
}

export interface InferenceProviderResult {
  model: string;
  output: string;
  promptTokens: number;
  completionTokens: number;
  provider: "local-mock" | "upstream-http";
  latencyMs: number;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  code:
    | "ALLOWED"
    | "POLICY_DISABLED"
    | "ROLE_NOT_PERMITTED"
    | "MODEL_NOT_ALLOWLISTED"
    | "PROMPT_TOKEN_LIMIT_EXCEEDED"
    | "OUTPUT_TOKEN_LIMIT_EXCEEDED"
    | "PII_DETECTED"
    | "PROMPT_INJECTION_DETECTED";
  reason: string;
  estimatedPromptTokens: number;
  findings: string[];
}
