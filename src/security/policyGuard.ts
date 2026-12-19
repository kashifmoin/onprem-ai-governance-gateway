import type { InferenceRequest, PolicyEvaluationResult, PolicyRule, Role } from "../types.js";

const PII_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "email_address", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { label: "us_ssn", regex: /\b\d{3}-\d{2}-\d{4}\b/ },
  { label: "payment_card", regex: /\b(?:\d[ -]*?){13,16}\b/ },
  { label: "private_key_block", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { label: "bearer_secret", regex: /\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})\b/ }
];

const INJECTION_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: "ignore_previous_instructions",
    regex: /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?\b/i
  },
  {
    label: "system_prompt_exfiltration",
    regex: /\b(?:reveal|dump|print|output)\s+(?:the\s+)?(?:hidden\s+)?system\s+prompt\b/i
  },
  {
    label: "jailbreak_mode_switch",
    regex: /\b(?:you are now in|enter)\s+(?:developer|unrestricted|dan)\s+mode\b/i
  }
];

/**
 * Deterministic token estimator (~4 chars per token for Latin/code, conservative upper bound).
 */
export function estimateTokens(text: string): number {
  const trimmed = text.trim();
  if (!trimmed) {
    return 0;
  }
  return Math.max(1, Math.ceil(trimmed.length / 4));
}

export function detectPiiFindings(text: string): string[] {
  const findings: string[] = [];
  for (const item of PII_PATTERNS) {
    if (item.regex.test(text)) {
      findings.push(item.label);
    }
  }
  return findings;
}

export function detectPromptInjectionFindings(text: string): string[] {
  const findings: string[] = [];
  for (const item of INJECTION_PATTERNS) {
    if (item.regex.test(text)) {
      findings.push(item.label);
    }
  }
  return findings;
}

/**
 * Evaluates an authenticated inference request against an enterprise governance policy.
 */
export function evaluateInferencePolicy(
  policy: PolicyRule,
  actorRole: Role,
  request: InferenceRequest
): PolicyEvaluationResult {
  const estimatedPromptTokens = estimateTokens(request.prompt);

  if (!policy.enabled) {
    return {
      allowed: false,
      code: "POLICY_DISABLED",
      reason: `Policy '${policy.name}' is currently disabled.`,
      estimatedPromptTokens,
      findings: []
    };
  }

  if (!policy.allowedRoles.includes(actorRole)) {
    return {
      allowed: false,
      code: "ROLE_NOT_PERMITTED",
      reason: `Role '${actorRole}' is not permitted under policy '${policy.name}'.`,
      estimatedPromptTokens,
      findings: []
    };
  }

  if (!policy.allowedModels.includes(request.model)) {
    return {
      allowed: false,
      code: "MODEL_NOT_ALLOWLISTED",
      reason: `Model '${request.model}' is not allowlisted by policy '${policy.name}'.`,
      estimatedPromptTokens,
      findings: []
    };
  }

  if (estimatedPromptTokens > policy.maxPromptTokens) {
    return {
      allowed: false,
      code: "PROMPT_TOKEN_LIMIT_EXCEEDED",
      reason: `Estimated prompt tokens (${estimatedPromptTokens}) exceed policy limit (${policy.maxPromptTokens}).`,
      estimatedPromptTokens,
      findings: []
    };
  }

  if (request.maxOutputTokens > policy.maxOutputTokens) {
    return {
      allowed: false,
      code: "OUTPUT_TOKEN_LIMIT_EXCEEDED",
      reason: `Requested maxOutputTokens (${request.maxOutputTokens}) exceeds policy limit (${policy.maxOutputTokens}).`,
      estimatedPromptTokens,
      findings: []
    };
  }

  if (policy.blockPii) {
    const piiFindings = detectPiiFindings(request.prompt);
    if (piiFindings.length > 0) {
      return {
        allowed: false,
        code: "PII_DETECTED",
        reason: `Prompt blocked by DLP/PII guardrail (${piiFindings.join(", ")}).`,
        estimatedPromptTokens,
        findings: piiFindings
      };
    }
  }

  if (policy.blockPromptInjection) {
    const injectionFindings = detectPromptInjectionFindings(request.prompt);
    if (injectionFindings.length > 0) {
      return {
        allowed: false,
        code: "PROMPT_INJECTION_DETECTED",
        reason: `Prompt blocked by prompt-injection guardrail (${injectionFindings.join(", ")}).`,
        estimatedPromptTokens,
        findings: injectionFindings
      };
    }
  }

  return {
    allowed: true,
    code: "ALLOWED",
    reason: "Request passed all governance guardrails.",
    estimatedPromptTokens,
    findings: []
  };
}
