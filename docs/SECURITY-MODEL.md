# Security Model

## Threat Mitigations

| Threat / OWASP Category | Mitigation in Gateway |
|---|---|
| **API1 / API5 — Broken Object & Function Level Authorization** | Every write and sensitive read route enforces `requireAuth` and explicit `requireRole(...)`. Zero unauthenticated write endpoints exist (only rate-limited `POST /api/v1/auth/login`). |
| **API2 — Broken Authentication** | Passwords hashed with `crypto.scryptSync` (`N=16384, r=8, p=1`, 64-byte derived key, 16-byte random salt) and verified via `crypto.timingSafeEqual`. Unknown emails run an equivalent dummy `scrypt` check to flatten timing side-channels. Tokens support immediate logout revocation via `jti`. |
| **API4 — Unrestricted Resource Consumption** | Separate auth IP rate limiter and per-actor inference limiter (`429` + `Retry-After`), strict `MAX_BODY_BYTES` body cap (`413`), and policy-level `maxPromptTokens` / `maxOutputTokens` budgets. |
| **LLM01 — Prompt Injection** | Pre-inference `detectPromptInjectionFindings()` blocks instruction-override, system-prompt exfiltration, and jailbreak patterns before model execution. |
| **LLM02 — Sensitive Information Disclosure** | Pre-inference DLP (`detectPiiFindings()`) blocks emails, SSNs, payment card numbers, private key headers, and leaked API tokens (`sk-...`, `ghp_...`, `AKIA...`) with structured audit alerts. |
| **Log Tampering / Repudiation** | Append-only audit events compute `SHA-256(canonicalJson(event + prevHash))`. Any single-byte modification or deleted row fails `GET /api/v1/audit/verify` with the exact broken event ID. |

## Production Deployment Checklist

1. Terminate TLS at a reverse proxy (nginx/Envoy/Caddy) in front of the gateway (`HOST=127.0.0.1`).
2. Supply a 48+ byte CSPRNG `JWT_SECRET` via your secrets manager (never commit `.env`).
3. Keep `UPSTREAM_LLM_URL` pointed strictly to an internal RFC1918 / air-gapped network interface.
4. Schedule periodic `GET /api/v1/audit/verify` checks and ship immutable audit snapshots to your SIEM.
