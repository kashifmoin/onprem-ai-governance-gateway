# Architecture Guide

## Request Lifecycle

Every inbound request passes through a deterministic, zero-trust pipeline:

1. **Routing & Security Headers (`src/app.ts`, `src/http/context.ts`)**: Assigns a UUID `X-Request-Id` and attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.
2. **Bounded Payload Parsing (`readJsonBody`)**: Rejects non-JSON `Content-Type` (`415`), invalid JSON (`400`), and bodies exceeding `MAX_BODY_BYTES` (`413`) before validation runs.
3. **Authentication & Revocation (`src/http/middleware.ts`)**: Validates HS256 JWT signature (`crypto.timingSafeEqual`), checks `exp`/`iat` windows, queries `store.isTokenRevoked(jti)`, and verifies the user record is still active.
4. **Role-Based Access Control (`requireRole`)**: Enforces explicit role allowlists per route (`admin`, `operator`, `auditor`, `member`) and emits a `rbac.forbidden` audit record on every denial.
5. **Rate Limiting (`src/security/rateLimit.ts`)**: Independent fixed-window limiters govern authentication attempts per IP and inference calls per authenticated actor, emitting standard `X-RateLimit-*` and `Retry-After` headers.
6. **Policy Guardrail Evaluation (`src/security/policyGuard.ts`)**: Validates model allowlist, role membership, prompt/output token caps, DLP/PII patterns, and prompt-injection heuristics before any prompt reaches the inference provider.
7. **Tamper-Evident Audit Persistence (`src/store/auditHash.ts`)**: Appends a canonicalized SHA-256 hash-chained event linking `prevHash -> eventHash`.

## Storage Abstraction

Both `InMemoryStore` and `SqliteStore` implement `GovernanceStore` (`src/store/interface.ts`) and are verified by the same automated contract suite (`tests/store.test.ts`):

- **`SqliteStore`** uses Node's built-in `node:sqlite` (`DatabaseSync`) with WAL mode, `PRAGMA foreign_keys = ON`, indexed audit columns, and parameterized prepared statements — avoiding native C++ addon build failures across Linux/Windows CI runners.
- **`InMemoryStore`** supports ultra-fast ephemeral testing and stateless prototyping.

## Upstream On-Premise LLM Integration

When `UPSTREAM_LLM_URL` is configured (e.g., an internal Ollama, vLLM, or llama.cpp endpoint), `UpstreamHttpInferenceProvider` forwards approved prompts with an `AbortController` timeout (`UPSTREAM_TIMEOUT_MS`). When unset, `LocalMockInferenceProvider` returns deterministic responses for air-gapped CI testing and local demos without outbound network calls.
