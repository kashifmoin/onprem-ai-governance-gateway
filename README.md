# On-Premise AI Governance Gateway

**Zero-trust, modular TypeScript control plane for governing on-premise LLM inference with `scrypt` authentication, signed HS256 JWT RBAC, SQLite/in-memory persistence, DLP/prompt-injection guardrails, rate limiting, and SHA-256 hash-chained audit logs.**

Built for security-conscious engineering teams that deploy local LLMs (Ollama, vLLM, llama.cpp) inside private networks and require **strict authentication on every write endpoint**, **deterministic policy enforcement before inference**, **verifiable tamper-evident audit trails**, and **minimal supply-chain footprint** (`zod` is the sole runtime dependency; HTTP, cryptography, and SQLite use Node.js standard library modules).

> **Reference Showcase:** Clean-room, MIT-licensed engineering architecture. All sample identities, policies, and benchmarks use 100% synthetic data.

---

## Architecture Overview

```mermaid
flowchart LR
    C["Internal Client / App"] -->|"HTTPS via TLS Proxy"| R["HTTP Router + Security Headers<br/>(Body Cap, CSP, Request-ID)"]

    subgraph auth_plane ["Authentication & Rate Limiting"]
        R --> RL["Fixed-Window Rate Limiter<br/>(Auth IP + Per-Actor Quota)"]
        RL --> MW["JWT HS256 Verifier +<br/>Token Revocation + RBAC"]
    end

    subgraph routes ["Modular Route Handlers"]
        MW --> AUTH["/api/v1/auth/*<br/>scrypt + timingSafeEqual"]
        MW --> GW["/api/v1/gateway/*<br/>Policies CRUD + /infer"]
        MW --> AUD["/api/v1/audit/*<br/>Logs + Chain Verification"]
        R --> HLTH["/health & /ready<br/>Minimal Liveness Probes"]
    end

    subgraph enforcement ["Governance & Persistence"]
        GW --> PG["Policy Guard Engine<br/>Model Allowlist, Token Caps,<br/>PII DLP & Injection Checks"]
        PG --> LLM["On-Premise LLM Upstream<br/>(or Local Mock Provider)"]
        AUTH --> DB[("GovernanceStore<br/>SQLite WAL (node:sqlite)<br/>or InMemoryStore")]
        GW --> DB
        AUD --> DB
    end
```

---

## Security & Governance Controls

| Control | Implementation | Protection |
|---|---|---|
| **Password Storage** | `crypto.scryptSync` (`N=16384, r=8, p=1`, 64-byte key) + fresh 16-byte CSPRNG salt per user + `crypto.timingSafeEqual` + constant-time dummy verification on unknown emails | Resists rainbow tables, GPU cracking, and login timing enumeration |
| **Zero Unauthenticated Writes** | Every write route (`POST/PATCH/DELETE` policies, user provisioning, `/infer`, `/logout`) enforces Bearer HS256 JWT + `jti` revocation check + active-user check | Eliminates unauthorized configuration tampering or unattributed LLM usage |
| **Algorithm & Claim Hardening** | Strict `alg === "HS256"` & `typ === "JWT"`, HMAC-SHA256 verified via `timingSafeEqual`, explicit `exp`/`iat` bounds, zero `alg: none` acceptance | Blocks JWT signature forgery and algorithm confusion |
| **RBAC Separation of Duties** | 4 distinct roles: `admin` (users & full policy lifecycle), `operator` (create/update policies), `auditor` (read/verify audit logs), `member` (governed inference) | Enforces least privilege across platform ops and compliance |
| **Pre-Inference Guardrails** | Zod payload validation, role allowlist, model allowlist, prompt/output token caps, DLP/PII detector (emails, SSNs, payment cards, private keys, API tokens), prompt-injection detector | Prevents sensitive data exfiltration and jailbreak attempts before reaching the model |
| **Tamper-Evident Audit Log** | Every allow/deny/error event is canonicalized and SHA-256 hash-chained (`prevHash -> eventHash`), verifiable via `GET /api/v1/audit/verify` | Immediately detects silent tampering or row deletion in compliance logs |
| **Fail-Closed Startup** | `loadConfig()` rejects missing, short (`< 32` chars), or placeholder `JWT_SECRET` values; `MAX_BODY_BYTES` caps JSON bodies (`413 Payload Too Large`) | Eliminates insecure defaults and memory-exhaustion payloads |
| **Supply-Chain Hygiene** | Only 1 runtime dependency (`zod`), built-in `node:http`, `node:crypto`, `node:sqlite`, **`0` npm audit vulnerabilities** | Minimizes CVE exposure in air-gapped deployments |

---

## API Endpoint Matrix

| Method & Path | Auth | Required Roles | Description |
|---|---|---|---|
| `GET /health` | Public | — | Minimal liveness check |
| `GET /ready` | Public | — | Storage driver readiness check (`sqlite` or `memory`) |
| `POST /api/v1/auth/login` | Public (Rate-Limited) | — | Credential verification (`scrypt`) → signed Bearer JWT |
| `POST /api/v1/auth/logout` | Bearer JWT | Any authenticated | Revokes current token `jti` immediately |
| `GET /api/v1/auth/me` | Bearer JWT | Any authenticated | Returns active authenticated user profile (never exposes password hash) |
| `GET /api/v1/auth/users` | Bearer JWT | `admin` | Lists provisioned user accounts |
| `POST /api/v1/auth/users` | Bearer JWT | `admin` | Provisions a new user with per-user salted `scrypt` hash |
| `GET /api/v1/gateway/policies` | Bearer JWT | Any authenticated | Lists governance policies |
| `POST /api/v1/gateway/policies` | Bearer JWT | `admin`, `operator` | Creates a validated governance policy |
| `PATCH /api/v1/gateway/policies/:id` | Bearer JWT | `admin`, `operator` | Updates an existing governance policy |
| `DELETE /api/v1/gateway/policies/:id` | Bearer JWT | `admin` | Deletes a governance policy |
| `POST /api/v1/gateway/infer` | Bearer JWT (Rate-Limited) | Policy-permitted roles | Evaluates guardrails, executes on-prem inference, appends audit hash |
| `GET /api/v1/audit/logs` | Bearer JWT | `admin`, `auditor` | Queries structured audit trail (`limit`, `actorId`, `action`, `outcome`) |
| `GET /api/v1/audit/verify` | Bearer JWT | `admin`, `auditor` | Recomputes and verifies full SHA-256 audit hash chain |

---

## Quick Start

```bash
cp .env.example .env
# Generate a CSPRNG secret and set JWT_SECRET in .env:
node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"

npm install
npm run typecheck
npm test
npm run dev
```

---

## Verified Local Tests & Benchmarks

Run the full verification suite locally:

```bash
npm run typecheck   # Strict TypeScript check (tsc --noEmit)
npm run build       # Emit dist/ ESM output
npm test            # Vitest unit, dual-store contract, and HTTP integration suites
npm run benchmark   # Local throughput + p50/p95/p99 latency + audit-chain verification
npm run scan        # Automated secret & hygiene leak scanner (--strict)
```

### Measured Local Results

| Check | Result |
|---|---|
| `npm run typecheck` (`tsc --noEmit`) | **0 errors** |
| `npm test` (Vitest 5.1.2 / Node 26.10.0) | **4 test files, 16/16 tests PASS (0.95s)** — covers scrypt/JWT/policyGuard, InMemory + SQLite (`:memory:` & WAL file) store contracts, rate limiter, and end-to-end HTTP integration (including `401` on all 11 protected endpoints) |
| `npm run benchmark` (`200` authenticated SQLite-audited HTTP inference calls) | **1,374 req/s · p50 = 0.644 ms · p95 = 1.438 ms · p99 = 3.008 ms · 201/201 audit hashes verified** |
| `npm run scan` (`scripts/leak-scan.mjs --strict`) | **0 findings across all tracked files** |
| `npm audit` | **0 vulnerabilities** |

---

## Repository Structure

```text
onprem-ai-governance-gateway/
├── .github/workflows/ci.yml       # Node 22 & 24 matrix: leak scan, typecheck, build, test, benchmark smoke
├── .env.example                   # Documented runtime configuration template
├── docs/
│   ├── ARCHITECTURE.md            # Control-plane lifecycle, store contract, upstream LLM adapter
│   └── SECURITY-MODEL.md          # Threat model, cryptographic parameters, OWASP API/LLM mapping
├── scripts/
│   ├── benchmark.ts               # Reproducible HTTP latency & audit-chain benchmark
│   └── leak-scan.mjs              # Secret & hygiene gate
├── src/
│   ├── app.ts                     # Composition root, router wiring, global error/audit boundary
│   ├── config.ts                  # Fail-closed Zod environment parser
│   ├── index.ts                   # HTTP server entrypoint + graceful shutdown
│   ├── types.ts                   # Domain types
│   ├── http/                      # Request context, security headers, JSON body limiter, auth/RBAC middleware, router
│   ├── routes/                    # Modular routes: health, auth, gateway, audit
│   ├── security/                  # scrypt password, HS256 JWT, fixed-window rate limiter, DLP/injection policy guard
│   ├── services/                  # Local mock provider + upstream HTTP on-prem LLM client
│   └── store/                     # GovernanceStore interface, SHA-256 audit chain, InMemoryStore, SqliteStore (WAL)
└── tests/                         # Security unit tests, dual-store contract tests, rate-limit & HTTP integration tests
```

---

## License

[MIT](LICENSE) — Copyright (c) 2026 Syed Uddin.
