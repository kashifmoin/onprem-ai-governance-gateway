import crypto from "node:crypto";
import type { Role, TokenPayload } from "../types.js";

const VALID_ROLES = new Set<Role>(["admin", "auditor", "operator", "member"]);

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64url");
}

function base64UrlDecodeToString(input: string): string {
  return Buffer.from(input, "base64url").toString("utf8");
}

function signSegment(signingInput: string, secret: string): Buffer {
  return crypto.createHmac("sha256", secret).update(signingInput).digest();
}

export interface SignTokenOptions {
  sub: string;
  email: string;
  role: Role;
  department: string;
  ttlSeconds: number;
  nowSeconds?: number;
}

export interface SignedTokenResult {
  token: string;
  payload: TokenPayload;
}

/**
 * Signs a compact HS256 JWT using HMAC-SHA256.
 */
export function signAccessToken(options: SignTokenOptions, secret: string): SignedTokenResult {
  if (secret.length < 32) {
    throw new Error("JWT secret must be at least 32 characters.");
  }

  const iat = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const exp = iat + options.ttlSeconds;
  const payload: TokenPayload = {
    sub: options.sub,
    email: options.email,
    role: options.role,
    department: options.department,
    jti: crypto.randomUUID(),
    iat,
    exp
  };

  const headerEncoded = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadEncoded = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${headerEncoded}.${payloadEncoded}`;
  const signatureEncoded = base64UrlEncode(signSegment(signingInput, secret));

  return {
    token: `${signingInput}.${signatureEncoded}`,
    payload
  };
}

export class TokenVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TokenVerificationError";
  }
}

/**
 * Verifies an HS256 JWT strictly: rejects alg confusion, tampered signatures (timingSafeEqual),
 * malformed claims, and expired tokens.
 */
export function verifyAccessToken(
  token: string,
  secret: string,
  nowSeconds: number = Math.floor(Date.now() / 1000)
): TokenPayload {
  const segments = token.split(".");
  if (segments.length !== 3) {
    throw new TokenVerificationError("Malformed JWT structure.");
  }

  const [headerSeg, payloadSeg, sigSeg] = segments as [string, string, string];
  if (!headerSeg || !payloadSeg || !sigSeg) {
    throw new TokenVerificationError("Empty JWT segment.");
  }

  let header: unknown;
  try {
    header = JSON.parse(base64UrlDecodeToString(headerSeg));
  } catch {
    throw new TokenVerificationError("Invalid JWT header encoding.");
  }

  if (
    typeof header !== "object" ||
    header === null ||
    (header as Record<string, unknown>).alg !== "HS256" ||
    (header as Record<string, unknown>).typ !== "JWT"
  ) {
    throw new TokenVerificationError("Unsupported JWT algorithm or type.");
  }

  const expectedSig = signSegment(`${headerSeg}.${payloadSeg}`, secret);
  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(sigSeg, "base64url");
  } catch {
    throw new TokenVerificationError("Invalid JWT signature encoding.");
  }

  if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
    throw new TokenVerificationError("Invalid JWT signature.");
  }

  let rawPayload: unknown;
  try {
    rawPayload = JSON.parse(base64UrlDecodeToString(payloadSeg));
  } catch {
    throw new TokenVerificationError("Invalid JWT payload JSON.");
  }

  if (typeof rawPayload !== "object" || rawPayload === null) {
    throw new TokenVerificationError("JWT payload must be an object.");
  }

  const candidate = rawPayload as Record<string, unknown>;
  if (
    typeof candidate.sub !== "string" ||
    typeof candidate.email !== "string" ||
    typeof candidate.role !== "string" ||
    !VALID_ROLES.has(candidate.role as Role) ||
    typeof candidate.department !== "string" ||
    typeof candidate.jti !== "string" ||
    typeof candidate.iat !== "number" ||
    typeof candidate.exp !== "number"
  ) {
    throw new TokenVerificationError("JWT claims failed schema validation.");
  }

  if (candidate.exp <= nowSeconds) {
    throw new TokenVerificationError("JWT has expired.");
  }

  if (candidate.iat > nowSeconds + 60) {
    throw new TokenVerificationError("JWT issued-at timestamp is in the future.");
  }

  return {
    sub: candidate.sub,
    email: candidate.email,
    role: candidate.role as Role,
    department: candidate.department,
    jti: candidate.jti,
    iat: candidate.iat,
    exp: candidate.exp
  };
}
