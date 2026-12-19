import crypto from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AppConfig } from "../config.js";
import type { FixedWindowRateLimiter, RateLimitResult } from "../security/rateLimit.js";
import type { InferenceProvider } from "../services/inferenceProvider.js";
import type { GovernanceStore } from "../store/interface.js";
import type { TokenPayload } from "../types.js";

export class HttpError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(statusCode: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "HttpError";
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export interface GatewayDeps {
  config: AppConfig;
  store: GovernanceStore;
  authLimiter: FixedWindowRateLimiter;
  gatewayLimiter: FixedWindowRateLimiter;
  inferenceProvider: InferenceProvider;
}

export interface RequestContext {
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  params: Record<string, string>;
  requestId: string;
  ipAddress: string;
  deps: GatewayDeps;
  auth: TokenPayload | null;
}

export function extractClientIp(req: IncomingMessage): string {
  const remote = req.socket.remoteAddress ?? "127.0.0.1";
  return remote.startsWith("::ffff:") ? remote.slice(7) : remote;
}

export function applySecurityHeaders(res: ServerResponse, requestId: string): void {
  res.setHeader("X-Request-Id", requestId);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
}

export function applyRateLimitHeaders(res: ServerResponse, limit: RateLimitResult): void {
  res.setHeader("X-RateLimit-Limit", String(limit.limit));
  res.setHeader("X-RateLimit-Remaining", String(limit.remaining));
  res.setHeader("X-RateLimit-Reset", String(Math.ceil(limit.resetAtMs / 1000)));
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
  }
}

export function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const serialized = JSON.stringify(body);
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", Buffer.byteLength(serialized));
  res.end(serialized);
}

export async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  const contentType = req.headers["content-type"] ?? "";
  if (contentType && !contentType.toLowerCase().includes("application/json")) {
    throw new HttpError(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json.");
  }

  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        req.resume();
        fail(new HttpError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds ${maxBytes} bytes.`));
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new HttpError(400, "INVALID_JSON", "Request body must be valid JSON."));
      }
    });

    req.on("error", (err) => fail(err));
  });
}

export function createRequestContext(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  params: Record<string, string>,
  deps: GatewayDeps
): RequestContext {
  const requestId = crypto.randomUUID();
  applySecurityHeaders(res, requestId);
  return {
    req,
    res,
    url,
    params,
    requestId,
    ipAddress: extractClientIp(req),
    deps,
    auth: null
  };
}
