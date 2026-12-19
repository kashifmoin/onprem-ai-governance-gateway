import { z } from "zod";

const WEAK_SECRET_PATTERNS = [
  /^replace-with/i,
  /^changeme/i,
  /^secret/i,
  /^password/i,
  /^default/i,
  /^test$/i
];

const EnvSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  HOST: z.string().min(1).default("127.0.0.1"),
  PORT: z.coerce.number().int().min(0).max(65535).default(8787),
  JWT_SECRET: z.string().min(32, "JWT_SECRET must be at least 32 characters"),
  JWT_TTL_SECONDS: z.coerce.number().int().min(60).max(86400).default(3600),
  STORAGE_DRIVER: z.enum(["sqlite", "memory"]).default("sqlite"),
  SQLITE_PATH: z.string().min(1).default("./data/governance.sqlite"),
  UPSTREAM_LLM_URL: z.string().optional().default(""),
  UPSTREAM_TIMEOUT_MS: z.coerce.number().int().min(500).max(120000).default(15000),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(10000).default(10),
  AUTH_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).max(3600000).default(60000),
  GATEWAY_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(100000).default(60),
  GATEWAY_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).max(3600000).default(60000),
  MAX_BODY_BYTES: z.coerce.number().int().min(1024).max(10485760).default(131072),
  BOOTSTRAP_ADMIN_EMAIL: z.string().optional().default(""),
  BOOTSTRAP_ADMIN_PASSWORD: z.string().optional().default("")
});

export type AppConfig = z.infer<typeof EnvSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = EnvSchema.safeParse(env);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join(".") || "env"}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid gateway configuration: ${details}`);
  }

  const config = parsed.data;
  if (WEAK_SECRET_PATTERNS.some((pattern) => pattern.test(config.JWT_SECRET))) {
    throw new Error("JWT_SECRET matches a placeholder or weak value. Supply a CSPRNG secret.");
  }

  if (config.UPSTREAM_LLM_URL) {
    let url: URL;
    try {
      url = new URL(config.UPSTREAM_LLM_URL);
    } catch {
      throw new Error("UPSTREAM_LLM_URL must be a valid HTTP(S) URL.");
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new Error("UPSTREAM_LLM_URL must use http: or https: protocol.");
    }
  }

  return config;
}
