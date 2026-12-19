import crypto from "node:crypto";
import type { AddressInfo } from "node:net";
import { createGatewayApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { SqliteStore } from "../src/store/sqliteStore.js";

function percentile(sorted: number[], p: number): number {
  const index = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number((sorted[index] ?? 0).toFixed(3));
}

async function main(): Promise<void> {
  const iterations = Number(process.env.BENCH_ITERATIONS ?? 200);
  const config = loadConfig({
    NODE_ENV: "test",
    HOST: "127.0.0.1",
    PORT: "0",
    JWT_SECRET: crypto.randomBytes(32).toString("hex"),
    STORAGE_DRIVER: "sqlite",
    SQLITE_PATH: ":memory:",
    AUTH_RATE_LIMIT_MAX: "1000",
    GATEWAY_RATE_LIMIT_MAX: "10000",
    BOOTSTRAP_ADMIN_EMAIL: "bench-admin@example.com",
    BOOTSTRAP_ADMIN_PASSWORD: "BenchSecurePassword#2026!"
  });

  const app = createGatewayApp({ config, store: new SqliteStore(":memory:") });
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", () => resolve()));
  const addr = app.server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: "bench-admin@example.com",
        password: "BenchSecurePassword#2026!"
      })
    });
    const loginData = (await loginRes.json()) as { accessToken: string };
    const token = loginData.accessToken;

    const latencies: number[] = [];
    const totalStart = performance.now();

    for (let i = 0; i < iterations; i += 1) {
      const started = performance.now();
      const res = await fetch(`${baseUrl}/api/v1/gateway/infer`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          model: "llama3.2:8b-local",
          prompt: `Generate compliance audit summary batch item #${i + 1} for internal cluster telemetry.`,
          maxOutputTokens: 256
        })
      });
      if (res.status !== 200) {
        throw new Error(`Benchmark request ${i} failed with status ${res.status}`);
      }
      await res.json();
      latencies.push(performance.now() - started);
    }

    const totalMs = performance.now() - totalStart;
    latencies.sort((a, b) => a - b);

    const verifyRes = await fetch(`${baseUrl}/api/v1/audit/verify`, {
      headers: { authorization: `Bearer ${token}` }
    });
    const verification = (await verifyRes.json()) as { valid: boolean; checkedCount: number };

    console.log(
      JSON.stringify(
        {
          benchmark: "onprem-ai-governance-gateway",
          nodeVersion: process.version,
          storageDriver: "sqlite (:memory:)",
          iterations,
          totalMs: Number(totalMs.toFixed(2)),
          requestsPerSecond: Number(((iterations / totalMs) * 1000).toFixed(1)),
          latencyMs: {
            p50: percentile(latencies, 50),
            p95: percentile(latencies, 95),
            p99: percentile(latencies, 99)
          },
          auditChainVerified: verification.valid,
          auditEventsVerified: verification.checkedCount
        },
        null,
        2
      )
    );
  } finally {
    await app.close();
  }
}

void main();
