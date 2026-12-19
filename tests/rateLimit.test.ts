import { describe, expect, it } from "vitest";
import { FixedWindowRateLimiter } from "../src/security/rateLimit.js";

describe("FixedWindowRateLimiter", () => {
  it("enforces per-key quotas and resets deterministically after window expiry", () => {
    let now = 1_000_000;
    const limiter = new FixedWindowRateLimiter(3, 10_000, () => now);

    expect(limiter.consume("ip:10.0.0.1").remaining).toBe(2);
    expect(limiter.consume("ip:10.0.0.1").remaining).toBe(1);
    expect(limiter.consume("ip:10.0.0.1").remaining).toBe(0);

    const blocked = limiter.consume("ip:10.0.0.1");
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBe(10);

    // Separate key remains unaffected
    expect(limiter.consume("ip:10.0.0.2").allowed).toBe(true);

    // Advance clock past window
    now += 10_001;
    const renewed = limiter.consume("ip:10.0.0.1");
    expect(renewed.allowed).toBe(true);
    expect(renewed.remaining).toBe(2);
  });
});
