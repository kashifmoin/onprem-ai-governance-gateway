export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtMs: number;
  retryAfterSeconds: number;
}

interface Bucket {
  count: number;
  resetAtMs: number;
}

/**
 * Deterministic fixed-window rate limiter with bounded memory cleanup.
 * Separate instances enforce independent quotas for auth endpoints vs. inference traffic.
 */
export class FixedWindowRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly buckets = new Map<string, Bucket>();
  private readonly nowFn: () => number;

  constructor(maxRequests: number, windowMs: number, nowFn: () => number = () => Date.now()) {
    if (maxRequests < 1 || windowMs < 1000) {
      throw new Error("Invalid rate limiter configuration.");
    }
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.nowFn = nowFn;
  }

  consume(key: string): RateLimitResult {
    const now = this.nowFn();
    this.evictExpiredIfNeeded(now);

    const existing = this.buckets.get(key);
    if (!existing || existing.resetAtMs <= now) {
      const resetAtMs = now + this.windowMs;
      this.buckets.set(key, { count: 1, resetAtMs });
      return {
        allowed: true,
        limit: this.maxRequests,
        remaining: Math.max(0, this.maxRequests - 1),
        resetAtMs,
        retryAfterSeconds: 0
      };
    }

    if (existing.count >= this.maxRequests) {
      const retryAfterSeconds = Math.max(1, Math.ceil((existing.resetAtMs - now) / 1000));
      return {
        allowed: false,
        limit: this.maxRequests,
        remaining: 0,
        resetAtMs: existing.resetAtMs,
        retryAfterSeconds
      };
    }

    existing.count += 1;
    return {
      allowed: true,
      limit: this.maxRequests,
      remaining: Math.max(0, this.maxRequests - existing.count),
      resetAtMs: existing.resetAtMs,
      retryAfterSeconds: 0
    };
  }

  reset(): void {
    this.buckets.clear();
  }

  private evictExpiredIfNeeded(now: number): void {
    if (this.buckets.size < 2048) {
      return;
    }
    for (const [bucketKey, bucket] of this.buckets.entries()) {
      if (bucket.resetAtMs <= now) {
        this.buckets.delete(bucketKey);
      }
    }
  }
}
