/**
 * In-memory token-bucket rate limiter.
 *
 * Good for a single instance. For several replicas, put the same logic behind
 * Redis/Valkey or your API gateway (see README "Scaling").
 * The number of tracked keys is capped so that an attacker rotating IPs cannot
 * exhaust memory: the least recently used bucket is evicted first.
 */
export type RateLimitDecision = { allowed: true; remaining: number } | { allowed: false; retryAfterSeconds: number };

export class RateLimiter {
    private readonly buckets = new Map<string, { tokens: number; updated: number }>();
    private readonly refillPerMs: number;

    constructor(
        private readonly perMinute: number,
        private readonly burst: number,
        private readonly maxKeys = 10_000,
        private readonly now: () => number = () => Date.now()
    ) {
        this.refillPerMs = perMinute / 60_000;
    }

    take(key: string, cost = 1): RateLimitDecision {
        const t = this.now();
        let bucket = this.buckets.get(key);
        if (bucket) {
            this.buckets.delete(key); // re-insert to keep LRU order
            bucket.tokens = Math.min(this.burst, bucket.tokens + (t - bucket.updated) * this.refillPerMs);
            bucket.updated = t;
        } else {
            bucket = { tokens: this.burst, updated: t };
            if (this.buckets.size >= this.maxKeys) {
                const oldest = this.buckets.keys().next().value;
                if (oldest !== undefined) this.buckets.delete(oldest);
            }
        }
        this.buckets.set(key, bucket);
        if (bucket.tokens >= cost) {
            bucket.tokens -= cost;
            return { allowed: true, remaining: Math.floor(bucket.tokens) };
        }
        const missing = cost - bucket.tokens;
        return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil(missing / this.refillPerMs / 1000)) };
    }

    get size(): number {
        return this.buckets.size;
    }
}
