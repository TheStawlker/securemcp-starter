import { describe, expect, test } from 'bun:test';
import { createStaticTokenVerifier, generateToken, sha256Hex } from '../src/security/auth.ts';
import { createLogger, redact, scrubString } from '../src/security/logger.ts';
import { RateLimiter } from '../src/security/rateLimit.ts';

describe('static token verifier', () => {
    const token = generateToken();
    const verifier = createStaticTokenVerifier({
        tokens: [{ clientId: 'alice', sha256: sha256Hex(token) }],
        tokenTtlSeconds: 600,
        publicUrl: new URL('http://127.0.0.1:3000/mcp')
    });

    test('accepts a valid token and sets expiry + resource', async () => {
        const info = await verifier.verifyAccessToken(token);
        expect(info.clientId).toBe('alice');
        expect(info.scopes).toEqual(['mcp']);
        expect(info.expiresAt).toBeGreaterThan(Date.now() / 1000);
        expect(info.resource?.href).toBe('http://127.0.0.1:3000/mcp');
    });

    test('rejects wrong, short and oversized tokens', async () => {
        await expect(verifier.verifyAccessToken(generateToken())).rejects.toThrow();
        await expect(verifier.verifyAccessToken('short')).rejects.toThrow();
        await expect(verifier.verifyAccessToken('x'.repeat(5000))).rejects.toThrow();
    });

    test('tokens are random and prefixed', () => {
        expect(generateToken()).not.toBe(generateToken());
        expect(generateToken()).toMatch(/^smcp_[A-Za-z0-9_-]{43}$/);
    });
});

describe('safe logging', () => {
    test('redacts sensitive keys', () => {
        const out = redact({ authorization: 'Bearer abc', password: 'p', nested: { apiKey: 'k', ok: 1 } }) as any;
        expect(out.authorization).toBe('[REDACTED]');
        expect(out.password).toBe('[REDACTED]');
        expect(out.nested.apiKey).toBe('[REDACTED]');
        expect(out.nested.ok).toBe(1);
    });

    test('scrubs secrets inside free text', () => {
        const t = generateToken();
        const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
        const s = scrubString(`header Bearer ${t} jwt ${jwt} key ${t}`);
        expect(s).not.toContain(t);
        expect(s).not.toContain(jwt);
    });

    test('strips control characters (log injection)', () => {
        expect(scrubString('a\nb\u001b[31mc')).not.toMatch(/[\n\u001b]/);
    });

    test('logger writes JSON without secrets', () => {
        const lines: string[] = [];
        const log = createLogger('info', l => lines.push(l));
        log.debug('hidden');
        log.info('login', { token: 'smcp_secretsecretsecret', user: 'alice' });
        expect(lines).toHaveLength(1);
        expect(lines[0]).not.toContain('secretsecret');
        expect(JSON.parse(lines[0]!).user).toBe('alice');
    });
});

describe('rate limiter', () => {
    test('allows the burst then blocks with Retry-After, then refills', () => {
        let now = 0;
        const rl = new RateLimiter(60, 3, 100, () => now);
        expect(rl.take('a').allowed).toBe(true);
        expect(rl.take('a').allowed).toBe(true);
        expect(rl.take('a').allowed).toBe(true);
        const blocked = rl.take('a');
        expect(blocked.allowed).toBe(false);
        if (!blocked.allowed) expect(blocked.retryAfterSeconds).toBe(1);
        expect(rl.take('b').allowed).toBe(true); // independent key
        now += 1000;
        expect(rl.take('a').allowed).toBe(true);
    });

    test('caps memory by evicting old keys', () => {
        const rl = new RateLimiter(60, 1, 10);
        for (let i = 0; i < 100; i++) rl.take(`k${i}`);
        expect(rl.size).toBe(10);
    });
});
