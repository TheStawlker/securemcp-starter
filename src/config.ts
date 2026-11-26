import * as z from 'zod/v4';

/**
 * All configuration comes from environment variables and is validated once at
 * startup. Invalid or unsafe configuration stops the process (fail closed).
 */

const csv = (value: string | undefined): string[] =>
    (value ?? '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);

const boolish = z
    .enum(['true', 'false', '1', '0', 'yes', 'no', ''])
    .optional()
    .transform(v => v === 'true' || v === '1' || v === 'yes');

/** `client-id:sha256hex` — only the SHA-256 hash of each token is ever stored. */
const tokenEntry = z
    .string()
    .regex(/^[A-Za-z0-9._-]{1,64}:[a-f0-9]{64}$/, 'MCP_TOKENS entries must look like "client-id:<64 hex chars sha256>"')
    .transform(entry => {
        const [clientId, sha256] = entry.split(':') as [string, string];
        return { clientId, sha256 };
    });

const EnvSchema = z.object({
    HOST: z.string().default('127.0.0.1'),
    PORT: z.coerce.number().int().min(0).max(65535).default(3000),
    MCP_PUBLIC_URL: z.url().default('http://127.0.0.1:3000/mcp'),
    MCP_TOKENS: z.string().optional(),
    TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(86_400).default(3600),
    ALLOWED_HOSTS: z.string().optional(),
    ALLOWED_ORIGINS: z.string().optional(),
    RATE_LIMIT_PER_MINUTE: z.coerce.number().int().min(1).max(100_000).default(60),
    RATE_LIMIT_BURST: z.coerce.number().int().min(1).max(100_000).default(20),
    IP_RATE_LIMIT_PER_MINUTE: z.coerce.number().int().min(1).max(100_000).default(120),
    MAX_BODY_BYTES: z.coerce.number().int().min(1024).max(10 * 1024 * 1024).default(1024 * 1024),
    TRUST_PROXY: boolish,
    ALLOW_INSECURE_HTTP: boolish,
    LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error', 'silent']).default('info')
});

export type Config = {
    host: string;
    port: number;
    publicUrl: URL;
    tokens: { clientId: string; sha256: string }[];
    tokenTtlSeconds: number;
    allowedHosts: string[];
    allowedOrigins: string[];
    rateLimitPerMinute: number;
    rateLimitBurst: number;
    ipRateLimitPerMinute: number;
    maxBodyBytes: number;
    trustProxy: boolean;
    logLevel: 'debug' | 'info' | 'warn' | 'error' | 'silent';
};

const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);

export class ConfigError extends Error {}

export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
    const parsed = EnvSchema.safeParse(env);
    if (!parsed.success) {
        const issues = parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join('; ');
        throw new ConfigError(`Invalid configuration: ${issues}`);
    }
    const e = parsed.data;

    const tokens = csv(e.MCP_TOKENS).map(entry => {
        const r = tokenEntry.safeParse(entry);
        if (!r.success) throw new ConfigError(r.error.issues[0]?.message ?? 'Invalid MCP_TOKENS entry');
        return r.data;
    });
    if (tokens.length === 0) {
        throw new ConfigError('MCP_TOKENS is empty: refusing to start an unauthenticated MCP server. Run `bun run token:new`.');
    }
    const ids = new Set(tokens.map(t => t.clientId));
    if (ids.size !== tokens.length) throw new ConfigError('MCP_TOKENS contains duplicate client ids');

    const publicUrl = new URL(e.MCP_PUBLIC_URL);
    const exposed = !LOOPBACK.has(e.HOST);
    if (publicUrl.protocol !== 'https:' && (exposed || !LOOPBACK.has(publicUrl.hostname)) && !e.ALLOW_INSECURE_HTTP) {
        throw new ConfigError(
            'MCP_PUBLIC_URL must use https:// when the server is reachable from the network (set ALLOW_INSECURE_HTTP=true only behind a TLS-terminating proxy on a private network).'
        );
    }

    const allowedHosts = csv(e.ALLOWED_HOSTS);
    if (allowedHosts.length === 0) allowedHosts.push(publicUrl.hostname, ...LOOPBACK);

    return {
        host: e.HOST,
        port: e.PORT,
        publicUrl,
        tokens,
        tokenTtlSeconds: e.TOKEN_TTL_SECONDS,
        allowedHosts: [...new Set(allowedHosts)],
        allowedOrigins: csv(e.ALLOWED_ORIGINS),
        rateLimitPerMinute: e.RATE_LIMIT_PER_MINUTE,
        rateLimitBurst: e.RATE_LIMIT_BURST,
        ipRateLimitPerMinute: e.IP_RATE_LIMIT_PER_MINUTE,
        maxBodyBytes: e.MAX_BODY_BYTES,
        trustProxy: e.TRUST_PROXY,
        logLevel: e.LOG_LEVEL
    };
}
