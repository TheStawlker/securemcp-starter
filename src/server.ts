import {
    createMcpHandler,
    hostHeaderValidationResponse,
    McpServer,
    originValidationResponse,
    requireBearerAuth
} from '@modelcontextprotocol/server';
import type { Config } from './config.ts';
import { createStaticTokenVerifier, MCP_SCOPE } from './security/auth.ts';
import { createLogger, type Logger } from './security/logger.ts';
import { RateLimiter } from './security/rateLimit.ts';
import { registerTools } from './tools/index.ts';

export const SERVER_NAME = 'securemcp-starter';
export const SERVER_VERSION = '1.0.0';

const SECURITY_HEADERS: Record<string, string> = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'"
};

function withHeaders(res: Response, extra: Record<string, string> = {}): Response {
    const headers = new Headers(res.headers);
    for (const [k, v] of Object.entries({ ...SECURITY_HEADERS, ...extra })) headers.set(k, v);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

function jsonError(status: number, message: string, extra: Record<string, string> = {}): Response {
    return withHeaders(
        Response.json({ jsonrpc: '2.0', error: { code: -32000, message }, id: null }, { status }),
        extra
    );
}

export type ClientAddress = (req: Request) => string | undefined;

export type App = {
    fetch(req: Request, clientAddress?: string): Promise<Response>;
    close(): Promise<void>;
};

/** Build the HTTP app. Pure function of the config: easy to test, no global state. */
export function createApp(config: Config, logger: Logger = createLogger(config.logLevel)): App {
    const mcpPath = config.publicUrl.pathname.replace(/\/+$/, '') || '/mcp';
    const gate = requireBearerAuth({
        verifier: createStaticTokenVerifier(config),
        requiredScopes: [MCP_SCOPE],
        expectedResource: config.publicUrl
    });
    const ipLimiter = new RateLimiter(config.ipRateLimitPerMinute, Math.max(config.ipRateLimitPerMinute / 2, 10));
    const clientLimiter = new RateLimiter(config.rateLimitPerMinute, config.rateLimitBurst);

    const handler = createMcpHandler(() => {
        const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION }, { maxToolInputElements: 1000 });
        registerTools(server);
        return server;
    });

    async function route(req: Request, ip: string): Promise<{ res: Response; clientId?: string }> {
        const url = new URL(req.url);

        if (url.pathname === '/healthz' && req.method === 'GET') {
            return { res: withHeaders(Response.json({ status: 'ok' })) };
        }
        if (url.pathname !== mcpPath) return { res: jsonError(404, 'Not found') };

        // 1. DNS-rebinding / cross-site protection.
        const badHost = hostHeaderValidationResponse(req, config.allowedHosts);
        if (badHost) return { res: withHeaders(badHost) };
        const badOrigin = originValidationResponse(req, config.allowedOrigins);
        if (badOrigin) return { res: withHeaders(badOrigin) };

        // 2. Coarse per-IP limit, before auth, to slow down token brute force.
        const ipDecision = ipLimiter.take(`ip:${ip}`);
        if (!ipDecision.allowed) {
            return { res: jsonError(429, 'Too many requests', { 'Retry-After': String(ipDecision.retryAfterSeconds) }) };
        }

        // 3. Body size limit (also enforced by Bun.serve maxRequestBodySize).
        if (req.method === 'POST') {
            const len = Number(req.headers.get('content-length') ?? 'NaN');
            if (!Number.isFinite(len)) return { res: jsonError(411, 'Content-Length required') };
            if (len > config.maxBodyBytes) return { res: jsonError(413, 'Request body too large') };
        }

        // 4. Authentication (OAuth 2.1 bearer semantics, RFC 6750 challenge on failure).
        const auth = await gate(req);
        if (auth instanceof Response) return { res: withHeaders(auth) };

        // 5. Per-client limit.
        const decision = clientLimiter.take(`client:${auth.clientId}`);
        if (!decision.allowed) {
            return {
                res: jsonError(429, 'Rate limit exceeded', { 'Retry-After': String(decision.retryAfterSeconds) }),
                clientId: auth.clientId
            };
        }

        const res = await handler.fetch(req, { authInfo: auth });
        return { res: withHeaders(res, { 'RateLimit-Remaining': String(decision.remaining) }), clientId: auth.clientId };
    }

    return {
        async fetch(req, clientAddress) {
            const started = performance.now();
            const ip =
                (config.trustProxy ? req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() : undefined) ?? clientAddress ?? 'unknown';
            let status = 500;
            let clientId: string | undefined;
            try {
                const out = await route(req, ip);
                status = out.res.status;
                clientId = out.clientId;
                return out.res;
            } catch (err) {
                logger.error('unhandled error', { err });
                return jsonError(500, 'Internal server error');
            } finally {
                const level = status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info';
                logger[level]('request', {
                    method: req.method,
                    path: new URL(req.url).pathname,
                    status,
                    client: clientId ?? null,
                    ip,
                    ms: Math.round(performance.now() - started)
                });
            }
        },
        close: () => handler.close()
    };
}
