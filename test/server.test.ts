import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { MCP_HEADERS, rpc, startTestServer } from './helpers.ts';

type Srv = ReturnType<typeof startTestServer>;

describe('MCP server over Streamable HTTP', () => {
    let srv: Srv;
    let client: Client;

    beforeAll(async () => {
        srv = startTestServer();
        client = new Client({ name: 'test', version: '1.0.0' });
        await client.connect(
            new StreamableHTTPClientTransport(srv.url, { requestInit: { headers: { Authorization: `Bearer ${srv.token}` } } })
        );
    });
    afterAll(async () => {
        await client.close();
        await srv.stop();
    });

    test('healthz is public', async () => {
        const res = await fetch(new URL('/healthz', srv.url));
        expect(res.status).toBe(200);
        expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    });

    test('authenticated client lists the read-only tools', async () => {
        const { tools } = await client.listTools();
        expect(tools.map(t => t.name).sort()).toEqual(['search_docs', 'server_time']);
        expect(tools.every(t => t.annotations?.readOnlyHint)).toBe(true);
    });

    test('tool call works', async () => {
        const res = await client.callTool({ name: 'search_docs', arguments: { query: 'rate' } });
        expect(JSON.stringify(res.content)).toContain('Rate limits');
        const time = await client.callTool({ name: 'server_time', arguments: { timeZone: 'Europe/Paris' } });
        expect((time.structuredContent as any).utc).toMatch(/Z$/);
    });

    test('zod rejects bad input before the handler runs', async () => {
        const tooLong = await client.callTool({ name: 'search_docs', arguments: { query: 'x'.repeat(500) } });
        expect(tooLong.isError).toBe(true);
        const extra = await client.callTool({ name: 'search_docs', arguments: { query: 'a', evil: '$(rm -rf /)' } });
        expect(extra.isError).toBe(true);
        const tz = await client.callTool({ name: 'server_time', arguments: { timeZone: '../../etc/passwd' } });
        expect(tz.isError).toBe(true);
    });

    test('missing token -> 401 with Bearer challenge', async () => {
        const res = await fetch(srv.url, { method: 'POST', headers: MCP_HEADERS, body: rpc('tools/list') });
        expect(res.status).toBe(401);
        expect(res.headers.get('www-authenticate')).toMatch(/^Bearer /);
    });

    test('wrong token -> 401', async () => {
        const res = await fetch(srv.url, {
            method: 'POST',
            headers: { ...MCP_HEADERS, authorization: 'Bearer smcp_this-is-not-a-valid-token-at-all-000000' },
            body: rpc('tools/list')
        });
        expect(res.status).toBe(401);
        expect(res.headers.get('www-authenticate')).toContain('invalid_token');
    });

    test('token in query string is NOT accepted', async () => {
        const u = new URL(srv.url);
        u.searchParams.set('access_token', srv.token);
        const res = await fetch(u, { method: 'POST', headers: MCP_HEADERS, body: rpc('tools/list') });
        expect(res.status).toBe(401);
    });

    test('foreign Host header is rejected (DNS rebinding)', async () => {
        const res = await fetch(srv.url, {
            method: 'POST',
            headers: { ...MCP_HEADERS, host: 'evil.example.com', authorization: `Bearer ${srv.token}` },
            body: rpc('tools/list')
        });
        expect(res.status).toBe(403);
    });

    test('foreign Origin is rejected (CSRF from a browser)', async () => {
        const res = await fetch(srv.url, {
            method: 'POST',
            headers: { ...MCP_HEADERS, origin: 'https://evil.example.com', authorization: `Bearer ${srv.token}` },
            body: rpc('tools/list')
        });
        expect(res.status).toBe(403);
    });

    test('oversized body -> 413', async () => {
        const big = rpc('tools/call', { name: 'search_docs', arguments: { query: 'x'.repeat(srv.config.maxBodyBytes) } });
        const res = await fetch(srv.url, {
            method: 'POST',
            headers: { ...MCP_HEADERS, authorization: `Bearer ${srv.token}` },
            body: big
        });
        expect(res.status).toBe(413);
    });

    test('unknown path -> 404', async () => {
        const res = await fetch(new URL('/admin', srv.url));
        expect(res.status).toBe(404);
    });

    test('logs never contain the token', () => {
        expect(srv.logs.length).toBeGreaterThan(0);
        expect(srv.logs.join('\n')).not.toContain(srv.token);
    });
});

describe('rate limiting', () => {
    test('per-client limit returns 429 with Retry-After', async () => {
        const srv = startTestServer({ RATE_LIMIT_PER_MINUTE: '1', RATE_LIMIT_BURST: '2' });
        try {
            const call = () =>
                fetch(srv.url, {
                    method: 'POST',
                    headers: { ...MCP_HEADERS, authorization: `Bearer ${srv.token}` },
                    body: rpc('tools/list')
                });
            const statuses = [];
            for (let i = 0; i < 4; i++) statuses.push((await call()).status);
            expect(statuses.slice(0, 2).every(s => s === 200)).toBe(true);
            const last = await call();
            expect(last.status).toBe(429);
            expect(Number(last.headers.get('retry-after'))).toBeGreaterThan(0);
        } finally {
            await srv.stop();
        }
    });

    test('per-IP limit applies before auth (slows brute force)', async () => {
        const srv = startTestServer({ IP_RATE_LIMIT_PER_MINUTE: '5' });
        try {
            const statuses: number[] = [];
            for (let i = 0; i < 15; i++) {
                const r = await fetch(srv.url, {
                    method: 'POST',
                    headers: { ...MCP_HEADERS, authorization: `Bearer smcp_guess_${i}_aaaaaaaaaaaaaaaaaaaaaaaa` },
                    body: rpc('tools/list')
                });
                statuses.push(r.status);
            }
            expect(statuses).toContain(401);
            expect(statuses).toContain(429);
        } finally {
            await srv.stop();
        }
    });
});
