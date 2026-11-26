import { generateToken, sha256Hex } from '../src/security/auth.ts';
import { loadConfig, type Config } from '../src/config.ts';
import { createApp } from '../src/server.ts';
import { createLogger } from '../src/security/logger.ts';

export function makeToken(clientId = 'alice') {
    const token = generateToken();
    return { token, entry: `${clientId}:${sha256Hex(token)}` };
}

/** Start a real Bun HTTP server on a random port with a fresh token. */
export function startTestServer(env: Record<string, string> = {}) {
    const alice = makeToken('alice');
    const base: Record<string, string> = { MCP_TOKENS: alice.entry, LOG_LEVEL: 'silent', PORT: '0', ...env };
    // First pass to learn the port, then rebuild config with the real public URL.
    const lines: string[] = [];
    let app: ReturnType<typeof createApp> | undefined;
    const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: (req, srv) => app!.fetch(req, srv.requestIP(req)?.address) });
    const url = `http://127.0.0.1:${server.port}/mcp`;
    const config: Config = loadConfig({ MCP_PUBLIC_URL: url, ...base });
    app = createApp(config, createLogger('debug', l => lines.push(l)));
    return {
        url: new URL(url),
        token: alice.token,
        logs: lines,
        config,
        async stop() {
            await app!.close();
            server.stop(true);
        }
    };
}

export const MCP_HEADERS = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };

export function rpc(method: string, params: Record<string, unknown> = {}, id = 1) {
    return JSON.stringify({ jsonrpc: '2.0', id, method, params });
}
