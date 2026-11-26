import { describe, expect, test } from 'bun:test';
import { ConfigError, loadConfig } from '../src/config.ts';
import { makeToken } from './helpers.ts';

describe('config', () => {
    test('refuses to start without tokens', () => {
        expect(() => loadConfig({})).toThrow(ConfigError);
    });

    test('rejects plaintext tokens (only sha256 hashes are accepted)', () => {
        expect(() => loadConfig({ MCP_TOKENS: 'alice:my-plain-password' })).toThrow(/sha256/);
    });

    test('rejects duplicate client ids', () => {
        const a = makeToken('alice');
        const b = makeToken('alice');
        expect(() => loadConfig({ MCP_TOKENS: `${a.entry},${b.entry}` })).toThrow(/duplicate/);
    });

    test('requires https when exposed to the network', () => {
        const { entry } = makeToken();
        expect(() => loadConfig({ MCP_TOKENS: entry, HOST: '0.0.0.0', MCP_PUBLIC_URL: 'http://mcp.example.com/mcp' })).toThrow(/https/);
        const ok = loadConfig({ MCP_TOKENS: entry, HOST: '0.0.0.0', MCP_PUBLIC_URL: 'https://mcp.example.com/mcp' });
        expect(ok.allowedHosts).toContain('mcp.example.com');
    });

    test('safe defaults', () => {
        const { entry } = makeToken();
        const c = loadConfig({ MCP_TOKENS: entry });
        expect(c.host).toBe('127.0.0.1');
        expect(c.allowedOrigins).toEqual([]);
        expect(c.trustProxy).toBe(false);
        expect(c.maxBodyBytes).toBe(1024 * 1024);
    });
});
