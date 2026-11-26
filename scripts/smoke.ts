/**
 * End-to-end smoke test against a running server.
 * Usage: MCP_URL=http://127.0.0.1:3000/mcp MCP_TOKEN=smcp_... bun run smoke
 */
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

const url = new URL(process.env.MCP_URL ?? 'http://127.0.0.1:3000/mcp');
const token = process.env.MCP_TOKEN;
if (!token) {
    console.error('Set MCP_TOKEN');
    process.exit(1);
}

const unauth = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })
});
console.log(`Without token -> HTTP ${unauth.status} (${unauth.headers.get('www-authenticate') ?? 'no challenge'})`);

const client = new Client({ name: 'smoke', version: '1.0.0' });
await client.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
const tools = await client.listTools();
console.log('With token -> tools:', tools.tools.map(t => t.name).join(', '));
const res = await client.callTool({ name: 'server_time', arguments: { timeZone: 'Europe/Paris' } });
console.log('server_time ->', JSON.stringify(res.structuredContent ?? res.content));
await client.close();
