/**
 * Generate a new client token.
 * Usage: bun run token:new [client-id]
 * Prints the token ONCE (give it to the client) and the line to add to MCP_TOKENS (store only the hash).
 */
import { generateToken, sha256Hex } from '../src/security/auth.ts';

const clientId = process.argv[2] ?? 'my-client';
if (!/^[A-Za-z0-9._-]{1,64}$/.test(clientId)) {
    console.error('client-id must match [A-Za-z0-9._-]{1,64}');
    process.exit(1);
}
const token = generateToken();
console.log(`Client id : ${clientId}`);
console.log(`Token     : ${token}   <- give this to the MCP client, it is shown only once`);
console.log(`MCP_TOKENS entry (server side, hash only):\n${clientId}:${sha256Hex(token)}`);
