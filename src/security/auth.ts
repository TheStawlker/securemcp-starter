import { timingSafeEqual } from 'node:crypto';
import type { AuthInfo, OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import type { Config } from '../config.ts';

/** Scope granted to every valid static token; the gate requires it. */
export const MCP_SCOPE = 'mcp';
/** Prefix makes leaked tokens easy to spot by secret scanners. */
export const TOKEN_PREFIX = 'smcp_';

export function sha256Hex(input: string): string {
    return new Bun.CryptoHasher('sha256').update(input).digest('hex');
}

/** 32 random bytes, base64url — ~256 bits of entropy. */
export function generateToken(): string {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    return TOKEN_PREFIX + Buffer.from(bytes).toString('base64url');
}

/**
 * Static bearer-token verifier (API keys).
 * - Only SHA-256 hashes are kept in memory/config, never the token itself.
 * - Every configured hash is compared in constant time, so timing reveals nothing.
 * - Returns a short synthetic `expiresAt` (the SDK requires one) and the
 *   resource URL so `requireBearerAuth({ expectedResource })` can check the audience.
 */
export function createStaticTokenVerifier(config: Pick<Config, 'tokens' | 'tokenTtlSeconds' | 'publicUrl'>): OAuthTokenVerifier {
    const entries = config.tokens.map(t => ({ clientId: t.clientId, hash: Buffer.from(t.sha256, 'hex') }));
    return {
        async verifyAccessToken(token: string): Promise<AuthInfo> {
            if (typeof token !== 'string' || token.length < 20 || token.length > 512) {
                throw new OAuthError(OAuthErrorCode.InvalidToken, 'Invalid access token');
            }
            const candidate = Buffer.from(sha256Hex(token), 'hex');
            let match: string | undefined;
            for (const e of entries) {
                if (timingSafeEqual(candidate, e.hash) && match === undefined) match = e.clientId;
            }
            if (!match) throw new OAuthError(OAuthErrorCode.InvalidToken, 'Invalid access token');
            return {
                token,
                clientId: match,
                scopes: [MCP_SCOPE],
                expiresAt: Math.floor(Date.now() / 1000) + config.tokenTtlSeconds,
                resource: config.publicUrl
            };
        }
    };
}
