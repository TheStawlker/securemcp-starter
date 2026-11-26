import type { McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';

/**
 * Two read-only example tools. Replace them with your own.
 * Rules followed here (keep them for your tools):
 *  - every input has a strict zod schema with length/size limits (`.strict()` rejects unknown keys);
 *  - tools are read-only and say so (`readOnlyHint`);
 *  - errors returned to the model are generic: no stack traces, paths or secrets.
 */

const DOCS = [
    { id: 'auth', title: 'Authentication', body: 'Every request to /mcp needs an Authorization: Bearer <token> header. Tokens are stored hashed.' },
    { id: 'rate-limits', title: 'Rate limits', body: 'Each client gets a token bucket. Over the limit the server answers 429 with Retry-After.' },
    { id: 'validation', title: 'Input validation', body: 'Tool arguments are validated with zod before the handler runs.' },
    { id: 'logging', title: 'Safe logging', body: 'Logs are JSON, secrets and bearer tokens are redacted automatically.' }
] as const;

export function registerTools(server: McpServer): void {
    server.registerTool(
        'server_time',
        {
            title: 'Server time',
            description: 'Return the current server time in ISO 8601 (UTC) and, optionally, in an IANA time zone.',
            inputSchema: z
                .object({
                    timeZone: z
                        .string()
                        .regex(/^[A-Za-z_]+(\/[A-Za-z0-9_+-]+){0,2}$/, 'Expected an IANA time zone like Europe/Paris')
                        .max(64)
                        .optional()
                        .describe('IANA time zone, e.g. Europe/Paris')
                })
                .strict(),
            outputSchema: z.object({ utc: z.string(), local: z.string().optional() }),
            annotations: { readOnlyHint: true, idempotentHint: false, openWorldHint: false }
        },
        async ({ timeZone }) => {
            const now = new Date();
            let local: string | undefined;
            if (timeZone) {
                try {
                    local = now.toLocaleString('sv-SE', { timeZone }).replace(' ', 'T');
                } catch {
                    return { isError: true, content: [{ type: 'text', text: 'Unknown time zone.' }] };
                }
            }
            const out = { utc: now.toISOString(), ...(local ? { local } : {}) };
            return { content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out };
        }
    );

    server.registerTool(
        'search_docs',
        {
            title: 'Search docs',
            description: 'Search the built-in documentation by keyword (case-insensitive). Read-only.',
            inputSchema: z
                .object({
                    query: z.string().trim().min(1).max(200).describe('Keyword to look for'),
                    limit: z.number().int().min(1).max(10).default(3).describe('Max results (1-10)')
                })
                .strict(),
            annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false }
        },
        async ({ query, limit }) => {
            const q = query.toLowerCase();
            const hits = DOCS.filter(d => d.title.toLowerCase().includes(q) || d.body.toLowerCase().includes(q)).slice(0, limit);
            const text = hits.length ? hits.map(d => `# ${d.title}\n${d.body}`).join('\n\n') : 'No result.';
            return { content: [{ type: 'text', text }] };
        }
    );
}
