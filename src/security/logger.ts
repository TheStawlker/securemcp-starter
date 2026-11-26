/**
 * Structured JSON logger that never writes secrets.
 *
 * - Keys that look sensitive (token, secret, password, authorization, cookie, key...) are replaced by "[REDACTED]".
 * - String values are scrubbed for bearer tokens, JWTs and long hex/base64 secrets.
 * - Depth and string length are capped so a hostile payload cannot flood the logs.
 */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';
const ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40, silent: 100 };

const SENSITIVE_KEY = /(^auth$|pass(word)?|secret|token|authorization|cookie|api[-_]?key|private[-_]?key|credential|session|bearer|signature)/i;
const PATTERNS: [RegExp, string][] = [
    [/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]'],
    [/eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g, '[REDACTED_JWT]'],
    [/\b(sk|pk|ghp|gho|github_pat|xox[abpr]|smcp)_[A-Za-z0-9_-]{10,}\b/g, '[REDACTED_KEY]'],
    [/\b[a-f0-9]{40,}\b/gi, '[REDACTED_HEX]']
];
const MAX_STRING = 2000;
const MAX_DEPTH = 6;

export function scrubString(value: string): string {
    let out = value.length > MAX_STRING ? `${value.slice(0, MAX_STRING)}…[truncated]` : value;
    for (const [re, replacement] of PATTERNS) out = out.replace(re, replacement);
    // Strip control characters (log injection / terminal escape sequences).
    // eslint-disable-next-line no-control-regex
    return out.replace(/[\r\n\t]+/g, ' ').replace(/[\u0000-\u001F\u007F]/g, '');
}

export function redact(value: unknown, depth = 0): unknown {
    if (value === null || value === undefined) return value;
    if (typeof value === 'string') return scrubString(value);
    if (typeof value === 'number' || typeof value === 'boolean') return value;
    if (value instanceof Error) return { name: value.name, message: scrubString(value.message) };
    if (depth >= MAX_DEPTH) return '[MaxDepth]';
    if (Array.isArray(value)) return value.slice(0, 50).map(v => redact(v, depth + 1));
    if (typeof value === 'object') {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 100)) {
            out[k] = SENSITIVE_KEY.test(k) ? '[REDACTED]' : redact(v, depth + 1);
        }
        return out;
    }
    return String(value);
}

export type Logger = {
    debug(msg: string, fields?: Record<string, unknown>): void;
    info(msg: string, fields?: Record<string, unknown>): void;
    warn(msg: string, fields?: Record<string, unknown>): void;
    error(msg: string, fields?: Record<string, unknown>): void;
};

export function createLogger(level: LogLevel = 'info', sink: (line: string) => void = line => process.stderr.write(`${line}\n`)): Logger {
    const write = (lvl: Exclude<LogLevel, 'silent'>, msg: string, fields?: Record<string, unknown>) => {
        if (ORDER[lvl] < ORDER[level]) return;
        const entry = { ts: new Date().toISOString(), level: lvl, msg: scrubString(msg), ...((redact(fields ?? {}) as object) ?? {}) };
        sink(JSON.stringify(entry));
    };
    return {
        debug: (m, f) => write('debug', m, f),
        info: (m, f) => write('info', m, f),
        warn: (m, f) => write('warn', m, f),
        error: (m, f) => write('error', m, f)
    };
}
