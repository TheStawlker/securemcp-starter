import { ConfigError, loadConfig } from './config.ts';
import { createLogger } from './security/logger.ts';
import { createApp, SERVER_NAME, SERVER_VERSION } from './server.ts';

let config;
try {
    config = loadConfig();
} catch (err) {
    if (err instanceof ConfigError) {
        console.error(`[${SERVER_NAME}] ${err.message}`);
        process.exit(1);
    }
    throw err;
}

const logger = createLogger(config.logLevel);
const app = createApp(config, logger);

const server = Bun.serve({
    hostname: config.host,
    port: config.port,
    maxRequestBodySize: config.maxBodyBytes,
    idleTimeout: 60,
    fetch: (req, srv) => app.fetch(req, srv.requestIP(req)?.address)
});

logger.info('server started', {
    name: SERVER_NAME,
    version: SERVER_VERSION,
    listen: `${server.hostname}:${server.port}`,
    publicUrl: config.publicUrl.href,
    clients: config.tokens.map(t => t.clientId)
});

const shutdown = async (signal: string) => {
    logger.info('shutting down', { signal });
    await app.close();
    server.stop();
    process.exit(0);
};
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
