// windows-ad entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for the domain controllers is given to Node with NODE_EXTRA_CA_CERTS; certificate checks are never turned off.
// security "plain" (no TLS, named hosts only) is announced with a warning at start.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { adClient } from './client.ts';
import { adConfigSchema, plainWarning } from './config.ts';
import { adTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(adConfigSchema);
const warn = plainWarning(cfg);
if (warn !== null) process.stderr.write(JSON.stringify({ time: new Date().toISOString(), level: 'warn', msg: warn }) + '\n');
const client = adClient(cfg);
const server = startServer({
  name: 'ops-mcp-windows-ad',
  version: VERSION,
  common: cfg.common,
  tools: adTools(cfg, client),
  health: () => ({ lastSourceSuccessAt: client.lastSuccessAt() }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
