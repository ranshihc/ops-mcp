// windows-ad entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for the domain controllers is given to Node with NODE_EXTRA_CA_CERTS; certificate checks are never turned off.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { adClient } from './client.ts';
import { adConfigSchema } from './config.ts';
import { adTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(adConfigSchema);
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
