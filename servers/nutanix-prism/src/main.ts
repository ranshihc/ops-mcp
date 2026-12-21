// nutanix-prism entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for Prism is given to Node with NODE_EXTRA_CA_CERTS; certificate checks are never turned off.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { prismClient } from './client.ts';
import { prismConfigSchema } from './config.ts';
import { prismTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(prismConfigSchema);
const client = prismClient(cfg);
const server = startServer({
  name: 'ops-mcp-nutanix-prism',
  version: VERSION,
  common: cfg.common,
  tools: prismTools(cfg, client),
  health: () => ({ lastSourceSuccessAt: client.lastSuccessAt(), sourceCredentialsRefusedAt: client.refused()?.at ?? null }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
