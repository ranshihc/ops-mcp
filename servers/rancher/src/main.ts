// rancher entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for Rancher is given to Node with NODE_EXTRA_CA_CERTS; certificate checks are never turned off.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { rancherApi } from './client.ts';
import { rancherConfigSchema } from './config.ts';
import { rancherTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(rancherConfigSchema);
const api = rancherApi(cfg);
const server = startServer({
  name: 'ops-mcp-rancher',
  version: VERSION,
  common: cfg.common,
  tools: rancherTools(cfg, api),
  health: () => ({ lastSourceSuccessAt: api.lastSuccessAt() }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
