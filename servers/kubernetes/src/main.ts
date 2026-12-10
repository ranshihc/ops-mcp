// kubernetes entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for an API server is given as clusters.<name>.caFile (or NODE_EXTRA_CA_CERTS); certificate checks are never turned off.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { kubeApi } from './client.ts';
import { kubeConfigSchema } from './config.ts';
import { kubeTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(kubeConfigSchema);
const api = kubeApi(cfg);
const server = startServer({
  name: 'ops-mcp-kubernetes',
  version: VERSION,
  common: cfg.common,
  tools: kubeTools(cfg, api),
  health: () => ({ lastSourceSuccessAt: api.lastSuccessAt() }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
