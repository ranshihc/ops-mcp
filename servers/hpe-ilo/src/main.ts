// hpe-ilo entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for the iLO is given to Node with NODE_EXTRA_CA_CERTS; certificate checks are never turned off.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { iloClient } from './client.ts';
import { iloConfigSchema } from './config.ts';
import { iloTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(iloConfigSchema);
const client = iloClient(cfg);
const server = startServer({
  name: 'ops-mcp-hpe-ilo',
  version: VERSION,
  common: cfg.common,
  tools: iloTools(cfg, client),
  health: () => ({ lastSourceSuccessAt: client.lastSuccessAt() }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
