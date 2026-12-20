// elastic-logs entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for the cluster is given to Node with NODE_EXTRA_CA_CERTS; certificate checks are never turned off.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { elasticClient } from './client.ts';
import { elasticConfigSchema } from './config.ts';
import { eventTools } from './eventTools.ts';
import { logonTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(elasticConfigSchema);
const client = elasticClient(cfg);
const server = startServer({
  name: 'ops-mcp-elastic-logs',
  version: VERSION,
  common: cfg.common,
  tools: [...logonTools(cfg, client), ...eventTools(cfg, client)],
  // a refusal of the credentials stops every request until a restart (client.ts); the operator sees it here
  health: () => ({ lastSourceSuccessAt: client.lastSuccessAt(), sourceCredentialsRefusedAt: client.refused()?.at ?? null }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
