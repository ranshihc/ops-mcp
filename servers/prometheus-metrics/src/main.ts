// prometheus-metrics entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for Prometheus is given to Node with NODE_EXTRA_CA_CERTS; certificate checks are never turned off.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { promClient } from './client.ts';
import { promConfigSchema } from './config.ts';
import { promTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(promConfigSchema);
if (cfg.prometheus.plainHttpHost !== undefined) {
  process.stderr.write(JSON.stringify({ time: new Date().toISOString(), level: 'warn', msg: 'Prometheus is read over plain http (plainHttpHost); nothing on that connection is encrypted' }) + '\n');
}
const client = promClient(cfg);
const server = startServer({
  name: 'ops-mcp-prometheus-metrics',
  version: VERSION,
  common: cfg.common,
  tools: promTools(cfg, client),
  health: () => ({ lastSourceSuccessAt: client.lastSuccessAt() }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
