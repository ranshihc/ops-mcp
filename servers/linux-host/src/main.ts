// linux-host entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// Host keys are checked against the fingerprints in the config for every connection; there is no way to turn that off.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { sshHosts } from './client.ts';
import { linuxHostConfigSchema } from './config.ts';
import { hostTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(linuxHostConfigSchema);
const api = sshHosts(cfg);
const server = startServer({
  name: 'ops-mcp-linux-host',
  version: VERSION,
  common: cfg.common,
  tools: hostTools(cfg, api),
  health: () => ({ lastSourceSuccessAt: api.lastSuccessAt() }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
