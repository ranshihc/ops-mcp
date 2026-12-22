// nutanix-prism entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
// A private CA for Prism is given to Node with NODE_EXTRA_CA_CERTS. Certificate checks are off only for the hosts named in
// prism.unverifiedTlsHosts (a warning is written at start).
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { prismClient } from './client.ts';
import { prismConfigSchema } from './config.ts';
import { prismTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(prismConfigSchema);
if (cfg.prism.unverifiedTlsHosts !== undefined) {
  process.stderr.write(JSON.stringify({ time: new Date().toISOString(), level: 'warn', msg: `Prism is read without a certificate check for ${cfg.prism.unverifiedTlsHosts.length} host(s) (prism.unverifiedTlsHosts); anyone on the path could stand in for Prism and receive the account password` }) + '\n');
}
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
