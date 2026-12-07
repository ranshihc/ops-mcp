// inventory-sql entry point: load the config named by OPS_MCP_CONFIG and serve MCP over HTTP.
import { loadConfig } from '../../../shared/src/config.ts';
import { startServer } from '../../../shared/src/server.ts';
import { inventoryConfigSchema } from './config.ts';
import { pgDb } from './db.ts';
import { inventoryTools } from './tools.ts';

const VERSION = process.env.OPS_MCP_VERSION ?? '0.0.0-dev';
const cfg = loadConfig(inventoryConfigSchema);
const db = pgDb(cfg);
const server = startServer({
  name: 'ops-mcp-inventory-sql',
  version: VERSION,
  common: cfg.common,
  tools: inventoryTools(cfg, db),
  health: () => ({ lastSourceSuccessAt: db.lastSuccessAt() }),
});
const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
