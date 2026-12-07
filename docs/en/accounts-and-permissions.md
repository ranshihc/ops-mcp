# Accounts and permissions

[繁體中文](../zh-TW/accounts-and-permissions.md)

Give each server an account with only the rights below. If a real account has more rights than listed, the server still has no write path, but the account should be reduced; a tool whose account does not meet this table should stay switched off (`common.disabledTools`).

<a id="inventory-sql"></a>
## inventory-sql

<a id="inventory-sql-role"></a>
### Database role

```sql
CREATE ROLE ops_mcp_ro LOGIN;
ALTER ROLE ops_mcp_ro SET default_transaction_read_only = on;
ALTER ROLE ops_mcp_ro SET statement_timeout = '10s';
GRANT CONNECT ON DATABASE inventory TO ops_mcp_ro;
GRANT USAGE ON SCHEMA inv TO ops_mcp_ro;
GRANT SELECT ON inv.v_vms, inv.v_hosts, inv.sync_status, inv.host_bmc, inv.vm_host_history TO ops_mcp_ro;
```

Set the password separately and put it in the file named by `database.passwordFile`. Grant `SELECT` only on the objects named in the configuration (`views.*.object`, `views.*.sync.object`, `relations.*.object`, `history.object`); no tables behind the views, no functions, no other schema.

<a id="inventory-sql-tools"></a>
### Per tool

| tool | operation | objects read | caller scope (`views`) |
|---|---|---|---|
| `resolve_asset` | one `SELECT` over the granted views that have `nameFields` or `ipFields` | `views.*.object` | each view id |
| `list_assets` | `SELECT` with filters, order and paging; then the sync status | `views.<id>.object`, `views.<id>.sync.object` | the view id |
| `count_assets` | `SELECT count(*)`, optionally grouped; then the sync status | `views.<id>.object`, `views.<id>.sync.object` | the view id |
| `asset_relations` | `SELECT` by subject name or IP | `relations.<id>.object` | the relation id |
| `location_history` | `SELECT` of the segments that overlap the window | `history.object` | `history` |
| `host_vm_history` | `SELECT` of the segments that overlap the window | `history.object` | `history` |

Every call runs in one `READ ONLY` transaction. Not given and never needed: `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, DDL, `EXECUTE` on functions, access to other schemas.

<a id="prometheus-metrics"></a>
## prometheus-metrics

<a id="prometheus-access"></a>
### Prometheus access

- Endpoints used: `GET /api/v1/query`, `GET /api/v1/query_range`. Nothing else.
- Prometheus has no write API for queries; keep the admin API off (do not start Prometheus with `--web.enable-admin-api`).
- If Prometheus sits behind an authenticating proxy, give the server a token for read access to those two endpoints and name its file in `prometheus.bearerTokenFile`.

<a id="prometheus-metrics-tools"></a>
### Per tool

| tool | operation | queries | caller scope (`targets`) |
|---|---|---|---|
| `metric_stats` | one range query of the metric formula for one target; when it has no series, one instant query of the layer's presence formula | `query_range`, `query` | the target name |
| `metric_rank` | instant queries: population count, presence count, top or bottom N (or threshold count and list), point counts of the listed targets | `query` | added to every query as a label matcher |
| `target_list` | one instant query of the layer's presence formula, grouped by the target label | `query` | added to the query as a label matcher |
