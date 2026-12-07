# 帳號與權限

[English](../en/accounts-and-permissions.md)

每個 server 的帳號只給下面列的權限。實際帳號的權限比這裡多時，server 仍然沒有寫入路徑，但應該把帳號權限降下來；帳號不符合本表的 tool，請保持關閉（`common.disabledTools`）。

<a id="inventory-sql"></a>
## inventory-sql

<a id="inventory-sql-role"></a>
### 資料庫角色

```sql
CREATE ROLE ops_mcp_ro LOGIN;
ALTER ROLE ops_mcp_ro SET default_transaction_read_only = on;
ALTER ROLE ops_mcp_ro SET statement_timeout = '10s';
GRANT CONNECT ON DATABASE inventory TO ops_mcp_ro;
GRANT USAGE ON SCHEMA inv TO ops_mcp_ro;
GRANT SELECT ON inv.v_vms, inv.v_hosts, inv.sync_status, inv.host_bmc, inv.vm_host_history TO ops_mcp_ro;
```

密碼另外設定，放進 `database.passwordFile` 指定的檔案。`SELECT` 只授權給設定檔裡寫到的物件（`views.*.object`、`views.*.sync.object`、`relations.*.object`、`history.object`）；view 背後的表、函式、其他 schema 都不給。

<a id="inventory-sql-tools"></a>
### 逐 tool

| tool | 操作 | 讀取的物件 | 呼叫端範圍（`views`） |
|---|---|---|---|
| `resolve_asset` | 對被授權、且設了 `nameFields` 或 `ipFields` 的 view 做一次 `SELECT` | `views.*.object` | 各 view 的 id |
| `list_assets` | 帶條件、排序與分頁的 `SELECT`；再讀同步狀態 | `views.<id>.object`、`views.<id>.sync.object` | 該 view 的 id |
| `count_assets` | `SELECT count(*)`，可分組；再讀同步狀態 | `views.<id>.object`、`views.<id>.sync.object` | 該 view 的 id |
| `asset_relations` | 依對象名稱或 IP 做 `SELECT` | `relations.<id>.object` | 該 relation 的 id |
| `location_history` | `SELECT` 和時間窗重疊的段落 | `history.object` | `history` |
| `host_vm_history` | `SELECT` 和時間窗重疊的段落 | `history.object` | `history` |

每次呼叫都在一個 `READ ONLY` 交易裡執行。不給、也永遠用不到：`INSERT`、`UPDATE`、`DELETE`、`TRUNCATE`、DDL、函式的 `EXECUTE`、其他 schema 的存取。

<a id="prometheus-metrics"></a>
## prometheus-metrics

<a id="prometheus-access"></a>
### Prometheus 存取

- 使用的端點：`GET /api/v1/query`、`GET /api/v1/query_range`，沒有別的。
- Prometheus 的查詢沒有寫入 API；請保持 admin API 關閉（不要用 `--web.enable-admin-api` 啟動 Prometheus）。
- Prometheus 前面有需要認證的代理時，給 server 一個只能讀這兩個端點的 token，把檔案位置寫在 `prometheus.bearerTokenFile`。

<a id="prometheus-metrics-tools"></a>
### 逐 tool

| tool | 操作 | 查詢 | 呼叫端範圍（`targets`） |
|---|---|---|---|
| `metric_stats` | 對一個目標做一次指標公式的範圍查詢；查無序列時，再做一次 layer 存在公式的即時查詢 | `query_range`、`query` | 目標名稱 |
| `metric_rank` | 即時查詢：母體數、存在數、前後 N 名（或門檻的筆數與清單）、列出目標的資料點數 | `query` | 以 label matcher 加進每個查詢 |
| `target_list` | 對 layer 存在公式做一次即時查詢，依目標 label 分組 | `query` | 以 label matcher 加進查詢 |
