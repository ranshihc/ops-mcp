# ops-mcp

[English](README.md) | 繁體中文

給基礎架構維運用的唯讀 [MCP](https://modelcontextprotocol.io) server。每個 server 負責一種來源（資產清冊、監控指標、虛擬化、目錄服務、日誌、主機），只提供少數幾個固定的唯讀 tool。模型只挑 tool、填有型別的值，不會寫查詢、命令或路徑。

<a id="status"></a>
## 目前狀態

開發中。目前已有共用程式庫（TypeScript 與 Python）與十一個 server：

| server | 來源 | tool |
|---|---|---|
| `inventory-sql` | 資產清冊的 PostgreSQL view | `resolve_asset`、`list_assets`、`count_assets`、`asset_relations`、`location_history`、`host_vm_history` |
| `prometheus-metrics` | Prometheus HTTP API | `metric_stats`、`metric_rank`、`target_list` |
| `vmware-vcenter` | VMware vCenter（vSphere API） | `resolve_vm`、`vm_state`、`vm_location`、`host_state`、`host_vms`、`cluster_summary`、`datastore_usage`、`recent_vm_moves`、`recent_tasks` |
| `nutanix-prism` | Nutanix Prism Element（v2 REST API） | `cluster_summary`、`host_state`、`vm_state`、`alerts`、`recent_tasks` |
| `hpe-ilo` | HPE iLO（Redfish） | `iml_events`、`roster_events`、`server_health`、`power_state`、`hardware_inventory` |
| `windows-ad` | Active Directory（LDAP over TLS） | `account_status`、`account_search`、`group_members`、`domain_controllers` |
| `elastic-logs` | Elasticsearch（Windows 登入、Security、System 與 Application 事件；Linux 系統日誌與 sshd 紀錄；ESXi syslog） | `logons_by_account`、`logons_by_host`、`host_events`、`vmotion_events`、`account_events` |
| `kubernetes` | Kubernetes API | `list_pods`、`pod_detail`、`pod_logs_tail`、`deployments`、`events`、`node_status`、`resource_usage` |
| `rancher` | Rancher（v3 API） | `clusters`、`projects`、`nodes`、`cluster_health` |
| `linux-host` | 經 SSH 連 Linux 主機（RHEL 7、8、9） | `uptime`、`services`、`disk_usage`、`package_versions`、`journal_summary` |
| `windows-host` | 經 WinRM、透過 JEA 端點連 Windows 主機 | `uptime`、`services`、`disk_usage`、`installed_updates`、`event_log_summary` |

目前還沒有發布任何版本。

<a id="how-it-works"></a>
## 運作方式

- 每個 server 是一個容器，在 `/mcp` 提供 MCP Streamable HTTP（無狀態），在 `/healthz` 回報存活狀態。
- 每個請求都帶 bearer token。server 自己驗證 token，只給每個呼叫端設定檔授權的 tool 與資料範圍；沒有授權的一律拒絕。
- 每個 tool 回傳同一種結果格式（`schema/result.schema.json`）：狀態、事實、附精確度的筆數、覆蓋範圍、描述的時間、限制與來源。回答不會比來源能支持的更肯定。
- 每次呼叫寫一行稽核紀錄（呼叫端名稱、tool、參數摘要、狀態、筆數、耗時），不記回應內容。
- 每次呼叫都有上限：逾時、筆數或序列數、回應位元組數。碰到上限就回 `partial`，並寫明是哪一個上限。

見 [docs/zh-TW/concepts.md](docs/zh-TW/concepts.md) 與 [docs/zh-TW/architecture.md](docs/zh-TW/architecture.md)。

<a id="read-only"></a>
## 唯讀

1. 來源帳號只有讀取權限（見 [docs/zh-TW/accounts-and-permissions.md](docs/zh-TW/accounts-and-permissions.md)），這是主要保證。
2. server 沒有寫入路徑：每個 tool 執行固定操作，由程式用驗證過的值組成。
3. 測試證明這兩件事：允許的讀取能完成；權限過大的測試帳號也不會被改到任何東西。

細節見 [docs/zh-TW/security-model.md](docs/zh-TW/security-model.md)。

<a id="quick-start"></a>
## 快速開始

以下步驟在一台主機上啟動 `prometheus-metrics`。步驟裡的路徑都相對於 repo 根目錄。

1. 建置映像：

```sh
docker build -f servers/prometheus-metrics/Dockerfile -t ops-mcp-prometheus-metrics .
```

2. 建立設定檔、游標金鑰，以及第一個呼叫端的 token（最後一行會印出 token 的雜湊）：

```sh
mkdir -p ops-mcp/config ops-mcp/secrets && chmod 700 ops-mcp/secrets
cp servers/prometheus-metrics/config.example.json ops-mcp/config/config.json
openssl rand -base64 48 > ops-mcp/secrets/cursor-key && chmod 644 ops-mcp/secrets/cursor-key
token=$(openssl rand -base64 32); printf '%s' "$token" | sha256sum
```

   容器裡的服務使用者 `node`（uid 1000）讀得到這些檔案；`secrets` 目錄對主機上的其他使用者仍是關閉的。

3. 在 `ops-mcp/config/config.json` 裡，把 `prometheus.url` 改成容器連得到的 Prometheus https 位址，憑證必須驗得過（私有 CA 見 [deploy-docker](docs/zh-TW/deploy-docker.md#run)）。只有 loopback 位址可以用 http，而 loopback 指的是容器自己的網路：容器裡的 `127.0.0.1` 是容器本身，不是主機。同一台主機上以 http 提供服務的 Prometheus 容器，見[同一台主機上以 http 連 Prometheus](docs/zh-TW/deploy-docker.md#same-host-http)。再把印出的雜湊填進 `callers[0].tokenSha256`。用不到的呼叫端請刪掉。範例把稽核紀錄寫到標準錯誤輸出（`"auditFile": "-"`），所以容器不需要可寫路徑。

4. 啟動容器：

```sh
docker run -d --name ops-mcp-prometheus-metrics --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/ops-mcp/config:/config:ro" \
  -v "$PWD/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro" \
  ops-mcp-prometheus-metrics
```

5. 確認：先看健康檢查，再帶 token 呼叫一次 tool（它會回 Prometheus 的答案，或說明為什麼拿不到，例如 `source_unreachable`），最後在容器紀錄裡看到這次呼叫的稽核紀錄：

```sh
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/mcp -H "authorization: Bearer $token" -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"target_list","arguments":{"layer":"host"}}}'
docker logs ops-mcp-prometheus-metrics
```

接下來：[docs/zh-TW/deploy-docker.md](docs/zh-TW/deploy-docker.md)（inventory-sql、稽核檔、私有 CA）與 `examples/docker-compose.yml`。

<a id="documentation"></a>
## 文件

| 文件 | 內容 |
|---|---|
| [concepts](docs/zh-TW/concepts.md) | tool、MCP server 與容器 |
| [architecture](docs/zh-TW/architecture.md) | HTTP 服務、認證、稽核、上限 |
| [security-model](docs/zh-TW/security-model.md) | 唯讀保證、呼叫端授權、自由文字工具 |
| [result-format](docs/zh-TW/result-format.md) | 結果契約 |
| [deploy-docker](docs/zh-TW/deploy-docker.md) | 映像、設定、compose |
| [deploy-offline](docs/zh-TW/deploy-offline.md) | 把映像搬進離線網路 |
| [accounts-and-permissions](docs/zh-TW/accounts-and-permissions.md) | 每個 tool 的最小權限 |
| [connect-clients](docs/zh-TW/connect-clients.md) | 接 MCP client |
| [model-guidance](docs/zh-TW/model-guidance.md) | 給本地模型的建議 |
| [testing](docs/zh-TW/testing.md) | 測試與合成資料 |

<a id="terms"></a>
## 使用條款

本 repo 與映像公開僅供檢視。作者保留所有權利，未授權任何人複製、修改、散布或使用本程式與映像，亦不得用於商業目的。文件中的部署範例供作者本人與獲作者授權者使用。如需授權，請透過 GitHub 帳號 `ranshihc` 聯絡作者。

本 repo 刻意不放授權檔。不接受外部貢獻（含程式碼的 issue、pull request）。回報安全問題請見 [SECURITY.md](SECURITY.md)。
