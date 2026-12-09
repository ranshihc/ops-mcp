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

<a id="vmware-vcenter"></a>
## vmware-vcenter

<a id="vmware-vcenter-account"></a>
### vCenter 帳號

- 一個 vCenter 使用者（本機或目錄服務的帳號），在 vCenter 根物件指派內建的 **Read-only** 角色，並傳播到子物件。Read-only 只有 `System.Anonymous`、`System.View` 與 `System.Read`；server 不需要更多權限。
- 要讓 server 看不到清冊的某一部分，就在那一部分對這個帳號指派 **No access**：不論呼叫端範圍怎麼設，server 都看不到它。
- 使用者名稱與密碼各放一個檔案，由 `vcenter.userFile` 與 `vcenter.passwordFile` 指定。

<a id="vmware-vcenter-tools"></a>
### 逐 tool

每次呼叫使用同一個 session（`RetrieveServiceContent`、`Login`；`vcenter.idleLogoutSeconds` 內沒有呼叫或關機時 `Logout`）。清冊讀取為 `CreateContainerView`、`RetrievePropertiesEx`／`ContinueRetrievePropertiesEx`（到期限時 `CancelRetrievePropertiesEx`）與 `DestroyView`；一定會讀叢集與主機。

| tool | 操作 | 讀取的物件 | 呼叫端範圍（`clusters`） |
|---|---|---|---|
| `resolve_vm` | 清冊讀取 | 叢集、主機、VM | VM 所在主機的叢集 |
| `vm_state` | 清冊讀取 | 叢集、主機、VM | VM 所在主機的叢集 |
| `vm_location` | 清冊讀取 | 叢集、主機、VM、datastore | VM 所在主機的叢集；只列出掛載在呼叫端叢集主機上的 datastore |
| `host_state` | 清冊讀取 | 叢集、主機、VM | 主機的叢集 |
| `host_vms` | 清冊讀取 | 叢集、主機、VM | 主機的叢集 |
| `cluster_summary` | 清冊讀取 | 叢集、主機、VM | 該叢集 |
| `datastore_usage` | 清冊讀取 | 叢集、主機、datastore | 掛載該 datastore 的主機所屬叢集 |
| `recent_vm_moves` | 清冊讀取；`CreateCollectorForEvents`、`RewindCollector`、`ReadNextEvents`、`DestroyCollector` | 叢集、主機（給了 `vm` 時加上 VM）；搬移類事件 | 事件裡的叢集，或 VM 離開的叢集 |
| `recent_tasks` | 清冊讀取；`CreateCollectorForTasks`、`RewindCollector`、`ReadNextTasks`、`DestroyCollector` | 叢集、主機（給了 `vm` 時加上 VM）；工作 | 工作對象（VM、主機或叢集）所屬的叢集 |

沒有給、也從不需要：Read-only 以外的任何權限（電源、遷移、設定、瀏覽 datastore、主控台、guest 操作、其他使用者的 session）。

<a id="nutanix-prism"></a>
## nutanix-prism

<a id="nutanix-prism-account"></a>
### Prism 帳號

- 一個 Prism Element 使用者（本機或目錄服務的帳號），在設定檔的每個叢集都具有 **Viewer** 角色。Viewer 只能讀，不能改任何東西。
- 使用者名稱與密碼各放一個檔案，由 `prism.usernameFile` 與 `prism.passwordFile` 指定。所有叢集用同一個帳號。

<a id="nutanix-prism-tools"></a>
### 逐 tool

每個請求都帶 HTTP Basic 帳密，不建立 session。路徑都在 `/PrismGateway/services/rest/v2.0` 底下。

| tool | 請求 | 呼叫端範圍（`clusters`） |
|---|---|---|
| `cluster_summary` | `GET /cluster`、`GET /hosts`、`GET /vms` | 叢集 |
| `host_state` | `GET /cluster`、`GET /hosts` | 叢集 |
| `vm_state` | `GET /cluster`、`GET /hosts`、`GET /vms` | 叢集 |
| `alerts` | `GET /cluster`、`GET /alerts` | 叢集 |
| `recent_tasks` | `GET /cluster`、`POST /tasks/list`（讀取：Prism 用 POST 列出工作）；列出的負載平衡（ADS）工作的子工作用 `GET /tasks/{uuid}`（只送 UUID，每次回答最多 `prism.maxSubtaskReads` 個）；`vm` 是名稱時另加 `GET /vms` | 叢集 |

每個 tool 都先讀 `GET /cluster`，確認端點回答的是登記的叢集。

不給、也從不需要：Viewer 以上的角色（Cluster Admin、User Admin），以及這些以外的任何請求。

<a id="hpe-ilo"></a>
## hpe-ilo

<a id="hpe-ilo-account"></a>
### iLO 帳號

- 一個只有 **Login** 權限的 iLO 本機使用者（或對應到 iLO 角色的目錄群組）。Login 就足以讀取系統、機箱與 IML。
- 不要給 Remote Console、Virtual Media、Virtual Power and Reset、Host BIOS、Host NIC、Host Storage、Recovery Set、Configure iLO Settings 或 Administer User Accounts。
- 使用者名稱與密碼各放一個檔案，由 `ilo.usernameFile` 與 `ilo.passwordFile` 指定。所有 iLO 用同一個帳號。

<a id="hpe-ilo-tools"></a>
### 逐 tool

每個請求都是帶 HTTP Basic 帳密的 `GET`，不建立 Redfish session。

| tool | 請求 | 呼叫端範圍（`targets`） |
|---|---|---|
| `iml_events`、`roster_events` | `GET /redfish/v1/Systems/1/LogServices/IML/Entries/`（帶 `$expand`、`$top`、`$skip`，或 iLO 自己指向同一集合的下一頁連結），以及 iLO 只給參照時，該日誌的每一筆項目 | iLO 名稱 |
| `server_health`、`power_state` | `GET /redfish/v1/Systems/1` | iLO 名稱 |
| `hardware_inventory` | `GET /redfish/v1/Systems/1`、`GET /redfish/v1/Chassis/1` | iLO 名稱 |

<a id="windows-ad"></a>
## windows-ad

<a id="windows-ad-account"></a>
### 目錄帳號

- 一個網域使用者（例如放在自己 OU 裡的服務帳號），**不屬於任何群組、也沒有任何委派權限**。已驗證使用者預設可讀取使用者與群組物件的權利就足夠。
- 預期這個預設權利就能讀到以下屬性（要在實際目錄驗收時確認；目錄沒有回傳的值，tool 會回報 `unknown`）：`sAMAccountName`、`userPrincipalName`、`displayName`、`userAccountControl`、`msDS-User-Account-Control-Computed`、`msDS-UserPasswordExpiryTimeComputed`、`lockoutTime`、`badPwdCount`、`badPasswordTime`、`lastLogon`、`lastLogonTimestamp`、`pwdLastSet`、`accountExpires`、`whenCreated`、`whenChanged`、`member`、`memberOf`，以及控制站的 `dnsHostName`、`dsServiceName`、`currentTime`、`isSynchronized`、`domainControllerFunctionality` 與網域物件的 `fSMORoleOwner`。
- 不要給 Domain Admins、Account Operators 或任何其他群組、任何寫入或重設權利，也不要給讀取機密屬性的權利。密碼雜湊讀不到，也從不要求。
- bind 名稱（DN 或使用者主體名稱）與密碼各放一個檔案，由 `ldap.usernameFile` 與 `ldap.passwordFile` 指定。所有控制站用同一個帳號。連到控制站只需要 LDAPS 埠（636），使用 StartTLS 時則是 LDAP 埠（389）。

<a id="windows-ad-tools"></a>
### 逐 tool

每次呼叫都用唯讀帳號 bind、執行下列 search 後 unbind，不會再送別的東西。每個 search 都有筆數上限與固定的屬性清單。

| tool | 操作 | 呼叫端範圍（`ous`） |
|---|---|---|
| `account_status` | 對網域每一台設定的控制站：bind，對每個允許的 base 做一次子樹 search，filter 為 `(&(objectCategory=person)(objectClass=user)(sAMAccountName=<value>))` 或 `(userPrincipalName=<value>)`，最多 3 筆 | search base 是每個允許的 OU（`*` 時是網域 base） |
| `account_search` | 對第一台有回應的控制站：bind，對每個允許的 base 做一次子樹 search，filter 為 `(&(objectCategory=person)(objectClass=user)(\|(sAMAccountName=<value>*)(userPrincipalName=<value>*)(displayName=<value>*)(cn=<value>*)))`，最多 `maxRows` + 1 筆 | 同上 |
| `group_members` | 對第一台有回應的控制站：bind；對每個允許的 base 先搜尋群組 `(&(objectCategory=group)(\|(sAMAccountName=<value>)(cn=<value>)))`，再搜尋 `(&(objectCategory=person)(objectClass=user)(memberOf=<group DN>))`（最多 `maxRows` + 1 筆）與 `(&(objectCategory=group)(memberOf=<group DN>))`（最多 50 筆） | 同上；群組與成員都必須在呼叫端的 OU 之內 |
| `domain_controllers` | 對每台設定的控制站：bind、對根項目做 base search（`dnsHostName`、`dsServiceName`、`currentTime`、`isSynchronized`、`domainControllerFunctionality`），再對網域物件做 base search（`fSMORoleOwner`） | 無（只看 tool 權限） |

`<value>` 都是呼叫端文字經檢查與 RFC 4515 跳脫後的結果；呼叫端從不給 filter。唯讀帳號密碼錯誤時目錄會拒絕 bind：這時 server 在 `ldap.bindFailureCooldownSec` 內停止 bind，避免帳號被鎖定。

不給也不需要：任何群組成員資格、任何寫入、重設或解鎖權利，以及 bind、search、unbind（與 bind 前的 StartTLS）以外的任何請求。

<a id="elastic-logs"></a>
## elastic-logs

<a id="elastic-logs-account"></a>
### Elasticsearch 帳號

- 一把 API key（檔案內容是 `id:key` 的 base64 值，由 `elastic.apiKeyFile` 指定），或一個使用者（`elastic.usernameFile` 與 `elastic.passwordFile`），所屬角色**只有**設定索引上的索引權限：`read` 與 `view_index_metadata`。不給任何叢集權限，也不給 `write`、`delete`、`manage` 或 `create_index` 權限。
- 角色內容範例（把樣式改成每個設定過的索引：`logon.*.index`、`events.*.index`、`accountEvents.index`）：

```json
{ "indices": [ { "names": ["winlogbeat-*", "filebeat-*", "syslog-*", "esxi-syslog-*"], "privileges": ["read", "view_index_metadata"] } ] }
```

- 連到叢集只需要它的 HTTPS 埠（預設 9200）。

<a id="elastic-logs-tools"></a>
### 逐 tool

| tool | 請求 | 呼叫端範圍 |
|---|---|---|
| `logons_by_account`、`logons_by_host` | Windows：`POST /<index>/_search` 兩次（先對成功登入事件做彙總，再數這段時間來源裡有什麼）。Linux：`POST /<index>/_pit?keep_alive=<pitKeepAlive>`，接著用該 point in time 一頁一頁 `POST /_search`（`search_after`），最後 `DELETE /_pit`；依主機問時另外一次 `POST /<index>/_search` 計數 | `logsources`（`windows`、`linux`）與 `hosts`（主機名稱樣式；`logons_by_account` 需要 `*`） |
| `host_events` | `POST /<index>/_search`：每個來源一次彙總，算所問主機的錯誤與警告（依等級、主機、群組的次數，與最新範例），視需要再加上哪些主機送出過紀錄的計數，以及索引最舊的一筆紀錄（`size` 1） | `logsources`（`windows`、`linux`、`esxi`）與 `hosts`（只限某些主機的呼叫端必須指名主機，且用名稱） |
| `vmotion_events` | `POST /<index>/_search`：時間範圍內的搬移紀錄行（最多 `vmotion.maxLines` 行，由舊到新），以及索引最舊的一筆紀錄 | `logsources`（`esxi`）；`hosts` 必須是 `*` |
| `account_events` | `POST /<index>/_search`：對這個帳號的 Security 事件做一次彙總（每種事件的次數、範例、原因與來源），以及哪些主機送出過 Security 紀錄的計數 | `logsources`（`windows`）；`hosts` 必須是 `*` |

search 是讀取。point in time 是這些請求在叢集上建立的唯一狀態：頁與頁之間最多保留 `pitKeepAlive`，呼叫結束時關閉，沒關成也會自己到期。不給也不需要：任何叢集權限，以及任何會寫入、刪除或管理索引的權限。
