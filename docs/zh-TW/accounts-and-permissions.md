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
| `metric_rank` | 即時查詢：母體數、存在數、前後 N 名（或門檻的筆數與清單）、列出目標的資料點數（多個 layer 的指標沒給 layer 時，這些查詢每個 layer 各一次） | `query` | 以 label matcher 加進每個查詢 |
| `target_list` | 對 layer 存在公式做一次即時查詢，依目標 label 分組（不給 layer：每個 layer 各查一次） | `query` | 以 label matcher 加進查詢 |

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
- bind 名稱（DN 或使用者主體名稱）與密碼各放一個檔案，由 `ldap.usernameFile` 與 `ldap.passwordFile` 指定。所有控制站用同一個帳號。連到控制站只需要 LDAPS 埠（636），使用 StartTLS（或需要明確開啟的純 LDAP，`ldap.security` 為 `plain`）時則是 LDAP 埠（389）。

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

<a id="kubernetes"></a>
## kubernetes

<a id="kubernetes-account"></a>
### Service account

- 一個只對下列資源有 `get` 與 `list` 的 service account：`pods`、`pods/log`、`events` 與 `nodes`（core API）、`deployments`（`apps`），以及 `metrics.k8s.io` 的 `pods` 與 `nodes`。範例 `servers/kubernetes/rbac/read-only.yaml` 正是這些，本儲存庫有測試：若它列了別的就失敗。
- 不要授予 `secrets`、`configmaps`、任何寫入動詞、`pods/exec`、`pods/attach`、`pods/portforward`、任何 `proxy` 子資源或萬用字元。server 沒有呼叫它們的程式，但帳號本身也不該做得到。
- service account token 放在 `clusters.<name>.tokenFile` 指定的檔案。server 每次呼叫都重讀該檔，所以輪換 token 後不必重啟。連到 API server 只需要它的 HTTPS 埠（通常 6443）。
- 若部署者把 namespace 的角色逐個 namespace 綁定，仍須為叢集綁定節點角色：沒有它，`node_status` 與節點的 `resource_usage` 會回 `source_permission_denied`。並在 server 設定裡對呼叫端授予相同的 namespace。

<a id="kubernetes-tools"></a>
### 逐 tool

每個請求都是帶 service account token 的 `GET`；沒有 watch、沒有寫入。名稱與 selector 都由程式用檢查過的值建立。

| tool | 請求 | 呼叫端範圍 |
|---|---|---|
| `list_pods` | `GET /api/v1/namespaces/<namespace>/pods`（能讀每個 namespace 的呼叫端可用 `GET /api/v1/pods`），帶 `limit`、`continue`，可另帶 `fieldSelector=status.phase=<phase>` 與 `labelSelector=<key>=<value>` | `namespaces` |
| `pod_detail` | `GET /api/v1/namespaces/<namespace>/pods/<pod>` | `namespaces` |
| `pod_logs_tail` | `GET /api/v1/namespaces/<namespace>/pods/<pod>`（檢查容器），再 `GET /api/v1/namespaces/<namespace>/pods/<pod>/log`，帶 `container`、`tailLines`、`limitBytes`、`previous` | `namespaces` |
| `deployments` | `GET /apis/apps/v1/namespaces/<namespace>/deployments`（或 `GET /apis/apps/v1/deployments`），帶 `limit`、`continue`，可另帶 `labelSelector` | `namespaces` |
| `events` | `GET /api/v1/namespaces/<namespace>/events`（或 `GET /api/v1/events`），帶 `limit`、`continue`，可另帶對 `type` 與 `involvedObject.name` 的 `fieldSelector` | `namespaces` |
| `node_status` | `GET /api/v1/nodes`，帶 `limit`、`continue`，可另帶 `fieldSelector=metadata.name=<node>` | `clusters` |
| `resource_usage` | 節點：`GET /apis/metrics.k8s.io/v1beta1/nodes` 與 `GET /api/v1/nodes`（可分配量）；pod：`GET /apis/metrics.k8s.io/v1beta1/namespaces/<namespace>/pods`（或 `GET /apis/metrics.k8s.io/v1beta1/pods`） | 節點用 `clusters`，pod 用 `namespaces` |

不給、也不需要：任何寫入、任何 `exec`、`attach`、`portforward` 或 `proxy`、`secrets`、`configmaps`，以及上列 `GET` 以外的任何請求。

<a id="rancher"></a>
## rancher

<a id="rancher-account"></a>
### Rancher 使用者與 token

- 一個只能檢視的 Rancher 使用者：沒有管理員角色，在任何叢集上也沒有 owner 或 member 角色。需要的權限是讀取要顯示的叢集的叢集、專案與節點物件。內建角色的名稱隨 Rancher 版本而異：驗收時請確認這個帳號能列出叢集、專案與節點，而且其他什麼都不能做。
- 為該使用者建立 API token，放在 `rancher.tokenFile` 指定的檔案。server 每次呼叫都重讀該檔。連到 Rancher 只需要它的 HTTPS 埠。

<a id="rancher-tools"></a>
### 逐 tool

每個請求都是以 Bearer 標頭帶 API token 的 `GET`；用戶端只有一個方法固定的請求函式與三個集合。

| tool | 請求 | 呼叫端範圍（`clusters`） |
|---|---|---|
| `clusters` | `GET /v3/clusters`，帶 `limit` 與 `marker`，逐頁讀 | 叢集名稱；範圍外的叢集不列出 |
| `projects` | `GET /v3/clusters` 帶 `name`，再 `GET /v3/projects` 帶 `clusterId`、`limit` 與 `marker` | 叢集名稱 |
| `nodes` | `GET /v3/clusters` 帶 `name`，再 `GET /v3/nodes` 帶 `clusterId`、`limit` 與 `marker` | 叢集名稱 |
| `cluster_health` | `GET /v3/clusters` 帶 `name`，再 `GET /v3/nodes` 帶 `clusterId`、`limit` 與 `marker` | 叢集名稱 |

不給、也不需要：任何寫入、任何 token 或認證物件，以及三個集合以外的任何路徑。

<a id="linux-host"></a>
## linux-host

<a id="linux-host-account"></a>
### 每台主機上的帳號

- 一個專用的本機帳號（範例叫 `opsmcp`）：不在 `wheel`、沒有 `sudo` 規則、不能用密碼登入，家目錄與 `~/.ssh` 屬於 root 且帳號不能寫，沒有 `.bashrc` 或其他登入腳本。沒有別的東西用它執行。
- 它的 `authorized_keys` 裡一行，見 `servers/linux-host/remote/authorized_keys.example`：`restrict,command="/usr/local/libexec/ops-mcp-ro"`，加上 `from=` 填本服務的位址。`restrict` 關掉 pty、轉送、agent、X11 與 `~/.ssh/rc`；`command=` 讓 sshd 只執行那支腳本，用戶端的要求只以 `SSH_ORIGINAL_COMMAND` 提供給它。`servers/linux-host/remote/sshd_config.example` 的 `Match User` 區塊在伺服器端再設一次同樣的限制；它把 TCP 轉送與轉送到 Unix socket 分開關掉（OpenSSH 裡是兩個開關，第二個從 OpenSSH 6.7 起有）。用 `sshd -T -C user=opsmcp,host=localhost,addr=192.0.2.1` 檢查該帳號的有效設定：`allowtcpforwarding` 與 `allowstreamlocalforwarding` 都必須是 `no`。
- 腳本 `servers/linux-host/remote/ops-mcp-ro` 複製成 `/usr/local/libexec/ops-mcp-ro`（擁有者 root，權限 `0755`）。部署時記下它的 `sha256sum`，每次異動後比對。本 repo 有一個測試把這個檔案原封不動拿去對真正的 sshd 跑。
- 要用 `journal_summary`，帳號必須能讀系統 journal：把它放進 `systemd-journal`（或 `adm`）群組。那是它唯一的群組。沒有的話，該 tool 回 `partial` 並說明 `journalGroupMissing`。
- 本服務的私鑰（`ssh.keyFile` 指定的檔案，建議 ed25519）只屬於這個服務；給每台主機的只有公鑰。主機金鑰指紋（`hostKeys`）要從主機本機取得，例如用 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`。
- 連到一台主機只需要它的 SSH 連接埠，來源是本服務的位址。

<a id="linux-host-tools"></a>
### 各 tool

每個要求都是一次 SSH `exec`，內容是固定的要求格式。主機上的腳本接著只執行下列命令，用絕對路徑、有時間上限，而且不寫任何東西。

| tool | 腳本在主機上執行什麼 | 需要的權限 |
|---|---|---|
| `uptime` | 讀 `/proc/uptime`、`/proc/loadavg`、`/proc/stat`、`/proc/cpuinfo` 與 `/etc/os-release`；`uname -r` 與 `date +%s` | 一般帳號即可 |
| `services` | `systemctl list-units --type=service --all` 與 `systemctl list-unit-files --type=service`，都是唯讀 | 不需要 |
| `disk_usage` | `df -P -T -l -B1` 與 `df -P -i -l`，不含虛擬檔案系統 | 不需要 |
| `package_versions` | 固定輸出格式的 `rpm -q`，每個名稱一次 | 不需要 |
| `journal_summary` | `journalctl --no-pager -o json -p <priority>`，加上 `--since`、`--until`、`-n <lines>`，可選 `-u <unit>`；輸出經過 `awk`，只放行完整的行、最多 3 MB | `systemd-journal` 或 `adm` 群組 |

呼叫端範圍：`hosts`，也就是主機名稱。不給、也不需要：`sudo`、journal 群組以外的任何群組、任何寫入、shell，以及上面以外的任何命令。

<a id="windows-host"></a>
## windows-host

<a id="windows-host-account"></a>
### 每台主機上的端點、群組與帳號

- 一個 HTTPS 的 WinRM 接聽（預設連接埠 5986），憑證的名稱是本服務連線用的位址，由容器信任的 CA 簽發（`winrm.caFile`）。不用純 HTTP（5985）。連到一台主機只需要那個連接埠，來源是本服務。
- 一個專用群組（範例叫 `EXAMPLE\ops-mcp-readers`）與一個專用帳號，帳號只屬於那個群組、別無其他：不是系統管理員、不在遠端管理群組。網域帳號可用 NTLM 或 Kerberos；本機帳號可用 HTTPS 上的 NTLM。密碼檔或 keytab 只屬於本服務。
- 端點由本機系統管理員在每台主機上註冊一次：`servers/windows-host/remote/Register-OpsMcpEndpoint.ps1 -ReaderGroup 'EXAMPLE\ops-mcp-readers'`。它檢查群組存在、把角色檔 `OpsMcpRead.psrc` 複製進一個模組、寫出 session 檔（`RestrictedRemoteServer`、`NoLanguage`、執行原則 `Restricted`、群組對應到角色 `OpsMcpRead`、以 `Event Log Readers` 群組的虛擬帳號執行而不是系統管理員，見 `remote/OpsMcpEndpoint.pssc.example`），用 `Test-PSSessionConfigurationFile` 檢查再註冊。每個變更前都會詢問（`-WhatIf` 會列出），印出角色檔的 SHA-256 檢查碼（記下來，每次異動後比對），而且除非加 `-NoServiceRestart`，會重啟 WinRM 服務：現有的遠端連線會短暫中斷，所以要選時間。`-Unregister` 移除端點。
- 角色檔只顯示五個函式：`Get-OpsMcpUptime`、`Get-OpsMcpServices`、`Get-OpsMcpDisk`、`Get-OpsMcpUpdates`、`Get-OpsMcpEvents`。帳號看不到任何其他 cmdlet、命令、provider 或外部程式。JEA 的函式本體本身不受 session 語言模式限制，所以本體都很短、唯讀、只收驗證過的參數（本 repo 的一個測試檢查沒有任何本體用了會改東西的動詞）。
- 在真實主機上驗收不過的 tool 會被關掉並標成未驗證（決策 M14），不會留著半壞的狀態。
- Windows 內建群組的名稱，以及虛擬帳號讀服務、磁碟區與事件記錄所需的權限，在不同 Windows 版本可能不同；驗收時，在一台真實主機上檢查每個 tool 都有回答、而且帳號不是系統管理員。帳號不能做的讀取會回 `source_permission_denied`，絕不會回空結果。

<a id="windows-host-tools"></a>
### 各 tool

每個要求都是一次 PowerShell 遠端呼叫，對象是一個固定函式、參數是固定格式。每個函式只讀、不寫任何東西、回傳一行 JSON。

| tool | 函式與它在主機上讀什麼 | 需要的權限 |
|---|---|---|
| `uptime` | `Get-OpsMcpUptime`：`Win32_ComputerSystem`、`Win32_OperatingSystem` 與 `Win32_Processor`，以及登錄裡「待重新啟動」的標記（只讀） | 一般帳號即可 |
| `services` | `Get-OpsMcpServices`（參數 `State`、`Name`）：`Win32_Service` | 虛擬帳號 |
| `disk_usage` | `Get-OpsMcpDisk`：固定本機磁碟的 `Win32_Volume` | 虛擬帳號 |
| `installed_updates` | `Get-OpsMcpUpdates`：`Win32_QuickFixEngineering` | 一般帳號即可 |
| `event_log_summary` | `Get-OpsMcpEvents`（參數 `Log`、`Level`、`StartUtc`、`EndUtc`、`Provider`、`Max`、`Samples`、`MessageChars`、`FromMs`、`ToMs`）：對 System 或 Application 記錄用 `Get-WinEvent` 加篩選；不能要求 Security 記錄 | `Event Log Readers` 群組（虛擬帳號在裡面） |

呼叫端範圍：`hosts`，也就是主機名稱。不給、也不需要：系統管理員權限、Security 記錄、任何寫入、任何腳本文字，以及五個函式以外的任何命令。
