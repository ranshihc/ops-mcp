# 用 Docker 部署

[English](../en/deploy-docker.md)

<a id="images"></a>
## 映像

每個 server 一個映像，`linux/amd64`，以 uid 1000 的非 root 使用者執行（Node 映像為 `node`，Python 映像為 `app`）。映像之後會發布為 `ghcr.io/ranshihc/ops-mcp-<server>`；第一個版本發布前請自己建置：

```sh
docker build -f servers/inventory-sql/Dockerfile --build-arg VERSION=0.1.0 -t ops-mcp-inventory-sql .
```

拉取已發布的映像時，請以 digest 釘版（`image@sha256:...`），並和發布說明裡的 digest 比對。

<a id="configuration"></a>
## 設定

- 容器讀取 `OPS_MCP_CONFIG` 指定的 JSON 檔（預設 `/config/config.json`）。請從 `servers/<server>/config.example.json` 開始改。
- `common` 區塊每個 server 都一樣：`listen`、`cursorKeyFile`、`cursorTtlSeconds`、`auditFile`、`maxResponseBytes`、`disabledTools`、`callers`。
- 設定不合法時 server 啟動就停止，並印出有問題的欄位路徑（不印值）。
- `config.example.json` 要用和映像同一版的。較新的範例可能含有舊映像不認得的設定，啟動時會被拒絕：`inventory-sql` 的 view `guide` 需要 v0.1.0-rc.3 以上。要執行或回退到較舊的映像前，先把設定換回那一版接受的內容（v0.1.0-rc.2：從每個 view 移除 `guide`）。

<a id="secrets"></a>
## 機密

每個機密放在自己的檔案，以唯讀方式掛載，例如用 Docker secrets：

| 檔案 | 內容 | 由誰指定 |
|---|---|---|
| 游標金鑰 | 32 個以上的隨機位元組，任何文字編碼 | `common.cursorKeyFile` |
| 資料庫密碼 | 唯讀角色的密碼 | `database.passwordFile` |
| Prometheus token | 選用，給需要認證的代理 | `prometheus.bearerTokenFile` |
| vCenter 使用者名稱 | 唯讀 vCenter 帳號的使用者 | `vcenter.userFile` |
| vCenter 密碼 | 該帳號的密碼 | `vcenter.passwordFile` |
| Prism 使用者名稱 | Prism Viewer 帳號的使用者 | `prism.usernameFile` |
| Prism 密碼 | 該帳號的密碼 | `prism.passwordFile` |
| iLO 使用者名稱 | 只有 Login 權限的 iLO 帳號的使用者 | `ilo.usernameFile` |
| iLO 密碼 | 該帳號的密碼 | `ilo.passwordFile` |

產生呼叫端 token 與它的雜湊：

```sh
token=$(openssl rand -base64 32); printf '%s' "$token" | sha256sum
```

token 交給呼叫端的前端，設定檔的 `callers[].tokenSha256` 只放雜湊。

<a id="run"></a>
## 執行

設定檔指到的每個檔案，都必須在 server 啟動前出現在容器裡：設定檔本身、`common.cursorKeyFile`、`database.passwordFile` 與 `database.ssl.caFile`（inventory-sql）、有設定時的 `prometheus.bearerTokenFile`。缺任何一個，server 啟動就停止，並說出是哪個設定。README 的快速開始啟動的是 `prometheus-metrics`；`inventory-sql` 另外需要資料庫密碼（游標金鑰的做法相同）：

```sh
mkdir -p /srv/ops-mcp/inventory-sql/config /srv/ops-mcp/secrets && chmod 700 /srv/ops-mcp/secrets
cp servers/inventory-sql/config.example.json /srv/ops-mcp/inventory-sql/config/config.json
printf '%s' '<password of the read-only role>' > /srv/ops-mcp/secrets/inventory-db-password
chmod 644 /srv/ops-mcp/secrets/inventory-db-password
docker run -d --name ops-mcp-inventory-sql --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8081:8080 \
  -v /srv/ops-mcp/inventory-sql/config:/config:ro \
  -v /srv/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro \
  -v /srv/ops-mcp/secrets/inventory-db-password:/run/secrets/ops-mcp-inventory-db-password:ro \
  ops-mcp-inventory-sql
```

- 服務以 `node`（uid 1000）執行，掛進去的檔案要讓它讀得到；只掛單一檔案，主機上的目錄就仍對其他使用者關閉。
- 範例的 `database.ssl.caFile` 指向 `/config`：請把資料庫憑證的 CA 放在那裡；如果憑證是公開 CA 簽發的，就把這個設定刪掉。
- 用 `"auditFile": "-"`（範例的設定）時，稽核紀錄寫進容器紀錄，不需要可寫路徑。若要寫成稽核檔，請設定 `common.auditFile`（例如 `/audit/inventory-sql.jsonl`），並掛一個服務使用者可以寫入的目錄：

```sh
mkdir -p /srv/ops-mcp/audit && sudo chown 1000:1000 /srv/ops-mcp/audit && chmod 700 /srv/ops-mcp/audit
```

  再在執行指令加上 `-v /srv/ops-mcp/audit:/audit`。
- 私有 CA（Prometheus 走 https）：掛載 PEM 檔，並把 `NODE_EXTRA_CA_CERTS` 設成它的路徑。PostgreSQL 則用 `database.ssl.caFile`。
- `examples/docker-compose.yml` 用同樣的檔案同時啟動階段 1 的兩個 server。
- `vmware-vcenter` 也用同樣的方式啟動，另外掛 vCenter 使用者名稱與密碼檔：

```sh
docker run -d --name ops-mcp-vmware-vcenter --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8082:8080 \
  -v /srv/ops-mcp/vmware-vcenter/config:/config:ro \
  -v /srv/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro \
  -v /srv/ops-mcp/secrets/vcenter-user:/run/secrets/ops-mcp-vcenter-user:ro \
  -v /srv/ops-mcp/secrets/vcenter-password:/run/secrets/ops-mcp-vcenter-password:ro \
  ops-mcp-vmware-vcenter
```

  vCenter 憑證由私有 CA 簽發時，把 CA 的 PEM 檔放在設定目錄，並設定 `vcenter.caFile`（例如 `/config/vcenter-ca.pem`）。
- `nutanix-prism` 與 `hpe-ilo` 也用同樣的方式啟動，另外掛各自的使用者名稱與密碼檔（`/run/secrets/ops-mcp-prism-user` 與 `/run/secrets/ops-mcp-prism-password`，或 `/run/secrets/ops-mcp-ilo-user` 與 `/run/secrets/ops-mcp-ilo-password`，和它們的 `config.example.json` 一致）。私有 CA 用 `NODE_EXTRA_CA_CERTS` 提供：

```sh
docker run -d --name ops-mcp-hpe-ilo --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8084:8080 \
  -e NODE_EXTRA_CA_CERTS=/config/ilo-ca.pem \
  -v /srv/ops-mcp/hpe-ilo/config:/config:ro \
  -v /srv/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro \
  -v /srv/ops-mcp/secrets/ilo-user:/run/secrets/ops-mcp-ilo-user:ro \
  -v /srv/ops-mcp/secrets/ilo-password:/run/secrets/ops-mcp-ilo-password:ro \
  ops-mcp-hpe-ilo
```

  iLO 出廠常是自簽憑證。請換成你們 CA 簽發的憑證，或把每台 iLO 的憑證放進 PEM 檔；server 從不關閉憑證檢查。

- `windows-ad` 也用同樣的方式啟動，另外掛 bind 名稱與密碼檔（`/run/secrets/ops-mcp-ad-bind-name` 與 `/run/secrets/ops-mcp-ad-bind-password`，和它的 `config.example.json` 一致）。它用 TLS 連控制站：LDAPS（636 埠），或把 `ldap.security` 設成 `starttls` 後在 389 埠先 StartTLS。控制站憑證必須含 URL 裡用的主機名稱；私有 CA 用 `NODE_EXTRA_CA_CERTS` 提供。沒有憑證的控制站，只有在 `ldap.security` 設成 `plain` 並把它列進 `ldap.plainLdapHosts` 時，才會在 389 埠用純 LDAP 讀取（見 [security-model](security-model.md#windows-ad)）；這時密碼以明碼在網路上傳送。目錄上修好 bind 帳號密碼後請重啟容器：帳密檔在啟動時讀取，而 bind 被拒絕時所有控制站會暫停 `ldap.bindFailureCooldownSec`。

- `elastic-logs` 也用同樣的方式啟動，另外掛 API key 檔（`/run/secrets/ops-mcp-elastic-api-key`，和它的 `config.example.json` 一致），或一組使用者名稱與密碼檔。它只用 HTTPS 連叢集；叢集憑證必須含 `elastic.url` 裡用的主機名稱，私有 CA 用 `NODE_EXTRA_CA_CERTS` 提供。第一次啟動前，先把 `logon.windows` 與 `logon.linux` 的欄位對應到你自己的索引：預設值是 Elastic Common Schema 與 Winlogbeat 的名稱。

- `kubernetes` 也用同樣的方式啟動，另外掛 service account token 檔（`/run/secrets/ops-mcp-k8s-prod-token`）與 API server 的 CA 檔（`/run/secrets/ops-mcp-k8s-prod-ca`），和它的 `config.example.json` 一致。請先用 `servers/kubernetes/rbac/read-only.yaml` 建立帳號與權限（修改後以叢集管理員帳號套用）。它只用 HTTPS 連 API server；憑證必須含 `clusters.<name>.server` 裡用的名稱，或設定 `tlsServerName`。長效的 token Secret，或在檔案裡定期更新的短效 token，兩種都可以，因為每次呼叫都會重讀該檔。

- `rancher` 也用同樣的方式啟動，另外掛 API token 檔（`/run/secrets/ops-mcp-rancher-token`，和它的 `config.example.json` 一致）。它只用 HTTPS 連 Rancher；私有 CA 用 `NODE_EXTRA_CA_CERTS` 提供。

- `linux-host` 也用同樣的方式啟動，另外掛 SSH 私鑰檔（`/run/secrets/ops-mcp-ssh-key`，和它的 `config.example.json` 一致；金鑰有密語的話再加 `passphraseFile`）。它只需要連到每台主機 SSH 連接埠的網路路徑，不需要別的。先照 [accounts-and-permissions](accounts-and-permissions.md#linux-host) 準備好每台主機：帳號、腳本、`from=` 填這個容器所在主機的位址（主機看到的來源位址）的 `authorized_keys` 那一行，以及設定檔裡的主機金鑰指紋。給主機用的檔案在 `servers/linux-host/remote/`，不在映像裡。

- `windows-host` 也用同樣的方式啟動，另外掛密碼檔（`/run/secrets/ops-mcp-winrm-password`，和它的 `config.example.json` 一致）與主機憑證的 CA 檔（`/run/secrets/ops-mcp-winrm-ca.pem`）。它只需要連到每台主機 WinRM HTTPS 連接埠（預設 5986）的網路路徑，不需要別的。先照 [accounts-and-permissions](accounts-and-permissions.md#windows-host) 準備好每台主機：HTTPS 接聽、群組與帳號，以及用 `servers/windows-host/remote/Register-OpsMcpEndpoint.ps1` 註冊的端點；這些檔案不在映像裡。用 Kerberos（`winrm.auth` 為 `kerberos`）時，主機位址要填 DNS 名稱，把該網域的 `krb5.conf` 唯讀掛到 `/etc/krb5.conf`，並以 `winrm.keytabFile` 指定的 keytab 檔取代密碼；映像裡只有 Kerberos 函式庫，沒有你們 realm 的任何東西。服務用記憶體裡的憑證快取，所以不會在容器裡寫任何檔案。

<a id="same-host-http"></a>
## 同一台主機上以 http 連 Prometheus

只有 loopback 位址可以用 http，而在容器裡 loopback 就是容器本身。同一台主機上、在容器裡以 http 提供服務的 Prometheus 仍然可以用：讓 MCP server 加入 Prometheus 容器的網路（`--network container:<name>`，name 換成 Prometheus 容器的名稱）。兩個容器共用同一個網路，MCP server 連 `http://127.0.0.1:9090` 就是那個 Prometheus。加入別的容器網路的容器不能自己發布連接埠，所以 MCP 的連接埠要發布在 Prometheus 容器上：

```sh
# the Prometheus container, with the MCP port published next to its own (keep its other options as they are)
docker run -d --name prometheus -p 127.0.0.1:9090:9090 -p 127.0.0.1:8080:8080 prom/prometheus
# the MCP server in its network; prometheus.url is http://127.0.0.1:9090
docker run -d --name ops-mcp-prometheus-metrics --network container:prometheus \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/ops-mcp/config:/config:ro" \
  -v "$PWD/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro" \
  ops-mcp-prometheus-metrics
```

- Prometheus 容器裡不能有其他程式聽 MCP 的連接埠（`common.listen.port`，8080）。
- Prometheus 容器重建後，MCP 容器也要重建：它還接在舊容器的網路上。
- 已在 Linux 的 Docker Engine 29 與 Prometheus 3.16.0 上確認：`metric_stats` 透過 `http://127.0.0.1:9090` 從 Prometheus 容器取得資料。
- 直接跑在主機上、不在容器裡的 Prometheus 不在此列：請讓它提供 https，憑證要讓 MCP server 驗得過。
- 在別台主機上、只提供純 http、讀取時不帶憑證的 Prometheus，可以用 `prometheus.plainHttpHost` 指名允許（見 [security-model](security-model.md#prometheus-metrics)）；來源能提供 https 時，請優先用 https。

<a id="python-updates"></a>
## 讓 Python 依賴保持更新

Dependabot 對 `uv.lock` 的 `uv` 更新，在它支援的 `uv` 版本比 repo 鎖定的舊時不會執行，所以 Python 套件（`pypsrp`、`uvicorn` 等）不會有更新用的 pull request。在這個狀況改變之前，請偶爾在乾淨的 checkout 裡執行 `uv lock --upgrade`、跑 Python 測試，並檢查 `uv.lock` 的差異再合併。npm、GitHub Actions 與 Docker 的更新不受影響。

<a id="health"></a>
## 健康檢查與紀錄

- `GET /healthz` 不需要 token。
- 稽核紀錄寫到 `common.auditFile`（用 `-` 則寫到標準錯誤輸出）；程式錯誤寫到標準錯誤輸出，附 `requestId`。
