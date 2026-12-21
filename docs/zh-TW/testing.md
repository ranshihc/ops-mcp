# 測試

[English](../en/testing.md)

<a id="run"></a>
## 執行測試

Node 22.18 以上可以直接執行 TypeScript 原始碼。

```sh
npm ci
npm run check
```

`npm run check` 會跑型別檢查、測試、文件成對檢查與通用的公開前掃描。

Python 的部分（`shared-py`、`vmware-vcenter`、`windows-host`）使用 Python 3.15 與 uv 0.13.13，所有版本都鎖在 `uv.lock`：

```sh
uv sync --frozen --all-packages
uv run --frozen --no-sync pytest
```

<a id="postgresql"></a>
## PostgreSQL 整合測試

`servers/inventory-sql/tests/pg.test.ts` 只在設定了 `PGTEST_HOST` 時執行。`servers/inventory-sql/tests/run-pg-sandbox.sh` 在沒有網路的容器裡啟動一個用完即丟的 PostgreSQL 16 並執行它：

```sh
docker run --rm --network none -v "$PWD":/src:ro <image-with-postgresql-16-and-node-22> bash /src/servers/inventory-sql/tests/run-pg-sandbox.sh
```

它載入 `servers/inventory-sql/tests/fixture.sql`（合成資料），建立一個唯讀角色與一個權限過大的角色，並確認任何 tool 呼叫都不會改到資料，即使透過權限過大的角色。

<a id="fake-prometheus"></a>
## 假的與真的 Prometheus

`servers/prometheus-metrics/tests/fake-prometheus.ts` 以合成目標回應 tool 會送出的幾種查詢，並可以模擬錯誤、逾時、重導向、過大與格式錯誤的回應。

`servers/prometheus-metrics/tests/real-prometheus.test.ts` 對真的 Prometheus 問同樣的問題，並預期同樣的答案。`servers/prometheus-metrics/tests/make-openmetrics.ts` 把假 Prometheus 的樣本寫成 OpenMetrics 文字，由 `promtool tsdb create-blocks-from openmetrics` 載入；Prometheus 以 `--query.lookback-delta=30s` 執行，缺的那一分鐘才會維持缺值。CI 的 `prometheus` job 會這樣跑；離線時，用釘版映像裡的 `prometheus` 與 `promtool` 執行檔：

```sh
docker run --rm --network none -v "$PWD":/src:ro -v <directory with prometheus and promtool>:/p:ro <node-26-image> sh /src/servers/prometheus-metrics/tests/run-real-prometheus.sh
```

<a id="vcsim"></a>
## vCenter 模擬器

`servers/vmware-vcenter/tests/test_vcsim.py` 只在設定了 `OPS_MCP_VCSIM_URL` 時執行。它用 govmomi 的 vCenter 模擬器 vcsim，以及 govc 製造一段歷史（關機再開機、遷移、移除），再逐一詢問每個 tool，並確認透過 vcsim 那個什麼都能做的帳號呼叫每個 tool 之後，清冊、事件與工作都沒有改變。CI 的 `python` job 會這樣跑，vcsim 聽在測試容器的 loopback 上：

```sh
vcsim -l 127.0.0.1:8989 -tls=false -username u -password p -cluster 2 -host 2 -standalone-host 1 -vm 2 -ds 1 -api-version 7.0 &
OPS_MCP_VCSIM_URL=http://127.0.0.1:8989 OPS_MCP_GOVC=govc uv run --frozen --no-sync pytest
```

vcsim 不是 vCenter，所以兩者不同的地方測試不做斷言：vcsim 的事件類型篩選會漏掉透過 govc 觸發的開機事件；它的 `VmMigratedEvent.host` 是來源主機（vCenter 給的是目的主機）；它的刪除工作指向 pyVmomi 讀不了的物件（tool 回 `source_shape`）。其餘行為用合成來源（`fake_source.py`）測試。

<a id="fake-prism-ilo"></a>
## 假 Prism 與 iLO

`servers/nutanix-prism/tests/fake-prism.ts` 用合成的叢集，像 Prism Element v2 一樣分頁回傳主機、VM、告警與工作（包括告警範圍把結尾算在內）。`servers/hpe-ilo/tests/fake-ilo.ts` 用 iLO 的三種形式（展開的 `Members`、`Items`、只有參照）提供 IML，另外提供系統與機箱。兩者都記錄每個請求，所以測試會檢查到達來源的只有文件列出路徑上的讀取請求；兩者都能讓某一頁失敗、回錯誤、重導向或不回應。案例包括：叢集 UUID 不符、其他叢集的列（Prism Element 與 Prism Central 分開）；iLO 的分頁中斷、無效時間（`0000-…`、2005 年以前、2 月 30 日）、部分 iLO 失敗、每次呼叫的台數上限與期限。

<a id="fake-ldap"></a>
## 假目錄

`servers/windows-ad/tests/fake-ldap.ts` 是一個小型 LDAP server（LDAPS、StartTLS 或純 LDAP、簡單 bind、常見的 search filter），資料是合成的網域、帳號與群組。它的憑證每次執行時現做，所以 repo 裡不放任何金鑰或憑證。它用自己的 BER 讀取器（不是 client 程式庫）讀請求，所以測試看到的是 client 真正送到線上的東西，並記錄每個操作：測試檢查到達的只有 bind、search、unbind（與 bind 前的 StartTLS）、每個 search 都有筆數上限與固定屬性清單、filter 是固定模板且呼叫端的文字只在一個字面位置（包括惡意輸入），以及憑證不被信任的連線上不會送出任何帳密。純 LDAP（`ldap.security` 為 `plain`）也用同樣的方式檢查：沒有 StartTLS、只有 bind、search、unbind，每台控制站的主機都沒列進 `ldap.plainLdapHosts` 時設定會被拒絕，送出但沒有回答的 bind 和 TLS 時一樣會暫停 bind。案例包括：控制站對鎖定看法不同、控制站失聯（下限的「找不到」）、bind 被拒絕（不在別台控制站重試、冷卻）、範圍限制 search base、巢狀群組、缺少計算屬性（`unknown`，不是「沒被鎖」）、連線很慢或被切斷。

<a id="fake-es"></a>
## 假 Elasticsearch

`servers/elastic-logs/tests/fake-es.ts` 是一個小型 Elasticsearch，資料是合成的 Windows 登入事件與 sshd 紀錄。它只計算程式會送出的查詢與彙總形式（不是通用的搜尋），用 `search_after` 排序與分頁，並保存 point in time 的快照，所以測試看到的是程式真正選取與讀到的東西：兩頁之間才出現的紀錄不會被計入、point in time 的 id 改變時會跟著用新的、每個開過的 point in time 都會被關閉。它記錄每個請求：測試檢查送出的只有 search 與 point in time 的開啟、關閉，形式固定、沒有 script。它可以逾時、讓 shard 失敗、給下界的總數、拒絕 point in time、讓某一頁失敗或回傳錯誤狀態。給事件類 tool 用時，它也有 System、Application、Security 與 ESXi syslog 紀錄、Linux 系統日誌行與 vMotion 搬移紀錄行，會計算 `match`、`match_all` 與 `top_hits`，而且 `case_insensitive` 查詢和 Elasticsearch 一樣只折疊 ASCII 字母。測試也可以在回答送出前改掉它（拿掉一個計數或一份清單），確認缺少的數字不會被當成零。

<a id="fake-k8s-rancher"></a>
## 假 Kubernetes API 與假 Rancher

`servers/kubernetes/tests/fake-k8s.ts` 是一個小型 Kubernetes API server，資料是合成的 pod、deployment、事件、節點與 metrics（TLS 憑證每次執行時產生，和假目錄伺服器相同）。它檢查 bearer token，像真的 API 一樣用 `limit` 與 `continue` 分頁，可對某個 namespace 回 403、對 metrics API 回 404、對過舊的 continue token 回 410、重導向到別的位址，也可送出超過要求的筆數，提供重複（series）事件與標準的 PodMetrics（只有各容器的用量），並像 kubelet 一樣在位元組上限停止 pod log（先選出最後幾行，所以最新的行會被丟掉），而且**刻意接受所有寫入方法**（權限過大的帳號）：測試記錄每個請求，檢查到達的只有文件列出的 `GET` 路徑，所以證明不依賴假的伺服器拒絕任何事。pod 帶有像憑證的環境變數值、annotations、volume 來源與 taint 的值，測試檢查它們一個都不會回來。另有一個測試讀用戶端模組的原始碼，檢查它點名了哪些套件方法。RBAC 範例會逐行讀取，對照允許的資源與動詞清單。

`servers/rancher/tests/fake-rancher.ts` 對 Rancher v3 API 做同樣的事：依 `name` 與 `clusterId` 篩選，用 `limit` 與 `marker` 分頁，並且可以重複同一頁、回不是集合的東西、省略 marker 或讓第二頁失敗。它的物件帶有含認證的欄位（applied spec、annotations、agent 環境變數、節點 SSH 資料），這些絕不能回來。

<a id="fake-host"></a>
## 假主機與真正的 sshd

`servers/linux-host/tests/fake-host.ts` 是一個小型 SSH server（同一個函式庫，用 server 模式），模擬「強制命令」的主機：只收公開金鑰、`exec` 由測試回答，並拒絕 shell、pty、subsystem、X11、agent 與每一種轉送要求。它記錄每一次連線嘗試、登入與要求，所以測試能檢查：到得了的只有固定的要求格式、主機金鑰不對時在登入之前就全部停止、主機拒絕金鑰或連不上或卡住時只損失它自己的那一列。批次、並行上限、cursor 與留給組裝回答的時間都在這裡測。

`servers/linux-host/tests/remote.test.ts` 直接跑主機腳本本身，它會呼叫的命令換成記錄用的替身。它試各種攻擊形式的要求（串接與替換的命令、用選項取代值、過長與奇怪字元），檢查沒有任何命令被執行、允許的命令的引數剛好就是固定的那些、萬用字元展開是關的、沒有寫任何檔案。它需要 GNU bash。

`servers/linux-host/tests/sshd.test.ts` 是對真正 OpenSSH server 的驗收測試。只有設了 `OPS_MCP_SSHD_TEST=1`、在 Linux 上以 root 執行、而且有 `sshd`、`ssh` 與 `useradd` 時才會跑，所以要用用完即丟的容器（本 repo 的驗收就是這樣離線跑的）。它建立帳號、把腳本原封不動裝到真正的路徑、啟動兩個 sshd（一個在寬鬆的全域設定下只靠 `restrict,command=` 那一行，一個只有 `Match User` 區塊），再從外面試：被拒絕的要求、sftp 與 scp、pty、`-W`、`-R`、往返 Unix socket 的轉送（主機端有個小 server 回 "hello"，所以能分辨轉送有效還是壞掉）、X11、`~/.ssh/rc`、agent 與環境變數、wheel 與 `sudo`；也用 `sshd -T` 讀該帳號的有效設定，確認兩種轉送都關著。一行沒有 `restrict` 的對照金鑰必須拿得到轉送與 `~/.ssh/rc`，證明同樣的檢查是會失敗的。最後經真正的 sshd 跑五個 tool，包含主機金鑰指紋不對的情況。

<a id="fake-winrm"></a>
## 假 Windows 主機、真正的用戶端函式庫與 Windows 上的實跑

`servers/windows-host/tests/fake_host.py` 是 server 用來連主機的那個函式的替身（每台主機可以回答、失敗或變慢），資料是合成的服務、磁碟區、更新與事件。`test_client.py` 只把真正的 PowerShell 遠端函式庫的網路部分換成記錄器：它對照真正的簽章檢查關鍵字名稱（函式庫對拼錯的名稱會接受並忽略）、端點名稱是給 runspace pool、管線只有一個固定命令加它的參數、函式庫的每種錯誤如何變成固定代碼，以及主機的文字與密碼不會進到錯誤裡。有一個測試讓真正的函式庫組出它的第一個要求，並在送出前攔下：裡面必須有端點名稱，沒有任何東西離開這台機器。

`servers/windows-host/tests/test_remote.py` 把角色檔、session 檔範例與註冊腳本當文字讀出，和用戶端的表對照：五個函式、沒有別的、參數有驗證、沒有會改東西的動詞、沒有 Security 記錄、範例與腳本的 session 設定一致。在 Windows 上（其他系統略過）它還會用 PowerShell 的剖析器剖析這些檔案、對範例跑 `Test-PSSessionConfigurationFile`、在一般的 PowerShell 處理序裡真的執行五個函式並讓輸出經過 server 的投影，並檢查每一種格式不對的輸入都被拒絕。沒有任何測試註冊東西或開遠端連線；真實的 JEA 端點屬於在真實主機上的驗收。

Kerberos 函式庫在映像與 CI 工作裡從原始碼建置（需要編譯器與 Kerberos 標頭檔）；Kerberos 登入本身需要一個 realm，也屬於驗收。

<a id="data"></a>
## 測試資料

測試資料全部是合成的：文件專用位址段（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）、`example.local` 名稱與虛構的值。真實來源的回應不會進這個 repo。
