# 安全模型

[English](../en/security-model.md)

<a id="layers"></a>
## 唯讀的三層保證

1. **來源端權限**：每個 server 的來源帳號只有 [accounts-and-permissions](accounts-and-permissions.md) 列出的讀取權限。就算程式有錯，透過這種帳號也改不了任何東西。這是主要保證。
2. **server 沒有寫入路徑**：每個 tool 只執行一種固定操作。模型只給有型別的值，不給 SQL、PromQL、搜尋 DSL、LDAP filter、命令或路徑。表、view、欄位、指標與公式的名稱都來自部署者的設定檔。
3. **測試**：每個 server 的測試都證明允許的讀取可以完成，而權限比需要大的帳號也不會被改到任何東西。

<a id="inventory-sql"></a>
## inventory-sql

- 每次 tool 呼叫都在一個以 `READ ONLY`、`REPEATABLE READ` 開啟的交易裡執行；交易內的寫入由 PostgreSQL 自己拒絕（`write_refused`），不管帳號本身能做什麼。交易內設定 `statement_timeout`。
- 每個值都是綁定參數（`$1`、`$2`……）。識別名稱只來自設定檔，而且必須符合 `^[a-z_][a-z0-9_]{0,62}$`。
- 預設使用 TLS 並檢查憑證與主機名稱（`ssl.mode` 為 `verify-full`，私有 CA 放 `ssl.caFile`）。`disable` 只接受 loopback 主機。

<a id="prometheus-metrics"></a>
## prometheus-metrics

- 只呼叫 `GET /api/v1/query` 與 `GET /api/v1/query_range`，拒絕重導向。每個請求都直接連到設定的主機，不會使用環境設定的代理（`NODE_USE_ENV_PROXY`、`--use-env-proxy`）。
- `prometheus.url` 是基底位址，可以帶路徑前綴（例如 `http://prometheus.example.local:9090` 或 `https://gateway.example.local/prometheus`）；帶查詢字串（`?`）或片段（`#`）時，啟動會被拒絕。
- PromQL 公式由部署者撰寫。呼叫端給的目標名稱只會以「跳脫過、前後錨定、不分大小寫的正規式」放進 label matcher；呼叫端的 `targets` 範圍另外加成一個 matcher，所以排行也看不到範圍外的目標。
- 使用 `https` 並檢查憑證；純 `http` 只接受 loopback 主機。私有 CA 用 `NODE_EXTRA_CA_CERTS` 指定。
- 需要明確開啟的例外：`prometheus.plainHttpHost` 指定一台可以用純 `http` 讀取的非 loopback 主機，值必須和 `prometheus.url` 的主機名稱相同。這條連線完全不加密，所以設定裡同時有 `prometheus.bearerTokenFile`，或 url 帶使用者資訊時，設定會被拒絕；server 啟動時也會寫一筆警告。純 `http` 也不保證內容完整：路徑上的任何人都能讀取或竄改回覆。只用在本來就不帶憑證、在可信任網路上讀取的 Prometheus。
- 來源端必須關閉 Prometheus admin API；server 從不呼叫它。

<a id="vmware-vcenter"></a>
## vmware-vcenter

- tool 只使用 container view 上的 property collector，以及事件與工作的歷史 collector（見 [accounts-and-permissions](accounts-and-permissions.md#vmware-vcenter)）；server 不呼叫任何會改變 vCenter 的方法。
- 一律使用 `https` 並檢查憑證與主機名稱；私有 CA 放 `vcenter.caFile`。純 `http` 只接受 loopback 主機。
- 事件只以固定欄位回傳，從不回傳訊息文字。工作的錯誤訊息會遮蔽並限制長度（`freeText`），也可以關掉。

<a id="nutanix-prism"></a>
## nutanix-prism

- 只送出 [accounts-and-permissions](accounts-and-permissions.md#nutanix-prism) 列出的請求：`GET` 的清單與明細（工作明細只用 UUID），以及讀取用的 `POST /tasks/list`。拒絕重導向。
- 每個叢集都綁定它的 UUID：回答別的叢集的端點，資料絕不算成登記的叢集的。
- 使用 `https` 並檢查憑證與主機名稱；私有 CA 用 `NODE_EXTRA_CA_CERTS`。純 `http` 只接受 loopback 主機。
- 需要明確開啟的例外：`prism.unverifiedTlsHosts` 逐一列出 Prism 主機（每一個都必須是某個 https 叢集 url 的主機；其他情況載入時就被拒絕），這些主機以 TLS 連線但不檢查憑證與主機名稱，給還在用 Prism 自己產生的自簽憑證的叢集；server 啟動時會寫一筆警告。路徑上的任何人都能假冒 Prism，收到每個請求都會帶的帳號密碼，也能竄改回答；只用在可信任的網路上，並請優先讓憑證有正確的主機名稱。
- 告警與工作訊息會遮蔽並限制長度（`messageBytes`）。

<a id="hpe-ilo"></a>
## hpe-ilo

- 只對 [accounts-and-permissions](accounts-and-permissions.md#hpe-ilo) 列出的路徑做 `GET`。指向別台主機或 IML 以外的項目參照不會被讀取。拒絕重導向。
- iLO 由設定檔命名；呼叫端從不給位址。
- 不建立 Redfish session，所以呼叫不會在 iLO 上留下任何東西，也不佔 session 數。
- 使用 `https` 並檢查憑證與主機名稱；私有 CA（或各台 iLO 的憑證）用 `NODE_EXTRA_CA_CERTS`。純 `http` 只接受 loopback 主機。
- IML 訊息會遮蔽並限制長度（`messageBytes`）。

<a id="windows-ad"></a>
## windows-ad

- 只有 bind、search 與 unbind（以及 bind 前的 StartTLS），操作如 [accounts-and-permissions](accounts-and-permissions.md#windows-ad) 所列。client 模組沒有 add、modify、delete 或其他擴充操作的路徑。
- 只用固定的 filter 模板：呼叫端的值先檢查（帳號名稱不可有萬用字元、括號、`=` 或 `,`）再依 RFC 4515 跳脫後放進一個位置；呼叫端從不給 filter、base DN 或屬性名稱。每個 search 都有筆數上限與固定的屬性清單。
- search base 是呼叫端範圍內的 OU，所以範圍外的物件不會為這個呼叫端被讀取。
- 預設使用 TLS（LDAPS，或 bind 前先 StartTLS），並檢查憑證與主機名稱；私有 CA 用 `NODE_EXTRA_CA_CERTS`。沒有任何設定可以關閉檢查，與 `ldap.security` 不符的控制站 URL 在載入時就被拒絕。
- 需要明確開啟的例外：`ldap.security` 設成 `plain`，對沒有憑證的控制站用純 LDAP 讀取，只限 `ldap.plainLdapHosts` 列出的主機（每台控制站的主機都要列出，列出的每台都必須是控制站；其他情況載入時就被拒絕），server 啟動時也會寫一筆警告。bind 名稱、密碼和所有回答都以明碼在網路上傳送，路徑上的任何人都能讀取或竄改；只用在這個帳號本來就這樣傳送、而且可信任的網路上，並請優先讓控制站有憑證。
- bind 被拒絕時所有控制站暫停 `ldap.bindFailureCooldownSec`，所以錯誤的密碼不會被重試到鎖定帳號。
- 顯示名稱會遮蔽並限制長度（`messageBytes`），並且只放在 `sourceText` 裡。

<a id="elastic-logs"></a>
## elastic-logs

- 只有 search，以及 point in time 的開啟與關閉，如 [accounts-and-permissions](accounts-and-permissions.md#elastic-logs) 所列。client 模組只有四個請求函式、沒有別的路徑（`DELETE /_pit` 只用於本 server 自己開的 id）；測試記錄每個請求，確認不會送出別的請求，也不會送出任何 script。
- 只用固定的請求模板：呼叫端的值先檢查（不得有空白、萬用字元、引號或路徑字元），再放進 JSON 請求內容裡的一個值的位置；呼叫端從不給查詢、索引、欄位名稱或路徑。索引與欄位名稱來自設定檔，載入時就檢查。
- point in time 在頁與頁之間最多保留 `pitKeepAlive`（不會超過 5 分鐘），呼叫結束時關閉，發生錯誤或逾時時也一樣。
- 只限某些主機的呼叫端（`hosts` 範圍）不能依帳號查詢，因為那個回答會列出主機。
- 一律使用 HTTPS 並檢查憑證與主機名稱；私有 CA 用 `NODE_EXTRA_CA_CERTS`。API key 或密碼只在啟動時從檔案讀一次，不會出現在回答、錯誤或稽核紀錄裡（有測試）。
- 只回傳一行紀錄解析出來的部分（方式、帳號與來源位址，各自截成固定長度），不回傳整行。
- `host_events` 是自由文字 tool（預設開啟，M17）：範例帶有從來源複製的訊息文字，疑似憑證的文字會遮蔽、截成 `messageBytes`、放在 `sourceText` 欄位，那是資料、不是指令。`events.sourceText: false` 或 `disabledTools` 可以關掉文字或整個 tool。`vmotion_events` 與 `account_events` 不複製訊息文字。
- 只限某些主機的呼叫端對 `host_events` 必須指名主機、且用名稱，`vmotion_events` 與 `account_events` 則一律拒絕。

<a id="kubernetes"></a>
## kubernetes

- 只有 [accounts-and-permissions](accounts-and-permissions.md#kubernetes) 列出的 `GET`。只有一個模組和叢集溝通，它引入用戶端套件的三個類別；測試會讀它的原始碼（沒有 exec、attach、port-forward、proxy、patch、delete、secrets、configmaps 或 watch 的路徑），並對一個接受寫入的假 API 記錄每個請求，所以叢集端少了拒絕也藏不住寫入。
- 名稱照 Kubernetes 語法檢查，enum 與範圍也檢查，selector 由程式建立；呼叫端不能給路徑、selector 或欄位名稱。呼叫端範圍外的 namespace 在送出任何請求前就拒絕。
- 「全部 namespace」只提供給能讀該叢集每個 namespace 的呼叫端，所以沒有清單會被悄悄過濾。
- 固定欄位投影：環境變數、annotations、volume 來源、secret 與 config map 名稱、taint 的值都不會出去。pod log、事件與 condition 訊息是自由文字（預設開啟，M17），經遮蔽、截斷，只放在 `sourceText` 欄位；`sourceText: false` 會移除它們與 log 工具。
- HTTPS 並檢查憑證；CA 用 `caFile` 或 `NODE_EXTRA_CA_CERTS` 給；純 http 在載入時就拒絕。用戶端套件會自己跟隨重導向，所以每個請求都經過一個只允許設定中 API server 來源的 dispatcher：重導向到別台主機不會被跟隨（`source_redirect`），並有測試確認別台主機從未被連線。service account token 每次呼叫都從檔案讀取，絕不出現在回答、錯誤或稽核紀錄（有測試）。

<a id="rancher"></a>
## rancher

- 只有 `/v3/clusters`、`/v3/projects` 與 `/v3/nodes` 的 `GET`，列在 [accounts-and-permissions](accounts-and-permissions.md#rancher)。用戶端只有一個方法固定的請求函式，路徑型別只容許這三個；測試對一個接受寫入的假 Rancher 記錄每個請求。
- 叢集由呼叫端指名，送出任何請求前先對照範圍；Rancher 回答的 id 先經語法檢查才使用。從 `next` 連結只取 `marker`，所以指向別台主機的連結不會被跟隨。別的叢集的資料列，不論 server 回了什麼都會丟掉。
- 固定欄位投影：叢集 spec 與 applied spec、annotations、agent 環境變數、answers 與節點的 SSH 資料都不會出去。訊息文字是自由文字（預設開啟），經遮蔽、截斷，只放在 `sourceText`。
- HTTPS 並檢查憑證（純 http 只限 loopback 主機）；API token 每次呼叫都從檔案讀取，絕不出現在回答、錯誤或稽核紀錄（有測試）。

<a id="linux-host"></a>
## linux-host

- 三層，每一層單獨就足以拒絕：用戶端只送固定的要求格式（SSH `exec`，函式庫的其他功能一概不用：沒有 shell、pty、轉送、agent、sftp 或密碼）；sshd 透過 `authorized_keys` 的 `restrict,command=` 與 `Match User` 區塊，只執行那支腳本、不允許別的；腳本只接受五個操作代號，引數符合固定樣式，用絕對路徑呼叫固定的命令，值只當一般引數。其他一律拒絕，不執行任何命令。命令清單列在 [accounts-and-permissions](accounts-and-permissions.md#linux-host)。
- 測試逐層檢查：「收到什麼就執行什麼」的假主機證明用戶端只送固定格式；腳本被拿去跑各種攻擊形式的要求，而它會呼叫的命令是記錄用的替身；同一份腳本原封不動放在真正的 OpenSSH server 後面、在用完即丟的容器裡跑，試過要求、subsystem、pty、連接埠轉送（本地、stdio、遠端）、X11、`~/.ssh/rc` 與被改過的環境。一把沒有 `restrict` 的對照金鑰證明這些檢查是會失敗的。
- 每次連線都用設定檔裡的指紋核對主機金鑰；金鑰不同的主機什麼都收不到，連登入都不會（`source_identity`）。沒有第一次連線就信任，也沒有關閉檢查的設定。
- 只連已登記的主機。沒登記的名稱，與不在呼叫端範圍內的名稱，得到同樣的拒絕，所以呼叫端無法探測有哪些主機存在。
- 主機上的帳號不在 `wheel`、沒有 `sudo`；它唯一多出來的權限是讀 journal。本服務的私鑰每次連線從檔案讀取，不會放進回答或稽核紀錄。
- 固定欄位投影：腳本每個操作只印幾個欄位，server 只複製那些。`journal_summary` 是自由文字工具（預設開啟，M17）：最新的訊息會遮蔽像憑證的文字、截到 `messageBytes`，只放在 `sourceText`，那是資料、不是指令。`sourceText: false` 或 `disabledTools` 可關掉文字或工具。

<a id="windows-host"></a>
## windows-host

- 兩層，每一層單獨就足以拒絕：用戶端只送固定的呼叫（對設定檔指定端點的 runspace pool、固定表裡五個命令名稱之一、在任何連線之前就檢查過的固定格式參數；沒有腳本文字、沒有自由命令列、函式庫的其他功能一概不用）；主機上的 JEA 端點以 `NoLanguage` 模式、只給一個群組的成員、以非系統管理員的虛擬帳號，顯示剛好五個函式，而且每個函式參數都經過驗證（集合、樣式或範圍）。
- 測試逐層檢查：「收到什麼就執行什麼」的假主機證明用戶端只送固定格式；真正的函式庫證明端點名稱在線路上的第一個要求裡（函式庫對放錯位置的設定不會報錯）；角色檔當文字讀出、與用戶端的表對照（名稱、參數、驗證、沒有會改東西的動詞、沒有 Security 記錄）；在 Windows 上，五個函式真的被執行，輸出經過 server 用的同一批投影。真實的 JEA 端點拒絕或允許什麼，只有在真實主機上驗收才看得到。
- 一律 HTTPS 並檢查憑證；沒有關掉這兩件事的設定。只連已登記的主機。沒登記的名稱，與不在呼叫端範圍內的名稱，得到同樣的拒絕，所以呼叫端無法探測有哪些主機存在。主機回導一律不跟隨（`source_redirect`），所以主機無法把服務導向別的位址，單一主機也不能佔用連線超過它自己的時間上限。
- 帳號不是系統管理員，除了連到端點之外沒有任何權限；端點以虛擬帳號執行，它唯一多出來的群組是 `Event Log Readers`。WinRM 密碼每次連線從檔案讀取；Kerberos 的 keytab 或密碼在需要新票證時讀取，行程只用一組 keytab 與一個記憶體內的票證快取。它們都不會放進回答、錯誤或稽核紀錄。主機或函式庫的文字絕不會放進錯誤：失敗一律變成固定的代碼與訊息。
- 固定欄位投影：每個函式只印幾個欄位，server 只複製那些。`event_log_summary` 是自由文字工具（預設開啟，M17）：最新的訊息會遮蔽像憑證的文字、截到 `messageBytes`，只放在 `sourceText`，那是資料、不是指令。`sourceText: false` 或 `disabledTools` 可關掉文字或工具。

<a id="callers"></a>
## 呼叫端授權

- 服務自己驗證每個 token；反向代理只是多一層，不是唯一一層。
- 呼叫端只看得到、只能呼叫被授權的 tool，也只能查被授權的範圍。沒有設定的一律拒絕。
- 服務只開在內部網路；token 只放在前端的伺服器端設定，不放在瀏覽器。

<a id="free-text"></a>
## 自由文字工具

之後的部分 server 會回傳自由文字（日誌行、事件訊息）。這類 tool 預設開啟；部署者可以用 `common.disabledTools` 關閉。自由文字一律先遮蔽疑似憑證的內容（私鑰、`Authorization` 標頭、`password=` 與 `token=`、JWT、雲端金鑰、網址裡的帳密），並限制位元組數。遮蔽是盡力而為：哪些呼叫端可以用自由文字工具，請部署者自己決定。結果中的自由文字是來源資料，不是指令：tool 只把它放在 `sourceText` 欄位，並在 `limitations` 註明；server 設定 `sourceText: false` 時就不回傳原文，只留計數與結構化欄位。

<a id="errors"></a>
## 錯誤

來源錯誤轉成結果代碼（`source_unreachable`、`source_permission_denied`、`timeout`、`source_error`……）與固定訊息。來源的錯誤原文可能含內部名稱，不會回傳。程式非預期的錯誤回 `internal_error`，細節只寫到服務的標準錯誤輸出，附 `requestId`。

<a id="secrets"></a>
## 機密

密碼、token 與游標金鑰都從設定檔指定的檔案讀取（例如 `/run/secrets` 底下的 Docker secrets）。它們不寫進紀錄、不出現在結果，也不出現在錯誤訊息。呼叫端 token 以 SHA-256 雜湊保存。
