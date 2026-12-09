# elastic-logs

[English](README.md) | 繁體中文

唯讀的 MCP server，查 Elasticsearch 裡的日誌，回答「誰在哪裡登入」：某個帳號在一段時間內成功登入了哪些主機，以及某台主機有哪些帳號登入。讀 Windows 登入事件（Winlogbeat 格式）與 Linux 的 sshd 紀錄。索引與欄位名稱都是設定；預設值用 Elastic Common Schema 與 Winlogbeat 的名稱。

<a id="tools"></a>
## Tools

| tool | 回答 | 主要參數 |
|---|---|---|
| `logons_by_account` | 帳號成功登入了哪些主機，每台主機的次數與最近時間；Windows 的人員登入與網路登入分開計 | `account`、`window`、`source` |
| `logons_by_host` | 哪些帳號登入了這台主機，每個帳號的次數與最近時間；也回報這台主機在這段時間內到底有沒有送出任何紀錄 | `host`、`window`、`source` |

`account` 是登入名稱：`jdoe`、`DOMAIN\jdoe` 或 `jdoe@example.local`。`window` 是 `{ "last": "24h" }` 或 `{ "start": ..., "end": ... }`（ISO 8601，要有時區），最長 `maxWindowDays`。`source` 是 `windows`、`linux` 或 `both`（預設）。

<a id="read-only"></a>
## 它對 Elasticsearch 送什麼

- 只有四種請求，沒有別的：搜尋索引（`POST /<index>/_search`）、在索引上開 point in time（`POST /<index>/_pit`）、用該 point in time 搜尋（`POST /_search`）、關閉它（`DELETE /_pit`）。測試會記錄假叢集收到的每一個請求，確認不會送出別的請求，也不會送出任何 script。
- 索引來自設定檔。請求內容由固定範本組成；呼叫端給的值（帳號、主機、時間）只是請求內容裡的一個值，絕不成為查詢文字或路徑的一部分，而且先經檢查（不得有空白、萬用字元、引號或路徑字元）。
- point in time 是一致的讀取視圖，讓同一個問題的各頁讀到同一份資料。頁與頁之間最多保留 `pitKeepAlive`（不會超過 5 分鐘），問題結束就關閉，某一頁失敗時也一樣關閉。
- 每個回答的數字在使用前都先檢查：HTTP 200、搜尋沒有逾時、每個 shard 都有回應、總數是精確值、搜尋沒有提前結束。沒通過檢查的頁不當成精確的頁。
- 一律用 HTTPS 並檢查憑證與主機名稱（私有 CA 用 `NODE_EXTRA_CA_CERTS`）；純 `http` 只接受 loopback 主機。

<a id="reading"></a>
## 怎麼讀這個回答

- **Windows**：對成功登入事件做一次彙總，計算人員的登入（登入類型 `humanTypes`，預設是主控台、解鎖、遠端桌面與快取登入），以及另外計算的網路登入（`networkType`）。系統帳號（`systemAccounts`）、電腦帳號（名稱以 `$` 結尾）與 `excludePrefixes` 在來源端就排除。總數是來源自己的精確計數。主機或帳號清單超過 `hostTerms` 或 `accountTerms`、或來源的彙總只是近似值時，會回報為「清單被截斷」：結果是 `partial`，總數仍然精確。
- **Linux**：用 point in time 一頁一頁讀出寫著 `Accepted` 的 sshd 紀錄，**每一筆都由程式自己解析**（`regex`）。只有每個候選紀錄都在同一個讀取視圖裡讀完、每一行都解析成功，次數才是 `exact`；否則是 `lower_bound`，並說明原因：開不出讀取視圖（這時改為掃描索引）、某一頁失敗、候選超過 `maxRecords`、時間用完、有一行解析不了。
- **帶網域的帳號**：Linux 的紀錄通常只寫帳號、沒有網域。問 `DOMAIN\jdoe` 或 `jdoe@example.local` 時，沒有網域、或網域寫法不同（NetBIOS 名稱與 realm 在這裡沒有對照）的紀錄只是「同名」：會列出來，但**不算**成那個人。寫著別的網域的紀錄是另一個帳號。只問 `jdoe` 時，來源端只取 `for jdoe from` 的紀錄；帶網域或 realm 寫法的紀錄就讀不到，回答會說明（改問 `DOMAIN\jdoe` 才會讀每一筆 accepted 紀錄）。
- **大小寫**：主機名稱、帳號與網域名稱不分大小寫比對（`case_insensitive` 的 term 與 prefix 查詢，需要 Elasticsearch 7.10 以上，和讀取視圖的需求相同）。Elasticsearch 只折疊 ASCII 字母，所以帶其他字母（例如帶重音的大寫）的帳號或網域，另外會用原樣、全小寫、全大寫各查一次；這類名稱的其他大小寫混合找不到。這些欄位（主機、帳號、網域）必須是存整個值的 keyword，且沒有會改變大小寫的 normalizer。
- **`jdoe@example.local` 這種帳號**：後綴不是 Windows 網域名稱，所以每個網域裡叫 `jdoe` 的帳號的 Windows 登入都只列為「同名」、不算成那個人（次數是 `lower_bound`；Windows 摘要會寫 `identityConfirmed: false`）。問 `jdoe` 或 `DOMAIN\jdoe` 時，Windows 次數維持精確。
- **來源給了總數卻分不出組**：在來源裡沒有主機或帳號值的登入會被說明（`unattributedLogons`），結果是 `partial`。缺少計數或分組的回答是來源失敗，不會當成零。
- **關閉讀取視圖**：在頁面之後、工具自己的時間內嘗試；叢集沒有回 `succeeded: true` 的關閉會說明，讀取視圖在 `pitKeepAlive` 後自己到期。同一個讀取視圖的各頁必須給出相同的來源總數，否則次數是 `lower_bound`。
- **來源裡有什麼**：`logon_observe` 說明被問的主機在這段時間內有沒有送出任何紀錄（Windows 與 Linux），或大約有多少台主機有 Windows 紀錄。沒有送出日誌的主機看起來就是沒有登入，這不能證明沒有人登入過；回答一律會這樣說。
- 結果不帶 cursor：需要讀超過 `maxRecords` 筆 Linux 紀錄的問題是不完整的，回答會要你縮小時間範圍或指定主機。

<a id="scope"></a>
## 呼叫端範圍

範圍種類 `logsources`：`windows` 與 `linux`。沒有其中一個的呼叫端讀不到那個來源：用預設 `both` 時只讀允許的來源，另一個回報為未嘗試（`partial`）；指名要那個來源則是 `denied`。

範圍種類 `hosts`：主機名稱（glob 樣式）。只限某些主機的呼叫端只能對那些主機問 `logons_by_host`，**不能**問 `logons_by_account`（那個回答會列出無法隱藏的主機）；兩者都回 `denied` / `scope_not_granted`。對這種呼叫端，主機只用完整名稱（不分大小寫）比對，不會當成更長名稱的第一段，而且必須用名稱問、不能用位址；回答因此碰不到範圍沒檢查過的名稱。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`elastic`（`url`、`apiKeyFile`，或 `usernameFile` 加 `passwordFile`、`requestTimeoutMs`、`maxResponseBytes`）、`logon.windows`（`index` 與欄位名稱與值：`timeField`、`eventField`、`event`、`accountField`、`domainField`、`logonTypeField`、`hostField`、`ipField`、`humanTypes`、`networkType`、`systemAccounts`、`excludePrefixes`、`hostTerms`、`accountTerms`）、`logon.linux`（`index`、`timeField`、`hostField`、`ipField`、`messageField`、`accountPhrase`、`regex`、`pageSize`、`maxRecords`、`pitKeepAlive`）、`domainControllers`、`maxWindowDays`、`listShown`、`toolTimeoutMs`，以及共用的 `common` 區塊。

- 帳號欄位與登入類型要對應成 `keyword` 欄位（Winlogbeat 就是這樣）；Linux 的 message 要是 text 欄位。
- `domainControllers` 填網域控制站的主機名稱（第一段）：在這些主機上的列會被標記，因為控制站看到的是網域帳號的登入，不只是自己的。
- `regex` 需要三個擷取群組：方式、帳號與來源位址。只比對每則訊息的前 2000 個字元。
- `toolTimeoutMs` 至少 4 秒：Linux 的讀取會從中留 3 秒給頁面之後的問題（來源裡有什麼、關閉讀取視圖）。時間不夠時讀取會停下來，回答會說明。

<a id="permissions"></a>
## 權限

一把 API key（或一個使用者），對設定的索引有 `read` 與 `view_index_metadata` 索引權限，沒有任何叢集權限。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#elastic-logs)。
