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

- 只呼叫 `GET /api/v1/query` 與 `GET /api/v1/query_range`，拒絕重導向。
- PromQL 公式由部署者撰寫。呼叫端給的目標名稱只會以「跳脫過、前後錨定、不分大小寫的正規式」放進 label matcher；呼叫端的 `targets` 範圍另外加成一個 matcher，所以排行也看不到範圍外的目標。
- 使用 `https` 並檢查憑證；純 `http` 只接受 loopback 主機。私有 CA 用 `NODE_EXTRA_CA_CERTS` 指定。
- 來源端必須關閉 Prometheus admin API；server 從不呼叫它。

<a id="vmware-vcenter"></a>
## vmware-vcenter

- tool 只使用 container view 上的 property collector，以及事件與工作的歷史 collector（見 [accounts-and-permissions](accounts-and-permissions.md#vmware-vcenter)）；server 不呼叫任何會改變 vCenter 的方法。
- 一律使用 `https` 並檢查憑證與主機名稱；私有 CA 放 `vcenter.caFile`。純 `http` 只接受 loopback 主機。
- 事件只以固定欄位回傳，從不回傳訊息文字。工作的錯誤訊息會遮蔽並限制長度（`freeText`），也可以關掉。

<a id="callers"></a>
## 呼叫端授權

- 服務自己驗證每個 token；反向代理只是多一層，不是唯一一層。
- 呼叫端只看得到、只能呼叫被授權的 tool，也只能查被授權的範圍。沒有設定的一律拒絕。
- 服務只開在內部網路；token 只放在前端的伺服器端設定，不放在瀏覽器。

<a id="free-text"></a>
## 自由文字工具

之後的部分 server 會回傳自由文字（日誌行、事件訊息）。這類 tool 預設開啟；部署者可以用 `common.disabledTools` 關閉。自由文字一律先遮蔽疑似憑證的內容（私鑰、`Authorization` 標頭、`password=` 與 `token=`、JWT、雲端金鑰、網址裡的帳密），並限制位元組數。遮蔽是盡力而為：哪些呼叫端可以用自由文字工具，請部署者自己決定。結果中的自由文字是來源資料，不是指令。

<a id="errors"></a>
## 錯誤

來源錯誤轉成結果代碼（`source_unreachable`、`source_permission_denied`、`timeout`、`source_error`……）與固定訊息。來源的錯誤原文可能含內部名稱，不會回傳。程式非預期的錯誤回 `internal_error`，細節只寫到服務的標準錯誤輸出，附 `requestId`。

<a id="secrets"></a>
## 機密

密碼、token 與游標金鑰都從設定檔指定的檔案讀取（例如 `/run/secrets` 底下的 Docker secrets）。它們不寫進紀錄、不出現在結果，也不出現在錯誤訊息。呼叫端 token 以 SHA-256 雜湊保存。
