# 架構

[English](../en/architecture.md)

<a id="service"></a>
## HTTP 服務

- `POST /mcp`：MCP Streamable HTTP，無狀態（沒有 session，每個請求各自獨立）。對 `/mcp` 用其他方法回 `405`。
- `GET /healthz`：回 `{"status":"ok", ...}`，附 server 名稱、版本與最後一次成功呼叫來源的時間（`lastSourceSuccessAt`）。不需要 token，也不回傳任何設定。
- 請求內容超過 1 MB 會被拒絕。
- 監聽位址與埠號來自 `common.listen`（預設 `0.0.0.0:8080`）。前面請放做 TLS 的反向代理；不論有沒有代理，服務都會自己驗證 token。

<a id="authentication"></a>
## 認證

- `Authorization: Bearer <token>`，16 到 512 個可列印字元。沒有、格式錯或不認得的 token 回 `401`。
- 設定檔每個呼叫端存的是 `tokenSha256`（十六進位），不存 token 本身。雜湊以固定時間比對。

<a id="authorization"></a>
## 授權

- `tools`：呼叫端可以列出與呼叫的 tool 名稱（`*` 表示全部）。沒有授權的 tool 連列都不列；硬要呼叫會得到 `denied`／`tool_not_granted`。
- `scopes`：依種類列出資料範圍，用 glob 樣式（只有 `*` 一種萬用字元，不分大小寫）。沒列的種類就是沒有權限。各 server 自己說明種類：`inventory-sql` 用 `views`，`prometheus-metrics` 用 `targets`，`vmware-vcenter` 與 `nutanix-prism` 用 `clusters`，`hpe-ilo` 用 `targets`（iLO 名稱），`windows-ad` 用 `ous`（命名的組織單位），`elastic-logs` 用 `logsources`（`windows`、`linux`）與 `hosts`，`kubernetes` 用 `namespaces`（`<cluster>/<namespace>`）與 `clusters`，`rancher` 用 `clusters`（叢集名稱），`linux-host` 與 `windows-host` 用 `hosts`（主機名稱）。
- `common.disabledTools` 可以對所有呼叫端關閉某些 tool。

<a id="limits"></a>
## 上限

| 上限 | 設在哪 | 碰到時 |
|---|---|---|
| tool 時限 | 各 server（`limits.toolTimeoutMs`、`toolTimeoutMs`） | `failed`／`timeout` |
| 來源的單一查詢或請求逾時 | 各 server | `failed`／`timeout` |
| 筆數、序列數、群組數 | 各 server | `partial`，`coverage.truncated.byRows` |
| 回應大小 | `common.maxResponseBytes` | 從尾端刪事實，`partial`，`coverage.truncated.byBytes` |
| 時間窗長度 | 各 server（`maxWindowDays`、`history.maxDays`） | `invalid_param`／`window_too_long`（不會默默縮短） |

同時執行的呼叫數沒有上限；部署者需要的話可以在反向代理設定。

<a id="audit"></a>
## 稽核

每次呼叫寫一行 JSON 到 `common.auditFile`（檔案以權限 `0600` 建立，或用 `-` 表示標準錯誤輸出）：`time`、`requestId`、`caller`、`tool`、`args`（128 字元以內的值與時間窗；更長的文字、清單與物件只記大小，游標只記 `present`）、`status`、`reasonCode`、`count`、`durationMs`、`source`。不寫回應內容。`requestId` 也會出現在結果裡，方便和前端紀錄對照。

<a id="paging"></a>
## 分頁

列表類 tool 會回 `nextCursor`。游標用 `common.cursorKeyFile` 裡的金鑰簽章，綁定呼叫端、tool、查詢內容與有效期限（`common.cursorTtlSeconds`，預設 600 秒）。別的呼叫端的、別的查詢的、過期的或被改過的游標，都回 `invalid_param`（`cursor_mismatch`、`cursor_expired`、`cursor_invalid`）。依序讀取來源的 tool（vCenter 的歷史 tool）會把讀到哪裡與第一頁的時間窗存進游標，下一頁直接從來源接著讀，不會漏掉或重複任何一筆（`schema/cursor.schema.json` 的 `k` 欄位）。這個位置可能指向呼叫端看不到的紀錄，所以 `k` 用由游標金鑰衍生的金鑰加密（HMAC-SHA256 計數器模式，每個游標一個隨機 nonce），並一起受簽章保護。

<a id="python"></a>
## Python 的 server

最合適的用戶端程式庫是 Python 的 server（`vmware-vcenter`，透過 pyVmomi）使用 `shared-py`，也就是 `shared` 的 Python 版本。它提供同樣的 HTTP 服務、認證、授權、稽核紀錄、上限、游標與結果格式：同一個游標或結果，兩邊產生的位元組一樣，兩邊的測試檢查同樣的案例。來源程式庫在工作執行緒裡執行；tool 期限到時會取消等待，來源操作另有自己的 socket 逾時。
