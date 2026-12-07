# Security

[繁體中文說明在下方](#zh-tw)

## Reporting a problem

Use GitHub's private vulnerability reporting for this repository (Security tab, "Report a vulnerability"). Do not put details of a problem in a public issue. Contact is only through the GitHub account `ranshihc`.

## What the servers do with data

- **No telemetry.** The servers send nothing anywhere except the queries to the sources they are configured for.
- **Audit records stay on the deployer's host.** Each tool call writes one line: request ID, time, caller name (never the token), tool, a summary of the arguments (values up to 128 characters and time windows; longer text, lists and objects only by size), source, duration, status, count and refusal reason. Response content is not recorded. Where the audit file is kept and for how long is the deployer's choice.
- **Responses go to the caller.** A response is handed to the MCP client and the model behind it; how they store it is decided by the deployer's front end, not by these servers.
- **Secrets live in files.** Source passwords, tokens and the cursor key are read from files (for example Docker secrets); the configuration only names those files. Caller tokens are stored as SHA-256 hashes.

## Read-only design

Read-only access is guaranteed first by the source accounts (read rights only), second by the servers having no write path (fixed operations, typed values), and is proven by tests with an over-privileged test account. See [docs/en/security-model.md](docs/en/security-model.md).

<a id="zh-tw"></a>
## 繁體中文

**回報問題**：請使用本 repo 的 GitHub 私下回報弱點功能（Security 分頁的「Report a vulnerability」），不要在公開 issue 寫問題細節。聯絡方式只有 GitHub 帳號 `ranshihc`。

**server 怎麼處理資料**：

- **不送遙測**：除了對設定好的來源發查詢，server 不對外傳送任何資料。
- **稽核紀錄留在部署者的主機**：每次呼叫寫一行，內容是請求 ID、時間、呼叫端名稱（不記 token）、tool、參數摘要（128 字元以內的值與時間窗；更長的文字、清單與物件只記大小）、來源、耗時、狀態、筆數與拒絕原因；不記回應內容。稽核檔放哪、留多久由部署者決定。
- **回應交給呼叫端**：回應會交給 MCP client 與背後的模型，之後怎麼保存由部署者的前端設定決定，不由這些 server 決定。
- **機密只放在檔案**：來源密碼、token 與游標金鑰都從檔案讀取（例如 Docker secrets），設定檔只寫檔案位置。呼叫端 token 以 SHA-256 雜湊保存。

**唯讀設計**：首先由來源帳號保證（只有讀取權限），其次是 server 沒有寫入路徑（固定操作、有型別的值），並以權限過大的測試帳號做測試證明。見 [docs/zh-TW/security-model.md](docs/zh-TW/security-model.md)。
