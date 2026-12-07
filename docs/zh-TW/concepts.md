# 基本概念

[English](../en/concepts.md)

<a id="tool"></a>
## Tool

一個 tool 是模型可以問的一種問題，有型別固定的參數與固定的意義，例如 `metric_stats`（某個目標在一段時間內某項指標的統計）。模型只填值，例如目標名稱或時間窗；由程式把值組成對來源的查詢。tool 不接受查詢語言、命令或檔案路徑。

<a id="mcp-server"></a>
## MCP server

MCP server 把一組 tool 提供給 MCP client（聊天前端、流程引擎、桌面助理）。每個 ops-mcp server 負責一種來源，例如 `inventory-sql` 負責 PostgreSQL 裡的資產清冊。client 以 HTTP 連到 `/mcp`，帶 bearer token，只看得到這個 token 被授權的 tool。

<a id="container"></a>
## 容器

每個 server 以一個容器映像發布。映像只有程式；部署者掛載設定檔（來源、呼叫端、上限）與機密檔（密碼、token、游標金鑰）。同一個映像可以在任何環境執行。

<a id="caller"></a>
## 呼叫端

持有 token 的就是呼叫端：前端、流程、某人的 client。設定檔依名稱列出呼叫端，附 token 的 SHA-256 雜湊、可用的 tool 與可讀的資料範圍（例如 `targets` 的樣式或 `views`）。

<a id="result"></a>
## 結果

每個 tool 都回傳 [result-format](result-format.md) 描述的同一種 JSON 格式。這個格式把已知的、未知的與未知的原因分開，模型就不會把「沒有資料」講成「零」。
