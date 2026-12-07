# 接 MCP client

[English](../en/connect-clients.md)

<a id="general"></a>
## 任何 MCP client

- 傳輸：Streamable HTTP。網址：`https://<your-proxy>/<server>/mcp`（同一台主機上則是 `http://127.0.0.1:8080/mcp`）。
- 標頭：`Authorization: Bearer <token>`。
- server 是無狀態的：不發 session ID，也不使用 `/mcp` 的 `GET` 與 `DELETE`。

<a id="front-end-logs"></a>
## 前端的紀錄

tool 的結果會送到 client 與模型。請確認你的前端會存什麼（對話紀錄、tool 呼叫紀錄、追蹤資料）、存多久；這不在這些 server 的範圍內。每個結果裡的 `requestId` 可以對到 server 的稽核紀錄。

<a id="clients"></a>
## 個別 client

階段 4 再補：有 MCP client 節點的流程引擎、可接 MCP tool server 的聊天前端、可接遠端 MCP server 的桌面助理。
