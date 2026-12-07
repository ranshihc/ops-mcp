# Connect MCP clients

[繁體中文](../zh-TW/connect-clients.md)

<a id="general"></a>
## Any MCP client

- Transport: Streamable HTTP. URL: `https://<your-proxy>/<server>/mcp` (or `http://127.0.0.1:8080/mcp` on the same host).
- Header: `Authorization: Bearer <token>`.
- The server is stateless: no session ID is issued, and `GET` and `DELETE` on `/mcp` are not used.

<a id="front-end-logs"></a>
## Front-end logs

Tool results reach the client and the model. Check what your front end stores (chat history, tool-call logs, traces) and for how long; that is outside these servers. The `requestId` in each result matches the server's audit line.

<a id="clients"></a>
## Specific clients

To be written with stage 4: workflow engines with an MCP client node, chat front ends with MCP tool servers, desktop assistants that accept a remote MCP server.
