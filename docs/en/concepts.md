# Concepts

[繁體中文](../zh-TW/concepts.md)

<a id="tool"></a>
## Tool

A tool is one question a model may ask, with typed parameters and a fixed meaning, for example `metric_stats` (statistics of one metric for one target over a time window). The model fills in values such as a target name or a window; the program turns them into a source query. A tool never accepts a query language, a command or a file path.

<a id="mcp-server"></a>
## MCP server

An MCP server offers a set of tools to MCP clients (chat front ends, workflow engines, desktop assistants). Each ops-mcp server covers one kind of source, for example `inventory-sql` for an asset inventory in PostgreSQL. A client connects to `/mcp` over HTTP with a bearer token and sees only the tools that token is granted.

<a id="container"></a>
## Container

Each server is shipped as one container image. The image holds the program only; the deployer mounts a configuration file (sources, callers, limits) and secret files (passwords, tokens, the cursor key). The same image runs in any environment.

<a id="caller"></a>
## Caller

A caller is whatever holds a token: a front end, a workflow, a person's client. The configuration lists callers by name with the SHA-256 hash of their token, the tools they may use and the data scopes they may read (for example `targets` patterns or `views`).

<a id="result"></a>
## Result

Every tool returns the same JSON shape described in [result-format](result-format.md). The shape keeps apart what is known, what is not known and why, so that a model does not turn "no data" into "zero".
