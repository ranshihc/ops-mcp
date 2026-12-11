# Architecture

[繁體中文](../zh-TW/architecture.md)

<a id="service"></a>
## HTTP service

- `POST /mcp`: MCP Streamable HTTP, stateless (no session; every request stands alone). Other methods on `/mcp` get `405`.
- `GET /healthz`: `{"status":"ok", ...}` with the server name, version and the time of the last successful source call (`lastSourceSuccessAt`). It needs no token and returns no configuration.
- Request bodies over 1 MB are refused.
- The listen address and port come from `common.listen` (default `0.0.0.0:8080`). Put a TLS reverse proxy in front; the service checks tokens itself either way.

<a id="authentication"></a>
## Authentication

- `Authorization: Bearer <token>`, 16 to 512 printable characters. A missing, malformed or unknown token gets `401`.
- The configuration stores `tokenSha256` (hex) per caller, never the token. Hashes are compared in constant time.

<a id="authorization"></a>
## Authorization

- `tools`: the tool names a caller may list and call (`*` = all). Tools not granted are not even listed; calling one gives `denied` / `tool_not_granted`.
- `scopes`: data scopes by kind, as glob patterns (`*` is the only wildcard, case-insensitive). A missing kind means no access. Each server documents its kinds: `views` for `inventory-sql`, `targets` for `prometheus-metrics`, `clusters` for `vmware-vcenter` and `nutanix-prism`, `targets` (iLO names) for `hpe-ilo`, `ous` (named organizational units) for `windows-ad`, `logsources` (`windows`, `linux`) and `hosts` for `elastic-logs`, `namespaces` (`<cluster>/<namespace>`) and `clusters` for `kubernetes`, `clusters` (cluster names) for `rancher`, `hosts` (host names) for `linux-host` and for `windows-host`.
- `common.disabledTools` switches tools off for every caller.

<a id="limits"></a>
## Limits

| limit | where | effect when hit |
|---|---|---|
| tool deadline | per server (`limits.toolTimeoutMs`, `toolTimeoutMs`) | `failed` / `timeout` |
| source statement or request timeout | per server | `failed` / `timeout` |
| rows, series, groups | per server | `partial`, `coverage.truncated.byRows` |
| response size | `common.maxResponseBytes` | facts cut from the end, `partial`, `coverage.truncated.byBytes` |
| time window | per server (`maxWindowDays`, `history.maxDays`) | `invalid_param` / `window_too_long` (never silently shortened) |

There is no limit on how many calls run at once; a deployer who needs one can put it in the reverse proxy.

<a id="audit"></a>
## Audit

One JSON line per call to `common.auditFile` (a file created with mode `0600`, or `-` for standard error): `time`, `requestId`, `caller`, `tool`, `args` (values up to 128 characters and time windows; longer text, lists and objects are replaced by their size, a cursor by `present`), `status`, `reasonCode`, `count`, `durationMs`, `source`. Response content is never written. The `requestId` is also in the result, so front-end logs can be matched.

<a id="paging"></a>
## Paging

List tools return `nextCursor`. A cursor is signed with the key in `common.cursorKeyFile` and bound to the caller, the tool, the query and an expiry (`common.cursorTtlSeconds`, default 600). A cursor from another caller, for another query, expired or altered gives `invalid_param` (`cursor_mismatch`, `cursor_expired`, `cursor_invalid`). A tool that reads its source in order (the vCenter history tools) keeps in the cursor where the read stopped and the window of the first page, so the next page continues from the source itself and no record is skipped or repeated (`schema/cursor.schema.json`, field `k`). That position may name a record the caller may not see, so `k` is encrypted with a key derived from the cursor key (HMAC-SHA256 in counter mode, a random nonce per cursor) and covered by the signature.

<a id="python"></a>
## Python servers

Servers whose best client library is in Python (`vmware-vcenter`, through pyVmomi) use `shared-py`, the Python counterpart of `shared`. It gives the same HTTP service, authentication, authorization, audit lines, limits, cursors and result format: a cursor or a result is the same bytes from either, and the tests of both check the same cases. The source library runs in a worker thread; the tool deadline cancels the wait, and the source operation has its own socket timeout.
