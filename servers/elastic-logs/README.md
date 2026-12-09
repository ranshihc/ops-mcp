# elastic-logs

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for logs held in Elasticsearch. It answers who logged on where: on which hosts an account logged on successfully in a time window, and which accounts logged on to a host. It reads Windows logon events (Winlogbeat style) and Linux sshd lines. The indices and the field names are settings; the defaults are the Elastic Common Schema and Winlogbeat names.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `logons_by_account` | on which hosts an account logged on successfully, with the count and the latest time per host; Windows logons of a person and network logons are counted apart | `account`, `window`, `source` |
| `logons_by_host` | which accounts logged on to a host, with the count and the latest time per account; also whether the host sent any records in the window at all | `host`, `window`, `source` |

`account` is a sign-in name: `jdoe`, `DOMAIN\jdoe` or `jdoe@example.local`. `window` is `{ "last": "24h" }` or `{ "start": ..., "end": ... }` (ISO 8601 with a zone), at most `maxWindowDays` long. `source` is `windows`, `linux` or `both` (the default).

<a id="read-only"></a>
## What it sends to Elasticsearch

- Four kinds of request and no others: a search of an index (`POST /<index>/_search`), opening a point in time on it (`POST /<index>/_pit`), a search by that point in time (`POST /_search`), and closing it (`DELETE /_pit`). The tests record every request the fake cluster receives and check that nothing else, and no script, is ever sent.
- The indices come from the configuration. The bodies are built from fixed templates; a value a caller gives (an account, a host, a time) is only a value inside a body, never part of a query text or a path, and is checked first (no spaces, wildcards, quotes or path characters).
- A point in time is a consistent read view; it is used so that pages of one question read the same data. It is kept at most `pitKeepAlive` (never more than 5 minutes) between pages, and is closed when the question is done, also when a page failed.
- Every answer is checked before its numbers are used: HTTP 200, the search did not time out, every shard answered, the total is an exact number and the search did not stop early. A page that fails a check is not used as an exact page.
- The server uses HTTPS with certificate and host name checks (a private CA with `NODE_EXTRA_CA_CERTS`); plain `http` is accepted only for a loopback host.

<a id="reading"></a>
## Reading the answer

- **Windows**: one aggregation over the successful-logon event counts the logons of a person (the logon types `humanTypes`, by default console, unlock, remote desktop and cached) and, apart, network logons (`networkType`). System accounts (`systemAccounts`), computer accounts (names ending in `$`) and `excludePrefixes` are left out at the source. The total is the source's own exact count. A list of hosts or accounts that is longer than `hostTerms` or `accountTerms`, or approximate in the source's aggregation, is reported as a cut list: the result is `partial`, and the total stays exact.
- **Linux**: the sshd lines that say `Accepted` are read page by page through a point in time and **every record is parsed by the program** (`regex`). The count is `exact` only when every candidate was read through one read view and every line parsed. Otherwise it is a `lower_bound`, and the answer says why: no read view could be opened (the read then is a scan of the index), a page failed, more candidates than `maxRecords`, the time ran out, a line did not parse.
- **Accounts with a domain**: a Linux line normally names the account without a domain. When you ask for `DOMAIN\jdoe` or `jdoe@example.local`, a line that names no domain, or names it in another notation (a NetBIOS name and a realm have no map here), is the same name only: it is listed as such and **not counted** as that person. A line that names another domain is another account. A plain `jdoe` is narrowed at the source to the lines saying `for jdoe from`; a line that writes it with a domain or realm is then not read, and the answer says so (ask as `DOMAIN\jdoe` to read every accepted line).
- **Case**: host names, account names and domain names are matched without regard to case (`case_insensitive` term and prefix queries, which need Elasticsearch 7.10 or later, as the read view does). Elasticsearch folds ASCII letters only, so an account or domain with other letters (for example an accented capital) is also tried as given, in lower case and in upper case; any other mix of cases of such a name is not found. The fields must be keywords holding the whole value (host, account and domain) and have no normalizer that changes their case.
- **An account as `jdoe@example.local`**: the suffix is not a Windows domain name, so the Windows logons of every domain's account named `jdoe` are listed as same-name logons and not counted (the count is a lower bound; the Windows summary says `identityConfirmed: false`). Asked as `jdoe` or `DOMAIN\jdoe`, Windows counts keep their exact meaning.
- **A count the source gave but could not split**: logons that have no host or account value in the source are said (`unattributedLogons`), and the result is `partial`. An answer without its counts or groups is a failed source, never a zero.
- **Closing the read view**: it is tried after the pages, within the tool's own time; a close the cluster did not confirm (`succeeded: true`) is said, and the view expires by itself after `pitKeepAlive`. Pages of one read view must agree on the source total, or the count is a lower bound.
- **What the source holds**: `logon_observe` says whether the asked host sent any record in the window (Windows and Linux), or from about how many hosts there are Windows records. A host that sends no logs shows no logons; that is not proof that nobody logged on. The answer always says so.
- The result carries no cursor: a question that needs more than `maxRecords` Linux records is incomplete and the answer says to narrow the window or the host.

<a id="scope"></a>
## Caller scope

Scope kind `logsources`: `windows` and `linux`. A caller without one of them does not get that source: a question with the default `both` reads the allowed source and reports the other as not attempted (`partial`); asking for the source itself is `denied`.

Scope kind `hosts`: host names (glob patterns). A caller limited to some hosts may ask `logons_by_host` about those hosts only, and may **not** ask `logons_by_account` (that answer lists hosts it could not hide); both give `denied` / `scope_not_granted`. For such a caller the host is matched by its whole name (in any case) only, never as the first label of a longer name, and it must be asked by name, not by address; an answer then cannot reach a name the scope was not checked against.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `elastic` (`url`, `apiKeyFile` or `usernameFile` with `passwordFile`, `requestTimeoutMs`, `maxResponseBytes`), `logon.windows` (`index` and the field names and values: `timeField`, `eventField`, `event`, `accountField`, `domainField`, `logonTypeField`, `hostField`, `ipField`, `humanTypes`, `networkType`, `systemAccounts`, `excludePrefixes`, `hostTerms`, `accountTerms`), `logon.linux` (`index`, `timeField`, `hostField`, `ipField`, `messageField`, `accountPhrase`, `regex`, `pageSize`, `maxRecords`, `pitKeepAlive`), `domainControllers`, `maxWindowDays`, `listShown`, `toolTimeoutMs`, and the shared `common` block.

- The account fields and the logon type must be mapped as `keyword` fields (as Winlogbeat does); the Linux message must be a text field.
- `domainControllers` names the host names (first label) of domain controllers: a row on one of them is marked, because a controller sees the logons of the domain's accounts, not only its own.
- `regex` needs three capture groups: the method, the account and the source address. Only the text of the first 2000 characters of a message is matched.
- `toolTimeoutMs` is at least 4 seconds: a Linux read keeps 3 seconds of it for the questions after the pages (what the source holds, closing the read view). When time runs short the read stops and the answer says so.

<a id="permissions"></a>
## Permissions

An API key (or a user) with the `read` and `view_index_metadata` index privileges on the configured indices, and no cluster privilege. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#elastic-logs).
