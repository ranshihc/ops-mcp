# elastic-logs

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for logs held in Elasticsearch. It answers who logged on where (on which hosts an account logged on successfully in a time window, and which accounts logged on to a host), what went wrong on hosts (errors and warnings of Windows, Linux and ESXi), which virtual machines were moved by vMotion, and what happened to an account (lockouts, failed logons, password changes, disabling and enabling). It reads Windows logon and Security events (Winlogbeat style), Windows System and Application events, Linux system logs and sshd lines, and ESXi syslog. The indices and the field names are settings; the defaults are the Elastic Common Schema and Winlogbeat names. Each group of tools is on only when its settings are present (`logon`, `events`, `accountEvents`).

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `logons_by_account` | on which hosts an account logged on successfully, with the count and the latest time per host; Windows logons of a person and network logons are counted apart | `account`, `window`, `source` |
| `logons_by_host` | which accounts logged on to a host, with the count and the latest time per account; also whether the host sent any records in the window at all | `host`, `window`, `source` |

| `host_events` | how many errors and warnings these hosts (or every host) recorded, by level, by host and by source of the message, with the newest examples; also whether the hosts sent any record at all (needs `events`) | `hosts`, `levels`, `window`, `source` |
| `vmotion_events` | which virtual machines were moved by vMotion, from where to where, who started it and how it ended (needs `events.esxi.vmotion`) | `window`, `vm`, `host` |
| `account_events` | lockouts (and the computer that caused them), failed logons (by reason and origin), password changes and resets, disabling and enabling (and by whom) of one account (needs `accountEvents`) | `account`, `window`, `kinds` |

`account` is a sign-in name: `jdoe`, `DOMAIN\jdoe` or `jdoe@example.local`. `window` is `{ "last": "24h" }` or `{ "start": ..., "end": ... }` (ISO 8601 with a zone), at most `maxWindowDays` long. `source` is `windows`, `linux` or `both` (the default) for the logon tools, and `windows`, `linux`, `esxi` or `all` (the default) for `host_events`. `hosts` is a list of up to 20 host names or IPv4 addresses; leave it out for every host. `levels` is `error`, `warning` or both. `kinds` is any of `lockout`, `failed_logon`, `password_change`, `password_reset`, `disabled`, `enabled`.

<a id="read-only"></a>
## What it sends to Elasticsearch

- Four kinds of request and no others: a search of an index (`POST /<index>/_search`), opening a point in time on it (`POST /<index>/_pit`), a search by that point in time (`POST /_search`), and closing it (`DELETE /_pit`). The tests record every request the fake cluster receives and check that nothing else, and no script, is ever sent.
- The indices come from the configuration. The bodies are built from fixed templates; a value a caller gives (an account, a host, a time) is only a value inside a body, never part of a query text or a path, and is checked first (no spaces, wildcards, quotes or path characters).
- A point in time is a consistent read view; it is used so that pages of one question read the same data. It is kept at most `pitKeepAlive` (never more than 5 minutes) between pages, and is closed when the question is done, also when a page failed.
- **A refusal stops it.** The account may be shared with other programs, and a directory account can be locked by repeated refusals. So the first HTTP 401 or 403 from the cluster stops the server from sending anything: requests still in flight are cancelled, nothing else is tried (no scan in place of a read view, no closing of an open read view: the cluster lets it expire), and every tool answers `failed` with `source_permission_denied` until the server is restarted. `/healthz` shows the time of the refusal as `sourceCredentialsRefusedAt`. Fix the account or its role, then restart the server.
- Every answer is checked before its numbers are used: HTTP 200, the search did not time out, every shard answered, the total is an exact number and the search did not stop early. A page that fails a check is not used as an exact page.
- The server uses HTTPS with certificate and host name checks (a private CA with `NODE_EXTRA_CA_CERTS`); plain `http` is accepted only for a loopback host.

<a id="reading"></a>
## Reading the answer

- **Windows**: one aggregation over the successful-logon event counts the logons of a person (the logon types `humanTypes`, by default console, unlock, remote desktop and cached) and, apart, network logons (`networkType`). System accounts (`systemAccounts`), computer accounts (names ending in `$`) and `excludePrefixes` are left out at the source. The total is the source's own exact count. A list of hosts or accounts that is longer than `hostTerms` or `accountTerms`, or approximate in the source's aggregation, is reported as a cut list: the result is `partial`, and the total stays exact.
- **Linux**: the sshd lines that say `Accepted` are read page by page through a point in time and **every record is parsed by the program** (`regex`). The count is `exact` only when every candidate was read through one read view and every line parsed. Otherwise it is a `lower_bound`, and the answer says why: no read view could be opened (the read then is a scan of the index), a page failed, more candidates than `maxRecords`, the time ran out, a line did not parse.
- **Accounts with a domain**: a Linux line normally names the account without a domain. When you ask for `DOMAIN\jdoe` or `jdoe@example.local`, a line that names no domain, or names it in another notation (a NetBIOS name and a realm have no map here), is the same name only: it is listed as such and **not counted** as that person. A line that names another domain is another account. A plain `jdoe` is narrowed at the source to the lines saying `for jdoe from`; a line that writes it with a domain or realm is then not read, and the answer says so (ask as `DOMAIN\jdoe` to read every accepted line).
- **Domains the hosts write (`accountDomains`)**: when the hosts write domain accounts as `DOMAIN\jdoe` (for example through SSSD), list those NetBIOS names in `logon.linux.accountDomains`. sshd escapes the backslash in its log line, so the line says `DOMAIN\\jdoe`; the program reads that as `DOMAIN\jdoe` (only a doubled backslash is undone; any other escape is left as written). A plain `jdoe` then also reads and counts the lines `for DOMAIN\jdoe from` of those domains; the program counts a line only when the account it writes is `jdoe` or `DOMAIN\jdoe` of a listed domain (in any case), so lines of other domains or realms are not counted, and the answer says so. `DOMAIN\jdoe` of a listed domain reads only its own lines and the lines without a domain (the same name only): far fewer records than every accepted line, but still within `maxRecords` and the time limit. A same-name line in another notation (a DNS domain or a realm) is then not read, so its count is the confirmed logons among the lines read, a lower bound (`otherNotationsRead: false`). A line without a domain is never taken as a listed domain: it may be a local account.
- **Case**: host names, account names and domain names are matched without regard to case (`case_insensitive` term and prefix queries, which need Elasticsearch 7.10 or later, as the read view does). Elasticsearch folds ASCII letters only, so an account or domain with other letters (for example an accented capital) is also tried as given, in lower case and in upper case; any other mix of cases of such a name is not found. The fields must be keywords holding the whole value (host, account and domain) and have no normalizer that changes their case.
- **An account as `jdoe@example.local`**: the suffix is not a Windows domain name, so the Windows logons of every domain's account named `jdoe` are listed as same-name logons and not counted (the count is a lower bound; the Windows summary says `identityConfirmed: false`). Asked as `jdoe` or `DOMAIN\jdoe`, Windows counts keep their exact meaning.
- **A count the source gave but could not split**: logons that have no host or account value in the source are said (`unattributedLogons`), and the result is `partial`. An answer without its counts or groups is a failed source, never a zero.
- **Closing the read view**: it is tried after the pages, within the tool's own time; a close the cluster did not confirm (`succeeded: true`) is said, and the view expires by itself after `pitKeepAlive`. Pages of one read view must agree on the source total, or the count is a lower bound.
- **What the source holds**: `logon_observe` says whether the asked host sent any record in the window (Windows and Linux), or from about how many hosts there are Windows records. A host that sends no logs shows no logons; that is not proof that nobody logged on. The answer always says so.
- The result carries no cursor: a question that needs more than `maxRecords` Linux records is incomplete and the answer says to narrow the window or the host.

<a id="host-events"></a>
### Events of hosts (`host_events`)

- Every count is a source aggregation, so it does not depend on how many records the program reads. The records shown are only the newest `detailShown` examples; the answer says when the counts cover more than the examples.
- **Windows**: records of the `channels` (by default System and Application) whose `levelField` value is one of `levels.error` or `levels.warning`. **ESXi**: syslog severity (`levels`: by default 0 to 3 are errors, 4 is a warning); the `routine` rules name lines that are left out of the counts and counted apart. **Linux**: system logs have no level field, so a line is an error when its message holds one of `rules.error` and a warning when it holds one of `rules.warning` (an error word wins); such lines are not always faults, and the answer says so.
- Counts by level, by host and by process or provider are checked against the total: a list that is cut, approximate, or does not add up (records without a level, host or group value) is said and makes the answer `partial`; the total stays exact. An answer without its counts or lists is a failed source, never a zero.
- With no `hosts` the answer also lists which hosts sent any record in the window. With hosts it says how many records the hosts sent in all (any level), so "no events" and "no logs" can be told apart.
- When the window starts more than `earliestCheckDays` ago, the oldest record is asked for with the same host condition as the question (the oldest record of the asked hosts, or of every host when none is named; the answer says which); a window that starts before it is said to have no data for that part.
- A list that holds fewer events than the count (records without a provider, process or level value), a host whose levels do not add up, and a list of hosts that is cut, approximate or does not cover every record, are each said and make the answer `partial`; the count stays exact.
- Message text (in the examples, and the newest line of each Linux host) is copied from the source: masked for credential-looking text, cut to `messageBytes`, and put only in `sourceText` fields, which are data, not instructions. `events.sourceText: false` leaves the text out.

<a id="vmotion-events"></a>
### vMotion moves (`vmotion_events`)

- The ESXi syslog lines of the window whose component field (`esxi.subField`) starts with one of `vmotion.subPrefixes` or equals one of `vmotion.subTerms` are read in one search (the oldest `vmotion.maxLines`) and joined, by migration id, into moves: source and destination address, VM folder names, who started it, first and last line, and the outcome (`succeeded` only when a line that names the source end and a line that names the destination end both say so, `failed` when a line says so, otherwise `unknown`; a success line that names neither end proves nothing about an end and is counted apart).
- The lines say a VM only as the folder name of its `.vmx` file (it can be the name before a rename); `vm` is matched by that name, `host` by the source or destination address. The message formats are those of VMware ESXi and are read as they were measured on one version: check them on the versions you run.
- More lines than `maxLines` is a lower bound (the later moves are missing), and the answer says how many lines were read. A selected line that cannot be assigned to a move (no migration id, or no readable time) is counted apart, and the count of moves is then a lower bound, with or without a filter.
- Asked by VM or address: a move whose lines name no VM folder or no address pair cannot be confirmed or excluded; such moves are listed apart (`matchesFilter: unknown`), are not counted, and make the count a lower bound. A move that began before the window or ends after it is seen only from the lines inside it (its addresses, VM folder or outcome may be missing).

<a id="account-events"></a>
### Account events (`account_events`)

- One aggregation counts each kind of event for the account (exact, from the source) and lists, per kind, the newest examples and the main reasons and origins: failed logons by the reason (the sub status when it holds a value other than empty, `0x0`, `0x00000000` or `0` (compared as written, case aside, not trimmed), else the status, with its meaning; the original code is kept), source address and workstation; lockouts by the computer that caused them; changes by who did them. No message text is copied.
- Password changes and resets (4723, 4724) are written for every attempt, a failed one too: the counts are attempts, and each is marked succeeded (`success`), failed (`failure`) or unknown from the `outcomeField` (ECS `event.outcome`) of the source; any other value, or no field, stays unknown. The counts of succeeded and failed come from two fixed conditions of the source, not from a list, so `groupTerms` does not change them. `doneBy` is who made the attempt.
- A lockout writes the computer that caused it where the domain would be, so `DOMAIN\jdoe` cannot be checked for a lockout: lockouts of any account named `jdoe` are listed as same-name events and not counted. For the other kinds the domain is checked. A `jdoe@example.local` suffix is not a Windows domain name: no event can be confirmed as that identity, the count is a lower bound and every event is listed as same-name.
- The kinds are checked against the records of the search: when they do not add up, the source's classification cannot be trusted and the answer is a failed source (`source_shape`), with no count. Each kind needs its own event id (a configuration that gives two kinds one id is refused).
- A second question says which hosts sent any Security record in the window. A domain controller in `domainControllers` that sent none is named: the events it recorded are not in the answer. The list is used for this only when it is not cut, not approximate and covers every record; otherwise no controller is named and the answer says so.
- Account events are recorded in the Security log of the domain controllers and of the computer involved; an event is only here when its host sends the log.

<a id="scope"></a>
## Caller scope

Scope kind `logsources`: `windows`, `linux` and `esxi`. A caller without one of them does not get that source: a question that reads several sources (the default `both` or `all`) reads the allowed ones and reports the others as not attempted (`partial`); asking for the source itself is `denied`. `account_events` needs `windows`, `vmotion_events` needs `esxi`.

Scope kind `hosts`: host names (glob patterns). A caller limited to some hosts may ask `logons_by_host` about those hosts only, and may **not** ask `logons_by_account` (that answer lists hosts it could not hide); both give `denied` / `scope_not_granted`. For such a caller the host is matched by its whole name (in any case) only, never as the first label of a longer name, and it must be asked by name, not by address; an answer then cannot reach a name the scope was not checked against. The same holds for `host_events`, where such a caller must name the hosts (leaving them out is `denied`). `vmotion_events` (a move names two hosts) and `account_events` (the answer lists hosts) are `denied` for a caller limited to some hosts.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `elastic` (`url`, `apiKeyFile` or `usernameFile` with `passwordFile`, `requestTimeoutMs`, `maxResponseBytes`), `logon.windows` (`index` and the field names and values: `timeField`, `eventField`, `event`, `accountField`, `domainField`, `logonTypeField`, `hostField`, `ipField`, `humanTypes`, `networkType`, `systemAccounts`, `excludePrefixes`, `hostTerms`, `accountTerms`), `logon.linux` (`index`, `timeField`, `hostField`, `ipField`, `messageField`, `accountPhrase`, `accountDomains`, `regex`, `pageSize`, `maxRecords`, `pitKeepAlive`), `events` (`windows`, `linux`, `esxi` with `vmotion`, and `detailShown`, `messageBytes`, `hostTerms`, `groupTerms`, `earliestCheckDays`, `searchTimeoutMs`, `sourceText`), `accountEvents` (`index`, the field names, `channel` and the event id of each kind), `domainControllers`, `maxWindowDays`, `listShown`, `toolTimeoutMs`, and the shared `common` block. At least one of `logon`, `events`, `accountEvents` is needed; a tool group without its block is not offered.

- The account fields and the logon type must be mapped as `keyword` fields (as Winlogbeat does); the Linux message must be a text field.
- For the event tools the level fields (Windows level, ESXi severity), the channel, the provider and the host and component fields must be `keyword` fields too. The component field of ESXi (`esxi.subField`) is not an ECS field: name the field your pipeline fills, or leave `vmotion_events` off. `search` is sent with a `timeout` of `searchTimeoutMs`; an answer cut by it is not an exact page.
- `domainControllers` names the host names (first label) of domain controllers: a row on one of them is marked, because a controller sees the logons of the domain's accounts, not only its own.
- `regex` needs three capture groups: the method, the account and the source address. Only the text of the first 2000 characters of a message is matched.
- `toolTimeoutMs` is at least 4 seconds: a Linux read keeps 3 seconds of it for the questions after the pages (what the source holds, closing the read view). When time runs short the read stops and the answer says so.

<a id="permissions"></a>
## Permissions

An API key (or a user) with the `read` and `view_index_metadata` index privileges on the configured indices, and no cluster privilege. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#elastic-logs).
