# windows-host

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for Windows hosts, over WinRM into a JEA endpoint. It answers what a host reports now about its uptime and load, Windows services, volume use, installed updates and the System and Application event logs. Callers and models name a host by the key of the configuration, never by address.

<a id="tools"></a>
## Tools

Every tool takes `hosts` (a list of registered host names) or `group` (a registered group), and `cursor`. A call reads its hosts at the same time; one host failing does not hide the others.

| tool | answers | main parameters |
|---|---|---|
| `uptime` | how long each host has been up and since when, the processor load now, memory, OS version, whether a restart is pending, and the host clock against ours | `hosts`, `group`, `cursor` |
| `services` | Windows services in a state (`problem` by default: set to start automatically but not running), with start mode and exit code, and the count of every state | `hosts`, `group`, `state`, `name`, `cursor` |
| `disk_usage` | local volumes: size, used and free bytes, percent used, fullest first | `hosts`, `group`, `min_used_percent`, `cursor` |
| `installed_updates` | whether up to 20 named updates (KB ids) are installed and when, or the updates installed in the last N days | `hosts`, `group`, `kbs`, `since_days`, `cursor` |
| `event_log_summary` | System or Application events in a window at a level and worse: counts by level, source and event id, and the newest messages (a free-text tool, on by default) | `hosts`, `group`, `log`, `window`, `level`, `provider`, `cursor` |

<a id="read-only"></a>
## What it sends to a host

- One thing only: it opens a PowerShell remoting session to the JEA endpoint named in the configuration (default `opsmcp.readonly`) and runs one of five fixed functions with parameters of fixed forms. The client module (`src/ops_mcp_windows_host/client.py`) is the only code that talks to a host; it builds the call from a fixed table and uses nothing of the library but a runspace pool with the endpoint name and one command with its parameters: no script text, no free command line. Tests read its source and record every call against a fake that would run anything it is sent: only the fixed forms ever arrive. Another test uses the real library to show that the endpoint name reaches the first request on the wire (the library silently ignores a misplaced setting, so this is checked, not assumed).
- Always HTTPS, with the certificate checked (a private CA is given as `winrm.caFile`); there is no setting to switch either off. Only registered hosts are ever connected to; an unregistered name or one outside the caller's scope is refused alike and never contacted.
- What can run on the host is decided there, not here: the JEA endpoint (`remote/OpsMcpRead.psrc` and the session file made by `remote/Register-OpsMcpEndpoint.ps1`) shows exactly five functions and nothing else, in `NoLanguage` mode, for the members of one group, as a virtual account that is not an administrator. Every function parameter is validated (a set, a pattern or a range): the Security log cannot be asked for, and a service name is a wildcard pattern and nothing else. The tests check these files against the client table, and, on Windows, run the functions for real.
- A redirect from a host is never followed (the answer is `source_redirect`): the library hands every request to Requests, which follows redirects by default, so the client puts a guard on the connection adapters of the session (below the authentication round trips, which call the adapter directly) that refuses a redirect before its body is read. The time one host may take (`connectTimeoutMs` for the connection, `commandTimeoutMs` for the operation, both inside the time of the call) is one deadline for every request, retry and poll of the library, each cut to the time left; at the deadline the answer is `timeout`, and an answer that comes back after the deadline is not taken. The body of an answer is read by the guard itself, piece by piece, each read inside the time left (a host that keeps sending slowly cannot go past the deadline). Each read of a host runs in a thread of its own and the caller waits for it only until the deadline (plus a quarter of a second): a blocking call of the library cannot be cut from outside, so what it still does after that is refused at its next request, and the place of the host in the reading of the others is free at once. When the caller stops waiting, the connections of that host are cut (shutdown and close of the socket, which ends a wait on them with an error at once; closing the session alone only clears its pool and leaves a request in flight going), so the thread ends and gives its place back. A connection is known to the guard from the moment its socket exists, so one that is still being made (the TLS handshake is on) is cut too, and a connection that is made after the cut, or after the time of the host, is cut when it is made and never used. The body of a 401 is not read by the guard: the authentication of the library takes the certificate for the channel binding from the connection before it reads that body. The threads that are still ending are counted (a new read is refused while too many are); the remote session is ended in that thread for a short fixed time, and at the end of that time the connections are cut and the session is closed even if the runspace does not close. The service never uses a proxy: the library takes the proxy variables of the process environment into the session, and the guard turns that off (a session of the guard ignores the environment and has no proxies, and the adapters are called without proxies), because a connection through a proxy would be made by a pool the guard does not know and could not cut.
- A WinRM password is read from its file for every connection, so a changed password is used without a restart. Kerberos works through the environment of the process: the service sets `KRB5_CLIENT_KTNAME` (the keytab, when there is one) and `KRB5CCNAME` (an in-memory ticket cache) itself, replacing what the container environment had, and refuses a second keytab or cache in the same process. A ticket already obtained is used until it expires, so a changed keytab or password is used for the next ticket, or at once after a restart (how the libraries behave here is read back at acceptance on a real realm).

<a id="host-side"></a>
## What is set up on a host

One endpoint, one group and one account. The details and the reasons are in [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#windows-host).

- A WinRM listener over HTTPS (port 5986 by default) with a certificate that names the address this service uses.
- The endpoint, registered once by a local administrator with `remote/Register-OpsMcpEndpoint.ps1 -ReaderGroup <group>` (it asks before it changes anything, supports `-WhatIf`, and restarts the WinRM service unless `-NoServiceRestart` is given). It prints the checksum of the role file; record it and compare after every change.
- The account of this service (a domain account, or a local account with NTLM) as a member of that group, and nothing else: it needs no administrator or remote management group.

<a id="projection"></a>
## What leaves, and what does not

Only fixed fields are returned: each function prints a few fields and the server copies only those. Never returned: addresses, ports, account names, process lists, registry values, file names, event data beyond the message. Event messages are free text: they are masked for credential-looking values, cut to `messageBytes` and placed only in `sourceText`, which the result marks as data, not instructions. `sourceText: false` leaves them out and keeps the counts. Masking is best effort, not a guarantee: the deployer decides which callers get `event_log_summary`.

<a id="completeness"></a>
## Reading the answers

- Each host has its own row (`status` `ok` or `failed` with a reason code); the result is `partial` when any host failed or was not read. `source_auth_rejected`, `source_tls_failed`, `source_unreachable`, `timeout`, `source_permission_denied` and `source_schema_mismatch` (the endpoint on the host is another version, or refuses a form) tell the cases apart.
- At most `maxBatchTargets` hosts are read per call; `nextCursor` continues the same question with the same arguments. Time is kept back for the answer: a host that is too slow costs its own row, not the whole answer. When the rows of a call do not fit the response size limit, the hosts that fit are delivered and `nextCursor` reads the rest; a host row that alone is too large is delivered with its lists shortened and says so (`detailCut`), so a group is never cut off from its continuation.
- `services`: a matching service that could not be read is counted in `unreadableRows` and makes the answer `partial`. The counts cover every service the host reports. `problem` is a service that is set to start automatically and is not running; some of those stop by design (a delayed start that has not run yet, a service that ends itself), so read the exit code and the start mode, not only the list. At most `maxRows` services are listed per host and the answer says how many were left out.
- `disk_usage`: local volumes only; a volume without a drive letter or a folder (recovery partitions) is counted, not listed. A mounted volume that reports no size is counted in `volumesWithoutSizeData` and makes the answer `partial`; when the host sent only part of its list (`sourceListCut`), `volumesMatching` is a lower bound.
- `installed_updates`: the list Windows keeps of installed updates (`Win32_QuickFixEngineering`) only. It does not say whether an update is missing, and it does not list every kind of update; an absent id is "not in that list", not proof of "not installed". When the host sent only part of its list or a row could not be read, an absent id is unknown (`installed: null`); an update without an install date cannot be placed in a period, so the recent list says so (`updatesMatchingIsLowerBound`).
- `event_log_summary`: the newest `eventsMaxEvents` events of the window are read per host; at that limit the counts are a lower bound and the answer says so (judged on what the host sent, before the window is applied here). The host takes whole seconds, so it is asked for the window widened outward to whole seconds and every event is checked here against the exact window, at the precision the host gives (100 ns). The message slots go to events inside the exact window; a message the host could not read is shown as `message` null (`messageUnavailable`), not as an empty text, and the answer is `partial`. A `nextCursor` keeps the window of the first call. An event log keeps only what its size allows, so an empty answer for an older window says nothing about what happened; a source (`provider`) that does not exist on the host is reported as such, not as zero events.

<a id="scope"></a>
## Caller scope

One kind, `hosts`: glob patterns on the host name (for example `win-app-*`). Groups are named lists in the configuration; a caller sees a group only with the hosts it may read. A caller with no matching grant gets `denied`, before any connection.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `winrm` (`username`, `auth` `ntlm` or `kerberos`, `passwordFile`, `keytabFile`, `caFile`, `endpoint`, `connectTimeoutMs`, `commandTimeoutMs`), `hosts` (`address`, `port`, `description`), `groups`, `maxBatchTargets`, `concurrency`, `maxRows`, `eventsMaxDays`, `eventsMaxEvents`, `eventsSamples`, `sourceText`, `messageBytes`, `toolTimeoutMs`, and the shared `common` block.

- NTLM needs `passwordFile`; Kerberos needs `passwordFile` or `keytabFile`, not both, and host `address` values that are DNS names (a Kerberos ticket names the host). The container needs the `krb5.conf` of the realm and, for a keytab, the keytab file: both are mounted by the deployer and are not part of the image. See [deploy-docker](../../docs/en/deploy-docker.md).

<a id="permissions"></a>
## Permissions

A dedicated account that can only reach the JEA endpoint. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#windows-host).
