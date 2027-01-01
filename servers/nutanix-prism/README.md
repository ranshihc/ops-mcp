# nutanix-prism

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for Nutanix clusters, through the Prism Element v2 REST API. It answers what the clusters see now (hosts, VMs, cluster totals) and the alerts and tasks Prism still keeps. Callers and models give names and a window, never a query.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `cluster_summary` | name, description, AOS version, node count, hosts by state (maintenance, degraded) and VMs by power state, per cluster | `cluster`, `cursor` |
| `host_state` | state, maintenance mode, degraded, hypervisor and Acropolis connection state, hypervisor, CVM and IPMI addresses and VM count of one host or of all | `host`, `cluster`, `cursor` |
| `vm_state` | power state, host, vCPUs and memory of one VM, or the VMs running on one host | `vm`, `host`, `cluster`, `cursor` |
| `alerts` | alerts created in a window, counted by severity and host, newest first | `window`, `cluster`, `host`, `severity`, `resolved`, `limit`, `cursor` |
| `recent_tasks` | tasks created in a window, newest first: operation, status, times, VMs and hosts, message | `window`, `cluster`, `vm`, `operation`, `status`, `limit` |

<a id="element-only"></a>
## Prism Element only

- Each cluster in the configuration is one Prism Element endpoint, registered with the cluster UUID it reports (`clusterUuid`). Results name the API `prism-element-v2`.
- Every tool reads `GET /cluster` first and checks the UUID before it reads anything else: an endpoint that answers for another cluster (for example a Prism Central registered by mistake) fails with `source_identity`, so rows without a `cluster_uuid` are known to come from the registered cluster. In every list, a row whose `cluster_uuid` names another cluster is still left out, and the result is `partial`.
- Prism Central (v4 API) is not supported yet.

<a id="lists"></a>
## Complete lists

- Lists are read page by page (hosts and alerts by `page` and `count`, VMs by `offset` and `length`, at most 100 a page) until the total Prism reports (`grand_total_entities`) is reached. A VM page shorter than asked while the total says more does not end the list: the next page starts at the rows actually received.
- A count is exact only when its list is proven complete. A total that is missing on any page or changes between pages, more rows than the total, a page that repeats rows already read, rows without an id or a page that cannot be read make the result `partial` with the count as a lower bound, and the result names the reason. When the first page of a new read fails, the cluster fails.
- A field a question depends on that Prism returns in a form this server cannot read (an object or a number where a name, a host UUID or a state is expected, `"true"` as text instead of `true`) is never taken as "absent" or "no". It is a gap: the result is `partial`, the count a lower bound, and the note says what could not be read.
  - `host_state` and `vm_state` lookups: a row whose name, UUID or address cannot be read and that matches nothing else may be the asset asked for, so a lookup that finds nothing is not `not_found`. For `vm_state` with `host`, a VM that is powered on (or whose power state cannot be read) and whose host cannot be read may be on that host: it is not listed and the count is a lower bound; a VM that is powered off with no host is a known "not on that host".
  - A host or VM that is found but has a state, flag or number in an unreadable form is delivered with its other fields; the field shows `null` and is named in `unreadableFields`, and the result is `partial`.
  - `alerts` with `resolved`: only a true `true` or `false` counts. An alert whose `resolved` is anything else is not counted as resolved or as unresolved, the count is a lower bound (also across parts), and the note says how many. Without the filter such an alert is listed, and its `resolved` shows `null`.
  - Maintenance, one rule in `cluster_summary` and `host_state`: a host is in maintenance when Prism's `host_in_maintenance_mode` is `true` or its `hypervisor_state` names maintenance (entering or entered), and not in maintenance when the flag is `false`. Prism leaves the flag `null` on hosts that were never put in maintenance (seen on AOS 6.5), so a `null` or missing flag with the AHV hypervisor in its normal state (`kAcropolisNormal`) is also not in maintenance. Otherwise the maintenance state is unknown (`maintenanceMode: null`); so is a `degraded` flag that is not `true`/`false`.
  - `cluster_summary`: a host whose maintenance or degraded state is unknown makes the cluster's `inMaintenance` and `degraded` lower bounds (`complete: false`). `host_state`: hosts listed with an unknown maintenance or degraded state make the answer partial.
  - These gaps travel in the cursor: a part that lists a host, VM, alert or cluster summary with a field that cannot be read is remembered, so a later part of the same read (and the last one) stays `partial` and says that an earlier part listed such rows, instead of ending as a clean `full`.
- `recent_tasks` with `operation`: the whole type, case-insensitive. Prism writes some operation types with and without a leading `k`, even in one cluster (`VmMigrate` and `kVmMigrate`), so either form, in any case, finds both. Whether a `k` is that prefix is read from Prism's name (a `k` before a capital, or a name that begins with a capital); a lower-case name is never cut or extended. The facts show the type as Prism wrote it. The subtasks of load-balancer tasks are read for `kLazanLBStart` and `LazanLBStart`, in any case.
- Several clusters are read in parallel. A failing cluster is named in `coverage.targets`; the others still answer.

<a id="parts"></a>
## Reading in parts

- A list stopped by `prism.maxPages`, by the call's deadline or by a failed later page is not lost: the answer carries `nextCursor`. Calling the same tool again with the same arguments and `cursor` set to it reads on from where each list stopped (a page that fails twice in a row is not offered again).
- A part starts at most 8 clusters; the others are counted in `notAttempted` and read by the next parts. A configuration holds at most 200 clusters, so every cursor fits the 4096-character limit of the `cursor` argument.
- `host_state` without `host` and `vm_state` with `host` only list every row they read: rows that do not fit `maxRows` or the response limit are not dropped, the next part starts right after the last row listed. Rows are listed per cluster in Prism's order. `vm_state` with `host` first finds the host, reading the host lists in parts if need be, and only then reads the VMs of its cluster.
- The cursor carries, encrypted and signed, where each list stopped (with a short hash of the last row read), the window of the first part and what was counted so far. Counts and `cluster_summary` totals in a later part cover every part so far; the rows listed in a part are those read in that part.
- Prism gives no snapshot, so rows can be added or removed between parts. A later part does not trust the row number alone: it looks for the last row read where it was (an offset list first at its own offset, then half a page around it, page by page as Prism gives them) and goes on after it, so rows that moved by an addition or a removal are neither skipped nor read twice; if that row is gone, the read stops and says so. Rows that change places can still be missed or read again, so a list read in more than one part is never `full` or exact, even when its total did not change, and it counts only what one part can prove: rows within one part are told apart by their id, so its total is the most rows found in one part (per cluster), a lower bound: not the number of rows delivered over all parts, and a row can change state in between. A count per value (a host state, a power state, an alert severity) is the most rows found in one part for that value, its own observed minimum; these can add up to more than the total. The answer says which clusters were read in parts. A cursor works only for the same caller, tool and arguments, and expires after `common.cursorTtlSeconds`.
- `recent_tasks` cannot be read in parts: Prism gives the task list in one request.

<a id="history"></a>
## Alerts and tasks

- The window is `[start, end)` by creation time. Prism treats the end of its own range as inclusive, so the tool filters again.
- Severities: `critical`, `warning`, `info`, `audit` (Prism's `kCritical`, `kWarning`, `kInfo`, `kAudit`). An alert in the window with any other severity, or without a readable creation time, makes the count a lower bound.
- Prism does not say how long it keeps alerts, so a complete alert count is exact for "alerts Prism still holds" (its population says so). To tell whether the window reaches back past what Prism still holds, a complete count also looks up, per cluster, the oldest alert Prism holds: one more `GET /alerts` without a time range (`page` 1, `count` 100; Prism lists it newest first and gives `grand_total_entities`), and, when Prism holds more than 100 alerts, its last page, used only when both pages are newest first and agree with the total. The result is kept in memory for an hour per cluster (successes only), and is used only when it already puts the window start before the oldest held alert (Prism drops old alerts, so that stays true); a window that would be full is read again in the call, because alerts in it may have been dropped since. The request queues behind the others to that Prism, and a refusal (HTTP 401 or 403) stops the server as any refusal does. When every cluster's window starts at or after its oldest held alert, `coverage.source` is `full` and the reason says that Prism still holds alerts older than the window start; when the window starts earlier in some cluster, it stays `unknown` and the reason names from when that cluster holds alerts (earlier ones may have been dropped, or there were none); when the oldest is not known (the read failed, no alert is held, the order does not check out), it stays `unknown` with the reason as before. A count that is a lower bound sends no extra request.
- `recent_tasks` asks `tasks/list` for at most `prism.maxTasks` tasks. The count is exact only when, for every cluster asked, the list is complete and holds a task from at or before the window start; otherwise it is a lower bound and the result names the clusters whose list does not reach back. With a `vm` filter, a task whose entity list cannot be read (not a list, an element that is not an entity, a VM entity without an id) is neither counted nor taken as not naming the VM: it is named in the limitations and the count is a lower bound; a readable list without the VM is a confirmed no match. `alerts` does the same with an alert whose affected entities cannot be read: it is counted but not called cluster-level, a `host` filter does not count it, and the count is a lower bound. `prism.maxTasks` defaults to 5000 (the most the setting allows): Prism gives the list oldest first, and asked for fewer tasks than it holds it kept the newest ones (checked on one cluster); its totals then equal the number returned, so they cannot show a cut. A list as long as the limit is therefore treated as possibly cut: the count is a lower bound and the result names the time range actually read. This is the only sign of a cut seen so far; another Prism version that cuts a shorter list without any sign is not detected, and this is not a guarantee of completeness (it is to be checked against the real versions in use). With `prism.maxTasks` at its largest the note says so, since it cannot be raised further. Tasks without a UUID are not counted, list elements that are not tasks are left out and named, and a list with more rows than its own total is not taken as complete; in each case the count is a lower bound. Subtasks are counted (`subtasks`); the subtasks of the listed load-balancer (ADS, `kLazanLBStart`) tasks, which Prism keeps outside `tasks/list`, are read one request each, at most `prism.maxSubtaskReads` (default 20, 0 reads none) in one answer, and shown as `subtaskRows` (VM and the two nodes of the move; the source does not say which node is the source). Subtasks left unread or failed are counted in the limitations, and make the answer partial (the count of tasks can still be exact). No subtask is read when little of the tool's time is left.

<a id="scope"></a>
## Caller scope

Scope kind `clusters` (patterns over the cluster names of the configuration). A caller sees only its clusters; asking for another one gives `invalid_param` with the list of the caller's own clusters. Tool descriptions name no cluster, so every caller sees the same tool list text whatever its scope; `cluster_summary` lists the caller's clusters with their descriptions.

<a id="free-text"></a>
## Free text

Alert titles and messages (with Prism's `{placeholders}` filled in) and task messages are masked for credential-looking text and cut at `messageBytes`, and are given only inside a `sourceText` field, which the result marks as text copied from the source (data, not instructions). Set `sourceText` to `false` to answer with counts and structured fields only, or switch off `alerts` and `recent_tasks` with `common.disabledTools`.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `prism` (`usernameFile`, `passwordFile`, `requestTimeoutMs`, `pageSize`, `maxPages`, `maxTasks`, `maxSubtaskReads`, `unverifiedTlsHosts`), `clusters` (`url`, `clusterUuid`, `description`), `maxWindowDays`, `maxRows`, `sourceText`, `messageBytes`, `toolTimeoutMs`, and the shared `common` block.

- `url` is `https://<prism-element>[:port]`. Certificate and host name checks are on; a private CA is given with `NODE_EXTRA_CA_CERTS`. Plain `http` is accepted only for a loopback host.
- Opt-in exception, for clusters that still have the self-signed certificate Prism made (it names no host, so no check can pass): `prism.unverifiedTlsHosts` lists Prism hosts one by one (each must be the host name of an https cluster `url`), and those are read over TLS with **no certificate or host name check**. The connection is still encrypted, but anyone on the path could stand in for Prism and receive the account's password, which is sent on every request; the server writes a warning at start. Prefer a certificate that names the host; use this only on a network you trust with that account.
- Every request carries HTTP Basic credentials; no Prism session is kept. Redirects are not followed (`source_redirect`).
- **A refusal stops it.** The account may be shared with other programs, and a directory account can be locked by repeated refusals; one account is used for every cluster. So the first HTTP 401 or 403 from any cluster stops the server from sending anything to any cluster: requests still in flight are cancelled, and every tool answers `failed` with `source_auth_rejected` until the server is restarted (also when only one cluster or one optional read was refused). `/healthz` shows the time of the refusal as `sourceCredentialsRefusedAt`. Fix the account or its role, then restart the server. The server also sends one request at a time to each Prism (calls that come together wait their turn; different Prisms are read at the same time), so two calls cannot both send the account before the first refusal is seen. A request given up on its timeout before Prism answered is not known to be refused: the next request is then sent, and Prism may have counted both as refused logins (a slow refusal can make two).

<a id="permissions"></a>
## Permissions

A Prism Element account with the Viewer role. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#nutanix-prism).
