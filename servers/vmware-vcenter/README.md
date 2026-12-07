# vmware-vcenter

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for one VMware vCenter, through the vSphere API (pyVmomi). It answers what vCenter sees now (VMs, hosts, clusters, datastores) and what vCenter still keeps in its event and task history. Callers and models give a name and a window, never a query.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `resolve_vm` | which VM a name, FQDN, guest host name, IPv4 address, VM id or instance UUID refers to | `vm` |
| `vm_state` | power, connection and health state, VMware Tools, guest name and addresses, CPU and memory size and usage, uptime, host and cluster of one VM | `vm` |
| `vm_location` | the host, cluster and datastores of one VM now | `vm` |
| `host_state` | connection, power, maintenance and health state, hardware, CPU and memory usage, uptime and VM counts of one ESXi host | `host` |
| `cluster_summary` | DRS and HA settings, host states, VM counts, CPU and memory totals and usage of one cluster or of all | `cluster` |
| `datastore_usage` | capacity, free space, used and provisioned percent, fullest first | `datastore`, `cluster`, `limit`, `cursor` |
| `recent_vm_moves` | migrations (manual, DRS, relocation), HA restarts, power-ons, registrations, creations, removals and renames in a window, oldest first | `window`, `vm`, `cluster`, `limit`, `cursor` |
| `recent_tasks` | vCenter tasks queued in a window, oldest first: what, on which object, by whom, state and error | `window`, `vm`, `host`, `state`, `limit`, `cursor` |

<a id="now-and-history"></a>
## Now and history

- The first six tools read the current inventory in one pass (one property collector over a container view, in pages). A property vCenter did not return is `null`, and the result is `partial` with the reason.
- `recent_vm_moves` and `recent_tasks` read the history collectors of vCenter for the window `[start, end)` and list the records oldest first, the order vCenter keeps them in. The collector is read in batches of at most `events.maxRead` records, each starting right after the last record read (records sharing one millisecond included). One call keeps reading, also past batches that hold nothing for the caller, until the page holds `limit` records, the window end is passed, vCenter has no more, or the call's time is nearly up. Then `nextCursor` continues right after the last record read, so paging through returns every record of the window once, however many there are. To find the latest record, follow `nextCursor` to the last page or ask for a short window.
- The cursor keeps the window of the first page, so a relative window (`{"last": "24h"}`) does not move between pages. The position in it is encrypted, because the last record read may be one the caller may not see; the text of a result names only records it delivered.
- A page that ends because the call's time is nearly up (also when one batch does not answer in time) is `partial` (`truncated.byTime`); it keeps the records read before and gives `nextCursor`. After three calls in a row that read nothing the paging ends without a cursor, and the result names the part of the window that may not have been read. When vCenter removes old records while the pages are read (also when it no longer keeps any), every later page, to the last, is `partial` and names the part that may be missing.
- Paging reads the records that come after the position reached. A record vCenter adds later with an earlier time is not read by the paging under way.
- vCenter keeps events and tasks only for its retention period. When the window starts before the oldest record vCenter still has, or when vCenter keeps no record at all, the result is `partial`. A caller who sees every cluster (`"*"`) also gets the time of that oldest record (`time.dataRange.first`); for other callers it is `null` and the text gives no time, because that record may be one they may not see.
- Each event in `recent_vm_moves` has a `role`: `landing` (the VM is now on `host`), `created` (the VM came into being there) or `identity` (removed or renamed). A VM that no longer exists can still be asked for by the name it had.
- For placements older than vCenter keeps, use an inventory history (for example `inventory-sql`'s `location_history`).

<a id="scope"></a>
## Caller scope

Scope kind `clusters` (cluster name patterns). `"*"` sees every cluster, the hosts outside clusters and the VMs on them. A narrower pattern sees only the clusters that match, their hosts and VMs, their datastores, and the events and tasks of those objects. A VM outside the scope is `not_found`, the same as a VM that does not exist. `vm_location` names only the datastores the caller may see, and says so the same way for every VM.

<a id="free-text"></a>
## Free text

`recent_tasks` returns the error message of a failed task, masked for credential-looking text and cut at `freeText.maxBytes`. `freeText.taskMessages: false` switches the messages off (the error type stays). Event messages are never returned; events are given as fixed fields.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `vcenter` (`url`, `userFile`, `passwordFile`, `caFile`, `timeoutMs`, `idleLogoutSeconds`), `events` (`maxWindowDays`, `maxRead`, `pageSize`), `freeText`, `maxPageRows`, `toolTimeoutMs`, and the shared `common` block.

- `url` is `https://<vcenter>[:port]` without a path. Certificate and host name checks are always on; a private CA goes in `caFile` (PEM). Plain `http` is accepted only for a loopback host (a local simulator).
- One server reads one vCenter. The session is reused, opened again once when vCenter ends it, and closed after `idleLogoutSeconds` without calls.

<a id="permissions"></a>
## Permissions

A vCenter account with the built-in Read-only role. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#vmware-vcenter).
