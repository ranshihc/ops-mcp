# vmware-vcenter

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for one VMware vCenter, through the vSphere API (pyVmomi). It answers what vCenter sees now (VMs, hosts, clusters, datastores) and what vCenter still keeps in its event and task history. Callers and models give a name and a window, never a query.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `resolve_vm` | which VM a name, FQDN, guest host name, IPv4 address, VM id or instance UUID refers to | `vm` |
| `vm_state` | power, connection and health state, VMware Tools, guest name and addresses, CPU and memory size and usage, uptime (`uptimeSeconds`, `upSince`) and `bootTime`, host and cluster of one VM | `vm` |
| `vm_location` | the host, cluster and datastores of one VM now | `vm` |
| `host_state` | connection, power, maintenance and health state, hardware, CPU and memory usage, uptime and VM counts of one ESXi host | `host` |
| `host_vms` | the VMs on one ESXi host now: name, power state, guest name, addresses, CPU and memory size; templates are not listed | `host`, `powerState`, `limit`, `cursor` |
| `cluster_summary` | DRS and HA settings, host states, VM counts, CPU and memory totals and usage of one cluster or of all | `cluster` |
| `datastore_usage` | capacity, free space, used and provisioned percent, fullest first; with one `datastore` also the hosts that mount it and the VMs on it (at most 200 named; a VM that did not return its datastores, or a read error of a mounting host or a listed VM, makes the answer partial); `minUsedPercent` lists only datastores at least that full | `datastore`, `cluster`, `minUsedPercent`, `limit`, `cursor` |
| `recent_vm_moves` | migrations (manual, DRS, relocation), HA restarts, power-ons, registrations, creations, removals and renames in a window, oldest first | `window`, `vm`, `cluster`, `host`, `limit`, `cursor` |
| `recent_tasks` | vCenter tasks queued in a window, oldest first: what, on which object, by whom, state and error | `window`, `vm`, `host`, `state`, `limit`, `cursor` |

<a id="now-and-history"></a>
## Now and history

- The first seven tools read the current inventory in one pass (one property collector over a container view, in pages). A property vCenter did not return is `null`, and the result is `partial` with the reason.
- `recent_vm_moves` and `recent_tasks` read the history collectors of vCenter for the window `[start, end)` and list the records oldest first, the order vCenter keeps them in. The collector is read in batches of at most `events.maxRead` records, each starting right after the last record read (records sharing one millisecond included). One call keeps reading, also past batches that hold nothing for the caller, until the page holds `limit` records, the window end is passed, vCenter has no more, or the call's time is nearly up. Then `nextCursor` continues right after the last record read, so paging through returns every record of the window once, however many there are. To find the latest record, follow `nextCursor` to the last page or ask for a short window.
- The cursor keeps the window of the first page, so a relative window (`{"last": "24h"}`) does not move between pages. The position in it is encrypted, because the last record read may be one the caller may not see; the text of a result names only records it delivered.
- A page that ends because the call's time is nearly up (also when one batch does not answer in time) is `partial` (`truncated.byTime`); it keeps the records read before and gives `nextCursor`. After three calls in a row that read nothing the paging ends without a cursor, and the result names the part of the window that may not have been read. When vCenter removes old records while the pages are read (also when it no longer keeps any), every later page, to the last, is `partial` and names the part that may be missing.
- Paging reads the records that come after the position reached. A record vCenter adds later with an earlier time is not read by the paging under way.
- vCenter keeps events and tasks only for its retention period. When the window starts before the oldest record vCenter still has, or when vCenter keeps no record at all, the result is `partial`. A caller who sees every cluster (`"*"`) also gets the time of that oldest record (`time.dataRange.first`); for other callers it is `null` and the text gives no time, because that record may be one they may not see.
- A window longer than `events.maxWindowDays` is refused (`window_too_long`). For a caller who sees every cluster the refusal also says from when vCenter keeps that kind of record (`vCenter keeps history only from <time>`, or that it keeps none), read with one look-up of the oldest record; if that look-up fails or is late, the refusal is the plain one. Other callers always get the plain refusal and nothing is read, for the same reason as above.
- Each event in `recent_vm_moves` has a `role`: `landing` (the VM is now on `host`), `created` (the VM came into being there) or `identity` (removed or renamed). A VM that no longer exists can still be asked for by the name it had.
- `host_vms` lists the VMs on one host now, by name. Templates are not listed; the result says how many there are. vCenter data that cannot be read is never taken as "not on this host" or "not of this kind": a VM whose template flag or power state vCenter did not return (or returned as something other than a defined state) is not listed, and a VM whose host vCenter did not return may be on this host. The result is `partial`, the count a lower bound, and the text says how many VMs are affected. A caller limited to some clusters gets a fixed note instead, the same whatever vCenter returned for VMs outside its clusters.
- `recent_vm_moves` with `host` keeps the events that name the host as `host` or as `sourceHost`. An event that names no host, or a migration that names no `sourceHost`, may concern the host; it is kept and marked `hostUnknown: true`. The count is the number of events known to concern the host, a lower bound while any marked event was read; the text says how many were, and every later page keeps saying so. Events name hosts by name only, so a host for which vCenter returned no name is a `failed` result and not an unfiltered history. A host that is gone from vCenter can still be asked for by the name it had; an id or address that is not in the inventory is `not_found`. The host and the VM are fixed by the first page (by id, and by name for events): if the host is renamed, loses its name or leaves the inventory while the pages are read, later pages keep matching the name it had on the first page and the current name of that same host, and the result is `partial` with the count a lower bound and says what changed; a text that comes to mean another host or VM is never used instead, and the result says so. Events carry the id of the host (`hostId`, `sourceHostId`) where vCenter gives it, and it decides; an event that names a host only by a name another host of the inventory uses now cannot be attributed and is marked `hostUnknown: true`; a name seen in use by another host while the pages were read stays so for the rest of the paging, also after that host gives it up or the host itself changes name; past four such names, every hit by name alone stays unattributed.
- `datastore_usage` with `minUsedPercent` lists only the datastores whose `usedPercent` is at or above it, still fullest first, and the cursor keeps that level. A datastore whose used percent is not known now is not listed (no free space reported, or not known to be accessible, inaccessible or not read, where vCenter keeps the last value it saw): the result says how many were left out, is `partial`, and the count is a lower bound. With `cluster`, a datastore that cannot be placed in or out of the cluster (vCenter did not return which hosts mount it, or which cluster one of its hosts is in) is not listed either and makes the answer `partial` with a lower bound; a restricted caller gets the same note without names or numbers, since the datastore may be outside its clusters. When none is at that level the answer is `ok` with no rows and names the fullest datastore and its used percent. A `cluster` that is not found names the clusters the caller may see (at most 20, then how many more).
- `vm_state` (rc.20): `uptimeSeconds` is the VM uptime vCenter reports (`summary.quickStats`), and `upSince` is the observation time minus it, an estimate (only for a powered-on VM with an uptime). `bootTime` is when vCenter last recorded the VM powering on. On a real vCenter the two were weeks apart for many VMs, with no power-on, restart or migration event at the time of `bootTime`. When they differ by more than a day, one limitation gives the gap in days and which is later, and says that vCenter records no restart of the guest system, so both are given; it names the fields, not their times, and states no cause.
- A VM that is not found (`not_in_inventory`) is answered with a reminder that only VMs are looked up there, and that datastores are read with `datastore_usage` and clusters with `cluster_summary`.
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
- **A refused login stops it.** The account may be shared with other programs, and vCenter locks an account after repeated failed logins. So the first login vCenter refuses (wrong or expired password, also when the session is opened again) stops the server from logging in: no login is tried after it, and every tool answers `failed` with `source_auth_rejected` until the server is restarted. `/healthz` shows the time of the refusal as `sourceCredentialsRefusedAt`. A read the account may not do (a missing privilege) does not count as a refused login: it answers `source_permission_denied` and nothing stops. Fix the account or its password file, then restart the server.

<a id="permissions"></a>
## Permissions

A vCenter account with the built-in Read-only role. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#vmware-vcenter).
