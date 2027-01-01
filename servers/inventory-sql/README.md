# inventory-sql

English | [繁體中文](README.zh-TW.md)

Read-only MCP server over the PostgreSQL views of an asset inventory (a CMDB or any registry kept in PostgreSQL). Which views, columns and history tables exist is written in the configuration; the program only builds `SELECT` statements from it.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `resolve_asset` | which registered assets a name, FQDN or IPv4 refers to | `name_or_ip`, `view` |
| `list_assets` | records of one view, filtered, ordered, paged | `view`, `filters`, `fields`, `order_by`, `limit`, `cursor` |
| `count_assets` | how many records match, optionally grouped by up to two fields | `view`, `filters`, `group_by` |
| `asset_relations` | rows of a configured relation for one subject | `relation`, `name_or_ip` |
| `location_history` | where a VM was registered during a window | `vm`, `vm_key`, `window` |
| `host_vm_history` | which VMs a host carried during a window | `host`, `host_key`, `window` |

Filters: `{ "field": ..., "op": "eq" | "in" | "contains" | "gt" | "gte" | "lt" | "lte" | "empty" | "not_empty", "value": ... }`. `empty` finds the rows where the field has no value (`NULL`, and also `''` in a string field), `not_empty` the others; both take no `value`, every other `op` needs one (v0.1.0-rc.17 or later). An ip field takes `eq` or `in` with an IPv4 address; a refused filter says what to send instead, for example `empty` for rows without an address. Windows: `{ "last": "7d" }` or `{ "start": ..., "end": ... }` in ISO 8601 with a zone.

<a id="completeness"></a>
## Completeness

An inventory is a record, not the live world. Each result says how complete the record is: from a configured sync-status table (`views.<id>.sync`: the last complete sync of every scope involved, within `withinDays`), or from `declaredCompleteness` when there is none. Records older than `freshness.staleDays` are counted and reported.

The scopes involved are the ones the matched rows name (`rowScopeField`, and `rowKindField` with `kindField` when a scope is keyed by a kind of source and a name, such as platform and scope), plus every active scope that has no row in the view at all, so a source whose sync failed before it wrote anything does not look complete. With no matched row, every active scope decides. A view without a scope column leaves `rowScopeField` out and sets `scopeFilter` (for example `{"field": "platform", "value": "esxi"}`): the active scopes that match decide. A scope that rows name but the status does not know, or rows that name no scope, make the coverage `unknown`. A full answer says when each involved scope last completed, oldest first; a failed or out-of-date scope keeps its last complete time in the reason.

From v0.1.0-rc.17 the reason of a list or count result ends with where the view is filled from: for a view with `sync`, that the scopes in the reason are the ones that fill it, and which other views (that the caller may read) use the same sync-status `object`; for a view without `sync`, that no sync status is configured, so the reason gives no sync time. When some view has `sync`, the descriptions of `list_assets` and `count_assets` name the views filled by sync and those without one, so one call answers when the inventory last synced.

<a id="identity"></a>
## One asset or several

`resolve_asset` counts the distinct assets behind every matching record, not only the listed ones. Records of different views are one asset only when both views set `identityField` (a column holding the same value for the same machine, for example a hardware UUID; it may be a hidden field, and its value is never returned) and the values agree. Otherwise a name found in two views is `ambiguous`, and each candidate carries an `asset` number to choose by.

When nothing matches, `resolve_asset` answers `not_found` (`not_in_inventory`), and the message names the kinds of records searched (the `label` of each view searched). For a name (not an IPv4 address) it also looks for at most five similar names in the same views and name fields: a name that contains the asked text, is contained in it (names of 3 or more characters), or starts with it less its last one or two characters (asked texts of 4 or more characters), closest first, one entry per name regardless of case. They are listed in the message and in `facts` (`similarName`, `views`, `labels`); when there are none, the message says so. Hidden name fields are searched for exact matches only and never suggested. No PostgreSQL extension is needed (v0.1.0-rc.17 or later).

The history tools answer about one VM (or host). The name or address finds the VM by when it carried it: only a VM that carried it inside the window is taken. When several did, the answer is `ambiguous` (`multiple_assets`) and lists their keys. When none did and the history has the name or address only at other times, the answer is `ambiguous` (`matched_outside_window`) and lists the VMs with the periods in which each carried it (`carriedPeriods`: only records that overlap or touch are joined, so any break, even a short one, keeps two periods apart; at most the five nearest the window, read from the 200 matching records nearest it; `carriedPeriodsComplete` says whether that is all of them), so the user can confirm one; ask again with `vm_key` (or `host_key`). Once the VM is known, the answer holds every record of its key in the window, also those under an earlier name or address (a rename is mentioned in the limitations). A name used by another VM outside the window is mentioned, not mixed in. With `vm_key`, the key must have carried the given name or address at some time, otherwise the answer is `not_found`; when it carried it only outside the window, the limitations say so.

<a id="history-coverage"></a>
## History coverage

The coverage of a history answer is judged for the asked VM or host, not for the whole table: `partial` when the window reaches before the history starts or after its last update, before the first or after the last record of that VM, or across a gap between its records, or between the window's start or end and its nearest record, longer than `history.maxGapHours` (36 hours by default, for a daily sample). A VM with no record at all is `not_found` (`not_in_history`), which says nothing about where it ran. A host is judged the same way over the records of its VMs: the history holds VM records only, so a time without any VM on the host is a gap, because an empty host and records that were not synced look the same there. A host's answer is always `partial`: the reason first says which time the VM records cover, then that the list holds the VMs recorded on the host, and whether every VM it carried was recorded is not known, because the history has no separate sync or roster evidence for hosts.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `database` (connection, `passwordFile`, `ssl`), `schema`, `views`, `relations`, `history`, `limits`, and the shared `common` block. Caller scope kind: `views` (view ids, relation ids and `history`).

A view's `label` (at most 80 characters) names it in the tool descriptions; its optional `guide` (at most 600 characters) tells the model how to query it, for example the values of a field and the filter a usual question needs, and is added to the descriptions of `list_assets` and `count_assets`. Every caller sees the same descriptions, whatever views it may read. `guide` needs v0.1.0-rc.3 or later: v0.1.0-rc.2 refuses to start with it, so remove `guide` from every view before you run or go back to rc.2. See [model guidance](../../docs/en/model-guidance.md#view-guide).

Three more optional view settings keep results short and their values clear (v0.1.0-rc.13 or later; earlier versions refuse to start with them, so remove them before you go back):

- `defaultFields`: the fields `list_assets` returns when the caller names none (default: every visible field). Any other visible field can still be asked for by name; the `fields` parameter's description lists the defaults.
- `valueNotes`: `{field: {value: sentence}}`, what a value means (at most 300 characters each). A result whose rows or group keys hold the value, or whose `eq`/`in` filter names it, carries the sentence once in `limitations` (list, count and resolve). An `eq`/`in` filter on a string field matches regardless of case, and so does its note. The sentences speak only of the rows, groups or candidates actually delivered; when the response limit is short, fewer rows are delivered (paging continues from the next row), and if even one row does not fit with all its sentences, the last sentences are left out and the result says how many. The filter `value` help of `list_assets` and `count_assets` names the noted values (without the sentences), so a filter can use them.
- `rowNote`: what one row of the view is (at most 200 characters), for example "one row per host and source; the number of rows is not the number of distinct hosts". List and count results carry it once.

A view's `key` need not be unique, so a list view can sit on a relation object (one row per host and iLO, for example): from v0.1.0-rc.14 the list order breaks ties on the visible fields after the key, so paging never repeats or skips a row.

`count_assets` returns the total, or the values of the grouped fields with each group's count (only the largest groups). It names the views and refers to `list_assets` for their fields and for the records themselves, unless some caller may call `count_assets` but not `list_assets` (or `list_assets` is disabled); then it lists the fields itself and does not mention `list_assets`.

<a id="permissions"></a>
## Permissions

`SELECT` on the configured objects only, with `default_transaction_read_only` on. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md).
