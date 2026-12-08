# hpe-ilo

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for HPE iLO management processors, through Redfish. It answers what a server's Integrated Management Log (IML) recorded in a window, for one iLO or many, and what the iLO reports now: health, power state and hardware. Callers and models name iLOs by the names of the configuration, never by address.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `iml_events` | IML events of one iLO in a window, counted by severity, newest first | `target`, `window`, `severity`, `limit`, `cursor` |
| `roster_events` | IML event counts per iLO, for a list of iLOs or a group | `targets` or `group`, `window`, `severity`, `cursor` |
| `server_health` | overall health, power state, per-component health, fan and power supply redundancy of one server | `target` |
| `power_state` | power state and overall health of many servers | `targets` or `group`, `cursor` |
| `hardware_inventory` | manufacturer, model, serial number, BIOS version, processors, memory and chassis of one server | `target` |

<a id="iml"></a>
## Reading the IML

- The log is read page by page (`$expand=.`, `$top`, `$skip`, at most 200 entries a page). When the iLO gives `Members@odata.nextLink`, that link is followed, but only to the IML entry collection of the same iLO with paging parameters or a continuation token (`$skiptoken`, passed back as the iLO wrote it); a link back to one of the last 16 pages asked (earlier parts included), 3 pages in a row without entries, or links that give more entries than the log holds, stop the read with a reason. Otherwise the next page is asked by `$skip` of the entries received, until `Members@odata.count` is reached or a page is empty. Older iLO 4 firmware puts the expanded entries in `Items`, or gives only references; references are read one by one (at most `ilo.maxRefs`), and only when they point to an IML entry of the same iLO.
- The window is `[start, end)` by the entry's `Created` time. A time is valid only when it is a full ISO 8601 date-time with a zone, a real calendar instant, and not before `ilo.minValidYear` (default 2005): an iLO whose clock was never set writes `0000-…` or 2001 dates.
- Severities: `critical`, `warning`, `ok` (Redfish `Critical`, `Warning`, `OK`); the default is critical and warning.
- A count is exact only when the whole log was read, every entry could be placed in or out of the window, and the log reaches back to the window start. Otherwise the result names the reason and the count is a lower bound:
  - a read stopped by a failed later page, `ilo.maxPages`, `ilo.maxRefs` or the call's deadline (`truncated.byPages`, `truncated.byTime`): it continues with `nextCursor` (see below);
  - references that could not be read, entries that came twice, a `Members@odata.count` that is missing, changes, or differs from the entries received, a next link that leaves the IML;
  - entries of an asked severity without a valid time, or entries without a known severity;
  - matching entries with neither `Id` nor `@odata.id`: nothing tells them from repeats, so they are listed (`idUnconfirmed: true`) but not counted;
  - elements of a log page that are not objects (`null`, a number, a list): they are counted and left out, kept in place so the paging position and the size check follow what the iLO gave, and the count is a lower bound even when the log size matches the valid entries; a page with no list of entries at all (`Members` and `Items` missing or not lists) is a gap too, while a valid empty list is an answer; a log size that contradicts the elements does not stop a legitimate next-page link from being followed once (the read stops when the entries read outnumber the size);
  - `server_health`: a component of the per-component summary that is present but cannot be read (null, a number, a list, an object without `Status`, or a `Status` without a readable `Health` text) is named in `unreadableComponents`, the other components and the overall health stay, and the summary is `partial`. Only a known `Health` other than `OK` is listed in `notOk`; a component the iLO reports as `Absent` has no health to give and is listed with `health: null, state: "Absent"`;
  - a log whose oldest valid entry is after the window start (cleared or overwritten): `coverage.source` is `partial`; a log without any valid time: `unknown`;
  - an empty log: `unknown`, with status `partial`, and the result says that 0 does not show that nothing happened (the log may have been cleared).

<a id="parts"></a>
## Reading in parts

- A log read stopped by `ilo.maxPages`, `ilo.maxRefs`, the call's deadline or a failed later page carries `nextCursor`. Calling `iml_events` again with the same arguments and `cursor` set to it reads on from the entry where the read stopped (a read that stops twice in a row without progress is not offered again).
- `roster_events` and `power_state` read at most `maxBatchTargets` iLOs per call; with more, or with iLOs that could not start before the deadline, the answer carries `nextCursor` and the next call reads the next iLOs. In `roster_events` the log of an iLO that needs more than one call is read on by the next parts as well (up to 2 such logs at once, 1 when `common.maxResponseBytes` is below about 5300 bytes; below 9000 bytes the answer uses shorter standing notes and the cursor remembers 4 pages instead of 16, and iLOs not started yet wait while every place is taken; an iLO after them that also needs more is read again from the start once a place is free), and each part lists it with its counts so far (`continues: true`) until its last part. An iLO whose line does not fit the response limit is not counted in that part: the answer names it and the next part reads it again. When the response limit is small, the coverage entries that name the iLOs left out of a part (not delivered, or beyond `maxBatchTargets`) name fewer of them and then none, and the entries for failed and skipped iLOs become one count each; the line of each iLO carries the detail. The time range (`dataRange`, `latest`) follows the entries that are counted: a matching entry without an id is listed but is not in it.
- The cursor carries, encrypted and signed, where the read stopped, the window of the first part and what was counted so far. The count of a later part covers every part so far; the events or iLOs listed in a part are those read in that part. A log that grows between parts is caught by its `Members@odata.count`; but the iLO gives no snapshot (a full log overwrites its oldest entries), so a log read in more than one part is never exact, and since an entry can move, change severity and be read again, it counts only what one part can prove: the most events found in one part (events within one part are told apart by their id), as a lower bound. That is not the number of events delivered over all parts (a log of 1000 events read in 10 parts can be proven only as about one part's worth; `entriesConsumed` in the summary shows how far the log was read), and the per-severity figures are each the most found in one part, so they can add up to more than the count. A question asks for at most `ilo.maxQueryPages` pages of one log over all its parts (default 200): links that never end stop there, as `partial` with what was read. A cursor works only for the same caller, tool and arguments, and expires after `common.cursorTtlSeconds`.

<a id="many"></a>
## Many iLOs

- `roster_events` and `power_state` take `targets` (names) or `group` (a group of the configuration). One call reads at most `maxBatchTargets` iLOs, `ilo.concurrency` at a time; the rest are counted in `notAttempted` of `coverage.targets`, named in the result, and read by the next part.
- One iLO failing does not hide the others: each iLO is listed with its status (`ok`, `partial`, `failed`, `not_attempted`) and, for events, its own precision.
- An iLO that cannot start before the call's deadline is `not_attempted`, never counted as having no events.
- One iLO is read by one call at a time; a call that cannot wait for it gets `target_busy`.

<a id="scope"></a>
## Caller scope

Scope kind `targets` (patterns over the iLO names of the configuration). A name outside the scope is `not_found`, the same as a name that is not registered, and that iLO is never contacted. A group shrinks to the caller's iLOs. Tool descriptions name no group or iLO, so every caller sees the same tool list text whatever its scope; an unknown group gives `invalid_param` with the groups the caller may read.

<a id="free-text"></a>
## Free text

IML messages are masked for credential-looking text and cut at `messageBytes`, and are given only inside a `sourceText` field, which the result marks as text copied from the source (data, not instructions). Set `sourceText` to `false` to answer with counts and structured fields only, or switch off `iml_events` with `common.disabledTools`; `roster_events` returns counts only.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `ilo` (`usernameFile`, `passwordFile`, `requestTimeoutMs`, `pageSize`, `maxPages`, `maxQueryPages`, `maxRefs`, `minValidYear`, `concurrency`), `targets` (`url`, `description`), `groups`, `maxBatchTargets`, `maxWindowDays`, `maxRows`, `sourceText`, `messageBytes`, `toolTimeoutMs`, and the shared `common` block.

- `url` is `https://<ilo>`. Certificate and host name checks are always on; a private CA (or the iLO certificates) is given with `NODE_EXTRA_CA_CERTS`. Plain `http` is accepted only for a loopback host.
- Every request carries HTTP Basic credentials; no Redfish session is created. Redirects are not followed (`source_redirect`).
- Health and inventory read `/redfish/v1/Systems/1` and `/redfish/v1/Chassis/1` only; servers with several systems or chassis are not covered.

<a id="permissions"></a>
## Permissions

An iLO account with the Login privilege only. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#hpe-ilo).
