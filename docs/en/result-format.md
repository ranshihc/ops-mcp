# Result format

[繁體中文](../zh-TW/result-format.md)

Every tool returns one JSON object, validated by `schema/result.schema.json`. MCP clients get it both as `structuredContent` and as JSON text in `content`; `isError` is true only for `failed`.

<a id="example"></a>
## Example

```json
{
  "requestId": "0b6f0d3c-6a52-4d0b-9e0a-3f4f6a1c2b7e",
  "status": "partial",
  "facts": [{ "target": "web-01", "metric": "cpu", "avg": 41.2, "max": 93.5, "maxTime": "2026-01-01T09:30:00.000Z", "validSteps": 270, "expectedSteps": 288 }],
  "count": { "value": null, "precision": "not_applicable" },
  "coverage": { "source": "partial", "reason": "data at 270 of 288 evaluation steps; statistics use only those", "truncated": { "byRows": false, "byBytes": false, "byTime": false, "byPages": false } },
  "time": { "kind": "window", "window": { "requested": { "start": "2026-01-01T00:00:00.000Z", "end": "2026-01-02T00:00:00.000Z" }, "effective": { "start": "2026-01-01T00:00:00.000Z", "end": "2026-01-02T00:00:00.000Z" }, "timezone": "UTC" }, "dataRange": { "first": "2026-01-01T00:00:00.000Z", "last": "2026-01-01T23:55:00.000Z" } },
  "limitations": ["values were evaluated every 300s (288 steps); a spike shorter than a step may not show"],
  "source": { "system": "prometheus", "api": "query_range", "queriedAt": "2026-01-02T08:00:00.000Z" },
  "nextCursor": null
}
```

<a id="status"></a>
## status

| value | meaning |
|---|---|
| `ok` | the question was answered completely |
| `partial` | an answer, but not complete: see `coverage` and `limitations` |
| `not_found` | the asked object is not in the source (a complete answer about the source, nothing more) |
| `ambiguous` | several objects match; `facts` lists the candidates; ask which one |
| `denied` | outside the caller's tools or scopes |
| `unsupported` | the source or its configuration cannot answer this |
| `invalid_param` | a parameter is not valid |
| `failed` | the source could not be asked or did not answer |

Every status except `ok` and `partial` carries `reason` with a `code` and a `message`.

<a id="count"></a>
## count

`count.value` with `count.precision`: `exact`, `lower_bound` (at least this many), `unknown` (value `null`), `not_applicable` (value `null`, for example a statistic of one series). `unit` and `population` say what was counted. `count` is the number of matching objects in the source, not the number of `facts` shown.

<a id="nothing"></a>
## Three kinds of "nothing"

- A complete query found nothing: `ok` with `count` `exact` `0` (or `not_found` for a single named object).
- The query did not finish: `partial` or `failed`, with `coverage` and `reason`.
- The source holds no data for that time: `limitations` and `time.dataRange` say so; `coverage.source` is `partial`.

<a id="coverage"></a>
## coverage

- `source`: `full`, `partial` or `unknown`, with a `reason` sentence.
- `truncated`: which limit cut the answer: `byRows`, `byBytes`, `byTime`, `byPages`. Any `true` makes the status `partial`.
- `targets` (multi-target tools): `asked`, `queried`, `failed`, `notAttempted`.

<a id="time"></a>
## time

- `snapshot` with `observedAt`: current state, or the state recorded in an inventory.
- `window` with `requested` and `effective` (the effective end is cut at the current time when the request reaches into the future) and `dataRange` (first and last data actually seen).
- Times are ISO 8601 in UTC; windows are half-open, `[start, end)`.

<a id="codes"></a>
## Reason codes

The same list, machine-readable: `schema/reason-codes.json`. Page cursors are described by `schema/cursor.schema.json`.

| status | codes |
|---|---|
| `invalid_param` | `invalid_type`, `invalid_text`, `invalid_name`, `invalid_enum`, `out_of_range`, `invalid_window`, `window_too_long`, `window_too_short`, `invalid_filter`, `too_many_filters`, `unknown_field`, `unknown_view`, `unknown_relation`, `invalid_target`, `invalid_threshold`, `layer_required`, `domain_required`, `cursor_invalid`, `cursor_expired`, `cursor_mismatch` |
| `denied` | `tool_not_granted`, `scope_not_granted` |
| `unsupported` | `no_matching_fields`, `metric_not_in_layer` |
| `not_found` | `not_in_inventory`, `not_in_history`, `no_relation`, `unknown_target`, `no_data`, `account_not_found`, `group_not_found` |
| `ambiguous` | `multiple_assets`, `multiple_targets`, `matched_outside_window`, `multiple_accounts`, `multiple_groups` |
| `failed` | `source_unreachable`, `source_permission_denied`, `source_schema_mismatch`, `source_shape`, `source_error`, `source_response_too_large`, `row_too_large`, `write_refused`, `source_identity`, `source_redirect`, `source_auth_rejected`, `source_auth_paused`, `source_tls_failed`, `source_all_failed`, `source_page_unreliable`, `unknown_target` (a row for a host name that is not registered or not allowed), `target_busy`, `timeout`, `internal_error` |
