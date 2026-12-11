# 結果格式

[English](../en/result-format.md)

每個 tool 都回傳一個 JSON 物件，以 `schema/result.schema.json` 驗證。MCP client 會同時在 `structuredContent` 與 `content` 的 JSON 文字收到它；只有 `failed` 時 `isError` 為 true。

<a id="example"></a>
## 範例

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

| 值 | 意思 |
|---|---|
| `ok` | 問題完整回答了 |
| `partial` | 有回答，但不完整：看 `coverage` 與 `limitations` |
| `not_found` | 來源裡沒有要找的對象（這是對來源的完整回答，不代表真實世界沒有） |
| `ambiguous` | 有好幾個對象符合；`facts` 列出候選，請問是哪一個 |
| `denied` | 超出呼叫端被授權的 tool 或範圍 |
| `unsupported` | 來源或它的設定回答不了這個問題 |
| `invalid_param` | 參數不合法 |
| `failed` | 來源查不了或沒有回應 |

`ok` 與 `partial` 以外的狀態都帶 `reason`，內含 `code` 與 `message`。

<a id="count"></a>
## count

`count.value` 搭配 `count.precision`：`exact`（精確）、`lower_bound`（至少這麼多）、`unknown`（值為 `null`）、`not_applicable`（值為 `null`，例如單一序列的統計）。`unit` 與 `population` 說明數的是什麼。`count` 是來源裡符合的對象數，不是畫面上顯示的 `facts` 筆數。

<a id="nothing"></a>
## 三種「沒有」

- 完整查詢後沒有東西：`ok`，`count` 為 `exact` `0`（單一指名對象則是 `not_found`）。
- 查詢沒有完成：`partial` 或 `failed`，附 `coverage` 與 `reason`。
- 來源在那段時間沒有資料：由 `limitations` 與 `time.dataRange` 說明；`coverage.source` 為 `partial`。

<a id="coverage"></a>
## coverage

- `source`：`full`、`partial` 或 `unknown`，附一句 `reason`。
- `truncated`：是哪個上限截斷了回答：`byRows`、`byBytes`、`byTime`、`byPages`。任何一個是 `true`，狀態就是 `partial`。
- `targets`（多目標 tool）：`asked`、`queried`、`failed`、`notAttempted`。

<a id="time"></a>
## time

- `snapshot` 搭配 `observedAt`：目前狀態，或清冊裡記錄的狀態。
- `window` 搭配 `requested` 與 `effective`（請求延伸到未來時，實際結束時間截在現在）以及 `dataRange`（實際看到資料的第一筆與最後一筆時間）。
- 時間一律是 UTC 的 ISO 8601；時間窗是半開區間 `[start, end)`。

<a id="codes"></a>
## 原因代碼

同一份清單的機器可讀版本：`schema/reason-codes.json`。分頁游標的格式見 `schema/cursor.schema.json`。

| status | 代碼 |
|---|---|
| `invalid_param` | `invalid_type`、`invalid_text`、`invalid_name`、`invalid_enum`、`out_of_range`、`invalid_window`、`window_too_long`、`window_too_short`、`invalid_filter`、`too_many_filters`、`unknown_field`、`unknown_view`、`unknown_relation`、`invalid_target`、`invalid_threshold`、`layer_required`、`domain_required`、`cursor_invalid`、`cursor_expired`、`cursor_mismatch` |
| `denied` | `tool_not_granted`、`scope_not_granted` |
| `unsupported` | `no_matching_fields`、`metric_not_in_layer` |
| `not_found` | `not_in_inventory`、`not_in_history`、`no_relation`、`unknown_target`、`no_data`、`account_not_found`、`group_not_found` |
| `ambiguous` | `multiple_assets`、`multiple_targets`、`matched_outside_window`、`multiple_accounts`、`multiple_groups` |
| `failed` | `source_unreachable`、`source_permission_denied`、`source_schema_mismatch`、`source_shape`、`source_error`、`source_response_too_large`、`row_too_large`、`write_refused`、`source_identity`、`source_redirect`、`source_auth_rejected`、`source_auth_paused`、`source_tls_failed`、`source_all_failed`、`source_page_unreliable`、`unknown_target`（未登錄或未獲准的主機名稱那一列）、`target_busy`、`timeout`、`internal_error` |
