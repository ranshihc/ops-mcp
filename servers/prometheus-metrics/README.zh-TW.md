# prometheus-metrics

[English](README.md) | 繁體中文

查詢 Prometheus HTTP API 的唯讀 MCP server。PromQL 由部署者撰寫：每個指標在每個 layer 一條公式，每個 layer 一條存在公式。呼叫端與模型只挑指標、layer、目標與時間窗，從不寫查詢。

<a id="tools"></a>
## Tool

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `metric_stats` | 某個目標某項指標的平均、最大值與發生時間、最小值與最後一個值 | `target`、`metric`、`layer`、`window` |
| `metric_rank` | 依平均、最大或最小值排出前後幾名，或列出超過門檻的所有目標 | `metric`、`layer`、`window`、`stat`、`order`、`top_n`、`threshold` |
| `target_list` | 某個 layer 目前有哪些目標；沒給 `layer` 時查所有 layer | `layer`、`contains` |

沒給 `layer` 時，`target_list` 會查每個 layer（每個 layer 一個存在查詢，同時送出，限在呼叫端範圍內），每個名稱都附上它的 `layer`；同一個名稱出現在兩個 layer 時列兩筆（各自的 layer），並用一條限制說明有幾個這樣的名稱。`count` 與 `maxSeries` 套在合併後的清單上，依名稱、再依 layer 排序。有些 layer 讀不到時，仍列出讀得到的 layer，結果是 `partial`，原因裡寫出讀不到的 layer，`count` 是 `lower_bound`；所有 layer 都讀不到時，結果是 `failed`，和只查一個 layer 時相同。有給 `layer` 時，每筆仍只有 `target`，和以前一樣。

<a id="grid"></a>
## 所有數字用同一組時間點

時間窗 `[start, end)` 在窗內每個步長的整數倍時間點取值（步長依時間窗長度而定，見 `steps`）。統計、資料點數與排行都用同一組時間點，所以 `validSteps` 對 `expectedSteps` 就表示時間窗內有多少比例有資料。`last` 是最後一個時間點的值，該點沒有資料時為 `null`。

<a id="ranking"></a>
## 排行以目標計數

`metric_rank` 排的是目標，不是原始序列：每個時間點先把同一個目標的多條序列（例如每顆磁碟一條）依該指標的 `perTarget` 合併（預設 `max`，也可以是 `min`、`avg`、`sum`），再對整個時間窗取統計值。所有計數的單位都是目標。涵蓋範圍看的是所有有資料的目標，不論有沒有被列出：其中任何一個缺時間點，結果就是 `partial`。layer 已知的目標（存在公式）與有資料的目標是以目標標籤逐一比對，不是比總數：已知但沒資料的目標，以及有資料但 layer 不認得的目標，都會讓結果成為 `partial`，原因裡寫出各有幾個。`metric_stats` 仍會把單一目標的每條序列連同標籤分別列出。沒給 `layer` 時，`metric_stats` 會逐一問這項指標的每個 layer 在時間窗內認不認得這個目標（每個 layer 一個很小的存在查詢，限在呼叫端範圍內）：只有一個認得就用它，並用限制說明；都不認得回 `not_found` / `unknown_target`；好幾個認得回 `invalid_param` / `layer_required`，只列出認得的那幾個。沒給 `layer` 時，多個 layer 的指標由 `metric_rank` 在它的每個 layer 各排一次，依數值合併，每列註明 layer；計數是各 layer 加總，涵蓋原因分別寫出各 layer 的缺漏。有 layer 讀不到時，其他 layer 照樣排名，結果為 `partial`，計數是下限。給了 `layer`，或指標只有一個 layer 時，列上沒有 layer 欄，和以前相同。

`metric_rank` 的每個 layer 用三個同時送出的查詢讀取（rc.20）：layer 公式對整個時間窗算兩次，一次得到每個目標有資料的時間點數，一次得到每個目標的統計值，再加一次存在公式。計數、兩個集合比對、門檻與排名都由這些結果算出，和以前的七個查詢結果相同（同值時依名稱排序）。每個 layer 也有自己的期限，比整個 tool 早 1.5 秒：Prometheus 來不及回答的 layer 單獨失敗（`timeout`），其他 layer 照樣排名，結果為 `partial`，計數是下限。

<a id="configuration"></a>
## 設定

見 `config.example.json`。公式中的 `{{sel}}` 會換成程式組出的 label matcher（目標與呼叫端範圍）；`{{,sel}}` 相同，但前面多一個逗號。主要區塊：`prometheus`、`layers`、`metrics`、`steps`、`maxWindowDays`、`maxTopN`、`maxSeries`、`toolTimeoutMs`，以及共用的 `common` 區塊。呼叫端範圍的種類：`targets`（目標名稱樣式）。

<a id="permissions"></a>
## 權限

只用 `GET /api/v1/query` 與 `GET /api/v1/query_range`。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md)。
