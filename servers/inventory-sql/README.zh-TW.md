# inventory-sql

[English](README.md) | 繁體中文

查詢資產清冊（CMDB 或任何存在 PostgreSQL 的清冊）的 PostgreSQL view 的唯讀 MCP server。有哪些 view、欄位與歷史表，都寫在設定檔裡；程式只依設定組出 `SELECT` 敘述。

<a id="tools"></a>
## Tool

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `resolve_asset` | 某個名稱、FQDN 或 IPv4 指的是清冊裡哪些資產 | `name_or_ip`、`view` |
| `list_assets` | 某個 view 的紀錄，可篩選、排序、分頁 | `view`、`filters`、`fields`、`order_by`、`limit`、`cursor` |
| `count_assets` | 符合的紀錄有幾筆，可依最多兩個欄位分組 | `view`、`filters`、`group_by` |
| `asset_relations` | 某個對象在設定好的關聯裡的資料列 | `relation`、`name_or_ip` |
| `location_history` | 某台 VM 在一段時間內登記在哪些宿主 | `vm`、`vm_key`、`window` |
| `host_vm_history` | 某台宿主在一段時間內承載哪些 VM | `host`、`host_key`、`window` |

篩選條件：`{ "field": ..., "op": "eq" | "in" | "contains" | "gt" | "gte" | "lt" | "lte" | "empty" | "not_empty", "value": ... }`。`empty` 找欄位沒有值的列（`NULL`，字串欄位的 `''` 也算），`not_empty` 找其他的列；這兩個不帶 `value`，其他 `op` 都要帶（需要 v0.1.0-rc.17 以上）。ip 欄位只收 `eq` 或 `in` 加 IPv4 位址；篩選被拒時，訊息會說改送什麼，例如沒有位址的列用 `empty`。時間窗：`{ "last": "7d" }` 或 `{ "start": ..., "end": ... }`，用帶時區的 ISO 8601。

<a id="completeness"></a>
## 完整性

清冊是紀錄，不是即時的現況。每個結果都說明紀錄有多完整：有設定同步狀態表時（`views.<id>.sync`），看每個相關範圍最後一次完整同步是否在 `withinDays` 天內；沒有同步狀態時用 `declaredCompleteness`。超過 `freshness.staleDays` 沒確認的紀錄會被計數並回報。

相關範圍是符合條件的列所標的範圍（`rowScopeField`；範圍由來源種類加名稱決定時，例如平台加範圍，再加 `rowKindField` 與 `kindField`），再加上在這個 view 裡完全沒有列的 active 範圍，這樣同步在寫入任何資料前就失敗的來源不會看起來是完整的。沒有符合的列時，由所有 active 範圍決定。沒有範圍欄位的 view 不設 `rowScopeField`，改設 `scopeFilter`（例如 `{"field": "platform", "value": "esxi"}`），由符合條件的 active 範圍決定。列標了同步狀態裡沒有的範圍，或有列沒有標範圍，涵蓋就是 `unknown`。完整時，原因會依舊到新列出每個相關範圍最後一次完整同步的時間；失敗或過期的範圍也會在原因裡附上它最後一次完整同步的時間。

v0.1.0-rc.17 起，list 和 count 結果的原因最後會說這個 view 的資料從哪來：有 `sync` 的 view，說原因裡的範圍就是填這個 view 的同步範圍，以及還有哪些 view（呼叫端能讀的）用同一個同步狀態 `object`；沒有 `sync` 的 view，說沒有設定同步狀態、所以原因裡沒有同步時間。有任何 view 設了 `sync` 時，`list_assets` 和 `count_assets` 的說明會列出哪些 view 由同步填入、哪些沒有同步狀態，問「清冊最後一次同步是什麼時候」一次查詢就能回答。

<a id="identity"></a>
## 一台資產還是好幾台

`resolve_asset` 依所有符合的紀錄（不只列出來的那些）計算背後有幾台不同的資產。不同 view 的紀錄，只有在兩個 view 都設定了 `identityField`（同一台機器在各 view 都有相同值的欄位，例如硬體 UUID；可以是隱藏欄位，值不會被回傳），而且值相同時，才算同一台。否則同一個名稱出現在兩個 view 就是 `ambiguous`，每個候選帶一個 `asset` 編號，讓使用者據以選擇。

完全沒有符合時，`resolve_asset` 回 `not_found`（`not_in_inventory`），訊息會說查了哪幾種紀錄（查過的每個 view 的 `label`）。查的是名稱（不是 IPv4 位址）時，還會在同樣的 view 和名稱欄位裡找最多五個相近的名稱：名稱包含查詢字、被查詢字包含（名稱至少 3 個字元），或開頭等於查詢字去掉最後一或兩個字元（查詢字至少 4 個字元）；依相近程度排序，不分大小寫同名只列一次。相近名稱列在訊息和 `facts`（`similarName`、`views`、`labels`）裡；沒有的話訊息會說也沒有相近的名稱。隱藏的名稱欄位只用來找完全相同的名稱，不會被列為相近名稱。不需要任何 PostgreSQL 擴充套件（需要 v0.1.0-rc.17 以上）。

歷史類 tool 一次只回答一台 VM（或宿主）。名稱或位址依「什麼時候用過」找 VM：只採用在時間窗內用過它的 VM。有好幾台時，回 `ambiguous`（`multiple_assets`）並列出它們的 key。沒有任何一台在時間窗內用過、歷史只在其他時間有這個名稱或位址時，回 `ambiguous`（`matched_outside_window`），列出這些 VM 與各自使用的時段（`carriedPeriods`：只合併重疊或首尾相接的紀錄，所以任何間斷，即使很短，都分成兩段；最多列出最靠近時間窗的五段，取自最靠近時間窗的 200 筆匹配紀錄；`carriedPeriodsComplete` 表示是否已全部列出），讓使用者確認；再帶 `vm_key`（或 `host_key`）問一次。確定是哪台 VM 之後，答案包含這台 VM 的 key 在時間窗內的所有紀錄，連舊名稱、舊位址下的紀錄也算在內（改過名會寫在限制裡）。名稱在時間窗外被別台 VM 用過時，只會註明，不會混進答案。帶 `vm_key` 時，這個 key 必須曾經使用過所給的名稱或位址，否則回 `not_found`；只在時間窗外用過時，限制裡會寫明。

<a id="history-coverage"></a>
## 歷史的涵蓋範圍

歷史答案的涵蓋範圍是針對被問的那台 VM 或宿主判斷，不是看整張表：時間窗早於歷史開始或晚於最後一次更新、早於這台 VM 的第一筆或晚於最後一筆紀錄，或它兩筆紀錄之間、時間窗起訖與最近一筆紀錄之間有超過 `history.maxGapHours`（預設 36 小時，對應每天取樣一次）的空檔時，就是 `partial`。完全沒有紀錄的 VM 回 `not_found`（`not_in_history`），這不代表它沒有在哪裡執行過。宿主也用它上面 VM 的紀錄依同樣方式判斷：歷史裡只有 VM 的紀錄，宿主上一段時間沒有任何 VM 也算空檔，因為在歷史裡，空的宿主和沒同步到的紀錄看起來一樣。宿主的答案一律是 `partial`：原因先說 VM 紀錄涵蓋了哪些時間，再說清單是這台宿主上有登錄的 VM，至於它承載過的 VM 是否都有登錄則無法得知，因為歷史沒有宿主的獨立同步或名冊證據。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`database`（連線、`passwordFile`、`ssl`）、`schema`、`views`、`relations`、`history`、`limits`，以及共用的 `common` 區塊。呼叫端範圍的種類：`views`（view id、relation id 與 `history`）。

view 的 `label`（最多 80 字元）是它在 tool 說明裡的名稱；選用的 `guide`（最多 600 字元）告訴模型怎麼查這個 view，例如欄位的值、一般問題需要的篩選，會加在 `list_assets` 與 `count_assets` 的說明裡。每個呼叫端看到的說明都一樣，不論它能讀哪些 view。`guide` 需要 v0.1.0-rc.3 以上：v0.1.0-rc.2 遇到它會拒絕啟動，執行或回退到 rc.2 前要從每個 view 移除 `guide`。見[給模型的建議](../../docs/zh-TW/model-guidance.md#view-guide)。

另外三個選用的 view 設定讓結果短一點、值的意思清楚（需要 v0.1.0-rc.13 以上；之前的版本遇到會拒絕啟動，回退前要移除）：

- `defaultFields`：呼叫端沒指定欄位時，`list_assets` 回的欄位（預設是全部看得到的欄位）。其他看得到的欄位照樣可以指名要；`fields` 參數的說明會列出預設欄位。
- `valueNotes`：`{field: {value: sentence}}`，也就是「欄位 → 值 → 一句說明」，寫出值的意思（每句最多 300 字元）。結果的列或分組鍵有這個值，或 `eq`／`in` 篩選用到它時，`limitations` 會加一次這句（list、count、resolve 都會）。字串欄位的 `eq`／`in` 篩選不分大小寫，說明也一樣。說明只講實際送出的列、分組或候選紀錄；回應大小上限不夠時就少送幾列（翻頁從下一列接著），連一列加上全部說明都放不下時，從最後面省略說明，並在結果寫出省略了幾句。`list_assets` 和 `count_assets` 篩選條件 `value` 的參數說明會列出有說明的值（只列值，不含說明），讓篩選用得到。
- `rowNote`：一列代表什麼（最多 200 字元），例如「one row per host and source; the number of rows is not the number of distinct hosts」。list 和 count 的結果會加一次。

view 的 `key` 不必唯一，所以清單 view 也可以建在關聯物件上（例如一台主機一個 iLO 一列）：v0.1.0-rc.14 起，清單排序在 key 之後再依可見欄位排，翻頁不會重複或漏列。

`count_assets` 回傳總數，或分組欄位的值和每組的筆數（只列最大的幾組）。它只列 view 名稱，欄位和紀錄本身請看 `list_assets`；但如果有呼叫端能呼叫 `count_assets` 卻不能呼叫 `list_assets`（或 `list_assets` 被停用），它會自己列出欄位，也不提 `list_assets`。

<a id="permissions"></a>
## 權限

只對設定的物件有 `SELECT`，並開啟 `default_transaction_read_only`。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md)。
