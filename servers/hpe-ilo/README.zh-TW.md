# hpe-ilo

[English](README.md) | 繁體中文

透過 Redfish 讀取 HPE iLO 管理處理器的唯讀 MCP server。它回答伺服器的 Integrated Management Log（IML）在時間窗內記錄了什麼（一台或多台 iLO），以及 iLO 現在回報的狀態：健康、電源與硬體。呼叫端與模型用設定檔裡的名稱指定 iLO，從不給位址。

<a id="tools"></a>
## Tool

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `iml_events` | 一台 iLO 在時間窗內的 IML 事件，依等級計數，新的在前 | `target`、`window`、`severity`、`limit`、`cursor` |
| `roster_events` | 一串 iLO 或一個群組裡每台 iLO 的 IML 事件數 | `targets` 或 `group`、`window`、`severity`、`cursor` |
| `server_health` | 一台伺服器的整體健康、電源狀態、各元件健康、風扇與電源備援 | `target` |
| `power_state` | 多台伺服器的電源狀態與整體健康 | `targets` 或 `group`、`cursor` |
| `hardware_inventory` | 一台伺服器的製造商、型號、序號、BIOS 版本、處理器、記憶體與機箱 | `target` |

<a id="iml"></a>
## 讀取 IML

- 日誌逐頁讀取（`$expand=.`、`$top`、`$skip`，每頁最多 200 筆）。iLO 給了 `Members@odata.nextLink` 時就照它讀，但只限同一台 iLO 的 IML 項目集合、只帶分頁參數或續頁記號（`$skiptoken`，照 iLO 寫的原樣送回）；連結指回最近讀過的 16 頁之一（含前幾段），或連續 3 頁沒有任何項目，或連結給的項目比日誌筆數還多，就停下並說明原因。沒給時，下一頁用已收到的項目數當 `$skip`，直到讀滿 `Members@odata.count` 或遇到空頁。較舊的 iLO 4 韌體把展開的項目放在 `Items`，或只給參照；參照會逐筆讀取（最多 `ilo.maxRefs` 筆），而且只讀指向同一台 iLO 的 IML 項目的參照。
- 時間窗是依項目 `Created` 時間的 `[start, end)`。時間要是有時區的完整 ISO 8601 日期時間、是真的日曆時間，而且不早於 `ilo.minValidYear`（預設 2005）才算有效：時鐘從沒設定過的 iLO 會寫 `0000-…` 或 2001 年的日期。
- 等級：`critical`、`warning`、`ok`（Redfish 的 `Critical`、`Warning`、`OK`）；預設是 critical 與 warning。
- 只有整份日誌讀完、每一筆都能判斷在不在時間窗內，而且日誌涵蓋到時間窗開始時，筆數才是精確值。否則結果會寫明原因，筆數是下限：
  - 讀取被後面某頁失敗、`ilo.maxPages`、`ilo.maxRefs` 或呼叫期限擋下（`truncated.byPages`、`truncated.byTime`）：可用 `nextCursor` 接著讀（見下節）；
  - 讀不到的參照、重複出現的項目、`Members@odata.count` 缺少、改變或與收到的項目數不同、指到 IML 以外的下一頁連結；
  - 要求的等級裡沒有有效時間的項目，或沒有已知等級的項目；
  - 符合條件、但既沒有 `Id` 也沒有 `@odata.id` 的項目：沒有東西能把它們和重複的列分開，所以只列出（`idUnconfirmed: true`）、不計數；
  - 日誌頁裡不是物件的元素（`null`、數字、陣列）：會被計數並略過，位置保留在原處（分頁位置與總數核對都照來源給的數量），即使日誌總數剛好等於有效紀錄數，筆數也是下限；整頁沒有可用的紀錄清單（`Members`、`Items` 都缺少或不是清單）也算缺口，有效的空清單則是答案；日誌總數和元素數矛盾時，仍會沿合法的下一頁連結讀一次（讀到的紀錄數超過總數時才停）；
  - `server_health`：元件摘要裡有一項存在但讀不出來（null、數字、清單、沒有 `Status` 的物件，或 `Status` 裡沒有讀得出的 `Health` 文字），會列在 `unreadableComponents`，其他元件與整體健康照常保留，摘要為 `partial`。只有確定不是 `OK` 的 `Health` 才會列進 `notOk`；iLO 回報 `Absent` 的元件沒有健康狀態可給，以 `health: null, state: "Absent"` 列出；
  - 日誌最舊的有效項目晚於時間窗開始（被清除或覆寫）：`coverage.source` 為 `partial`；日誌裡沒有任何有效時間：`unknown`；
  - 空的日誌：`unknown`，狀態為 `partial`，結果會說明 0 不代表時間窗內什麼都沒發生（日誌可能被清除過）。

<a id="parts"></a>
## 分段讀取

- 被 `ilo.maxPages`、`ilo.maxRefs`、呼叫期限或後面某頁失敗擋下的日誌讀取，會帶 `nextCursor`。用同樣的參數再呼叫 `iml_events`，並把 `cursor` 設成它，就會從停下的那一筆接著讀（連續兩次停下而沒有進度就不再提供）。
- `roster_events` 與 `power_state` 每次最多讀 `maxBatchTargets` 台 iLO；超過時，或有 iLO 在期限前來不及開始時，回答帶 `nextCursor`，下一次呼叫讀接下來的 iLO。`roster_events` 裡，一次讀不完的 iLO 日誌也由後面幾段接著讀（同時最多 2 份；`common.maxResponseBytes` 小於約 5300 位元組時 1 份；小於 9000 位元組時，回答改用較短的固定說明、游標只記 4 頁而不是 16 頁，而且名額都被佔滿時，還沒開始的 iLO 先等；排在後面、同樣讀不完的 iLO，等有空位時從頭重讀），每段都會列出它到目前為止的計數（`continues: true`），直到它的最後一段。某台 iLO 的那一行放不進回應上限時，該段不計入它的數字：回答會列出它，由下一段重讀。回應上限很小時，覆蓋欄位裡列出「這一段沒交付或超出 `maxBatchTargets`」的 iLO 的項目，會先少列名稱、再不列名稱，失敗與略過的 iLO 各縮成一個筆數；每台 iLO 自己的那一行仍有細節。時間範圍（`dataRange`、`latest`）跟著有計數的紀錄走：符合條件但沒有 ID 的紀錄會被列出，但不算在時間範圍內。
- cursor 以加密並簽章的方式，帶著停下的位置、第一段的時間窗，以及到目前為止的計數。後段的筆數涵蓋到目前為止的每一段；每段列出的事件或 iLO 只是該段讀到的。兩段之間日誌變多，會由 `Members@odata.count` 發現；但 iLO 不提供快照（日誌滿了會覆寫最舊的項目），所以分成多段讀的日誌不會是精確值；而且項目可能移動、改變嚴重度而被重讀，所以只算一段之內能證明的數：取單一段裡最多的事件數（同一段裡的事件以 id 區分），當作下限。這不是各段交付的事件總數（1000 筆事件分 10 段讀，只能證明約一段的量；摘要的 `entriesConsumed` 顯示日誌讀到哪裡），各嚴重度的數字也各自是單段最大值，所以加起來可能比總數大。一個問題對同一份日誌，所有段合計最多讀 `ilo.maxQueryPages` 頁（預設 200）：連結永遠沒有終點時，在這裡以 `partial` 停下並保留已讀到的。cursor 只能給同一個呼叫端、tool 與參數使用，並在 `common.cursorTtlSeconds` 後過期。

<a id="many"></a>
## 多台 iLO

- `roster_events` 與 `power_state` 接受 `targets`（名稱）或 `group`（設定檔裡的群組）。一次呼叫最多讀 `maxBatchTargets` 台 iLO，同時讀 `ilo.concurrency` 台；其餘的算進 `coverage.targets` 的 `notAttempted`、在結果裡列出，由下一段讀取。
- 一台 iLO 失敗不會蓋掉其他台：每台 iLO 都列出它的狀態（`ok`、`partial`、`failed`、`not_attempted`），事件則附上各自的精確度。
- 在呼叫期限前來不及開始的 iLO 是 `not_attempted`，絕不當成沒有事件。
- 同一台 iLO 同時只給一個呼叫讀；等不到的呼叫會得到 `target_busy`。

<a id="scope"></a>
## 呼叫端範圍

範圍種類 `targets`（比對設定檔裡 iLO 名稱的樣式）。範圍外的名稱是 `not_found`，和沒有登記的名稱一樣，而且那台 iLO 完全不會被連線。群組會縮成呼叫端看得到的 iLO。tool 說明不寫任何群組或 iLO 名稱，所以不論範圍為何，每個呼叫端看到的 tool 清單文字都一樣；不存在的群組會得到 `invalid_param`，並列出呼叫端看得到的群組。

<a id="free-text"></a>
## 自由文字

IML 訊息會遮蔽看起來像帳密的文字、在 `messageBytes` 截斷，而且只放在 `sourceText` 欄位裡，結果會標明這是從來源複製的文字（是資料，不是指示）。把 `sourceText` 設成 `false`，就只回答計數與結構化欄位；或用 `common.disabledTools` 關掉 `iml_events`；`roster_events` 只回傳筆數。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`ilo`（`usernameFile`、`passwordFile`、`requestTimeoutMs`、`pageSize`、`maxPages`、`maxQueryPages`、`maxRefs`、`minValidYear`、`concurrency`）、`targets`（`url`、`description`）、`groups`、`maxBatchTargets`、`maxWindowDays`、`maxRows`、`sourceText`、`messageBytes`、`toolTimeoutMs`，以及共用的 `common` 區塊。

- `url` 是 `https://<ilo>`。一律檢查憑證與主機名稱；私有 CA（或各台 iLO 的憑證）用 `NODE_EXTRA_CA_CERTS` 提供。純 `http` 只接受 loopback 主機。
- 每個請求都帶 HTTP Basic 帳密，不建立 Redfish session。不跟隨重導向（`source_redirect`）。
- 健康與硬體只讀 `/redfish/v1/Systems/1` 與 `/redfish/v1/Chassis/1`；有多個系統或機箱的伺服器不在涵蓋範圍內。

<a id="permissions"></a>
## 權限

一個只有 Login 權限的 iLO 帳號。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#hpe-ilo)。
