# kubernetes

[English](README.md) | 繁體中文

唯讀的 Kubernetes MCP server，透過 Kubernetes API 回答叢集「現在」回報的 pod、deployment、事件、節點與目前資源用量。呼叫端與模型只用設定檔裡的叢集代號指定叢集，不給位址。

<a id="tools"></a>
## 工具

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `list_pods` | 一個 namespace 的 pod：階段、就緒容器數、重啟次數、節點、啟動時間、擁有者、等待或結束的原因（例如 `CrashLoopBackOff`、`OOMKilled`） | `cluster`、`namespace`、`phase`、`label`、`limit`、`cursor` |
| `pod_detail` | 單一 pod：容器（映像、狀態、上次狀態、requests 與 limits）、init 容器、conditions、volume 種類、labels | `cluster`、`namespace`、`pod` |
| `pod_logs_tail` | 單一容器 log 的最後幾行，遮蔽並截斷（自由文字工具，預設開啟） | `cluster`、`namespace`、`pod`、`container`、`lines`、`previous` |
| `deployments` | desired、ready、available、updated 與 unavailable 副本數、rollout 狀態、conditions、映像 | `cluster`、`namespace`、`label`、`limit`、`cursor` |
| `events` | 時間窗內的事件，新的在前（預設 1 小時），可依類型或物件篩選 | `cluster`、`namespace`、`type`、`object`、`window`、`limit` |
| `node_status` | 節點就緒狀態、不正常的壓力 condition、角色、kubelet 版本、容量與可分配量、taints | `cluster`、`node`、`limit`、`cursor` |
| `resource_usage` | 依目前 CPU 或記憶體用量排名的 pod 或節點，來自 metrics API | `cluster`、`kind`、`namespace`、`sort`、`limit` |

<a id="read-only"></a>
## 它對叢集送出什麼

- 只有 `GET`：pod、`pods/log`、deployment、事件與節點的 list 與 read，以及 pod 與節點的 metrics API（`metrics.k8s.io`）。唯一和 API 溝通的程式是用戶端模組（`src/client.ts`）；它引入套件的 `CoreV1Api`、`AppsV1Api` 與 `Metrics`，只呼叫十一個讀取方法。程式裡沒有 exec、attach、port-forward、proxy、patch、delete、secrets、configmaps 或 watch 的路徑，並有測試讀原始碼證明這點。
- 測試另外對一個「什麼寫入都接受」的假 API（權限過大的帳號）執行並記錄每個請求：到達的只有上面列的 `GET` 路徑。
- selector 由程式建立：phase 變成 `status.phase=<phase>`，label 經語法檢查後變成 `<key>=<value>`；呼叫端不能給 selector、路徑或欄位名稱。叢集、namespace、pod 與容器名稱在送出任何請求前先照 Kubernetes 語法檢查。
- API server 憑證一律檢查：用 `caFile`（或 `NODE_EXTRA_CA_CERTS`）給 CA；沒有關閉檢查的設定，設定檔載入時也會拒絕純 http。
- service account token 每次呼叫都從檔案重讀，輪換 token 後不必重啟。

<a id="projection"></a>
## 哪些會出去、哪些不會

只複製物件的固定欄位。絕不回傳：環境變數（值或參照）、annotations（`last-applied-configuration` 這個 annotation 內含環境變數的值）、volume 來源與內容（只給 volume 名稱與種類，不給 secret 或 config map 的名稱）、kind 與 name 以外的 owner 資訊、節點 taint 的值。映像參照的 registry 部分若帶認證會被遮蔽。

叢集自己產生的文字（pod log、condition 與容器狀態訊息、事件訊息）是自由文字：會遮蔽像憑證的值、截到 `messageBytes`（log 用 `logMaxBytes`），而且只放在 `sourceText`，結果會標明它是資料、不是指示。遮蔽是盡力而為，不是保證：哪些呼叫端能用這些工具由部署者決定。`sourceText: false` 會移除所有這類文字與 `pod_logs_tail` 工具；`disabledTools` 可逐一關閉工具。

<a id="completeness"></a>
## 怎麼讀回答

- 清單（`list_pods`、`deployments`、`node_status`）以 Kubernetes 的分頁（`limit` 與 `continue`）讀取。後面還有資料的頁會帶 `nextCursor` 與下限計數；計數只涵蓋該頁，不是整份清單。cursor 把 continue token 連同呼叫端、查詢與頁大小（`limit`）一起加密封存，所以不能拿去用在別的查詢、別的呼叫端或別的頁大小（`cursor_mismatch`：請維持相同的 `limit`）。超過 API server 保存時間（數分鐘）的 continue token 會回 `cursor_expired`：請重新從頭列。
- 被位元組上限截斷的頁，下一頁從下一個物件接續，不會漏。
- 「全部 namespace」的 pod 或 deployment 只提供給能讀該叢集每個 namespace 的呼叫端，所以清單不會被悄悄過濾掉一部分。
- `events` 最多讀 `eventsMaxScan` 筆符合條件的事件（每一頁只要求剩下的額度），再依最後一次發生的時間排序（重複事件看最後一次觀察，不是第一次）；超過就回下限計數與 `partial`。叢集只短時間保存事件（預設約一小時）：較舊時間窗得到空答案，不代表當時沒事。
- `resource_usage` 是 metrics-server 的短時間平均（約最近一分鐘），不是尖峰或歷史；沒有 metrics-server 的叢集會回 `source_error`。節點回報單一用量；pod 的用量是其各容器的合計，metrics API 缺值的 pod 顯示 `null`（絕不當成 0）並排在最後。
- `deployments` 的 `rolloutState`：`complete` 只在每個副本都是新版且 available 時成立（Kubernetes 的完成規則）；`in_progress` 表示仍有舊副本，或新版副本尚未 available（包含 pod 不健康的 deployment）；`generation_not_observed` 表示 controller 還沒看到最新的變更。`paused` 另外顯示。
- `pod_logs_tail` 只顯示最新的幾行；更舊的行存在，但不在這個答案裡。因大小被截時保留最新的行並明說。叢集先選出最後幾行，再在它的位元組上限停止，這會丟掉最新的行：文字到達該上限時，server 會改要求較少的行重讀（最多幾次，每次都只在工具期限還夠時才做；重讀逾時就放棄，回傳已收到的片段並標 `partial`，說明它是叢集送出的最後一段，不是最新的行）。行數比要求少的回答是 `partial`，並說明讀了幾行；若連最短的一次都讀不完整，回答是 `partial`、不說「最後 N 行」，並說明最新的行可能缺少。

<a id="scope"></a>
## 呼叫端範圍

兩種。`namespaces`：對 `<cluster>/<namespace>` 的 glob 樣式（例如 `prod/web-*`），所有讀 namespace 的工具都用它。`clusters`：對叢集代號的 glob 樣式，用於 `node_status` 與 `kind` 為 `nodes` 的 `resource_usage`。沒有相符授權的呼叫端會在送出任何請求前得到 `denied`。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`clusters`（`description`、`server`、`caFile`、`tlsServerName`、`tokenFile`）、`timeoutMs`、`maxRows`、`logMaxLines`、`logMaxBytes`、`eventsMaxScan`、`eventsMaxDays`、`sourceText`、`messageBytes`、`toolTimeoutMs`，以及共用的 `common` 區塊。

<a id="permissions"></a>
## 權限

只需對上列資源有讀取權的 service account。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#kubernetes) 與 `rbac/read-only.yaml` 的範例。
