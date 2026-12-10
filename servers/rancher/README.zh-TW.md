# rancher

[English](README.md) | 繁體中文

唯讀的 Rancher MCP server（v3 API）。回答 Rancher「現在」回報它所管理的叢集：狀態、專案與節點，以及單一叢集的健康概況。它不看工作負載內部：pod 與事件請用 `kubernetes` server。

<a id="tools"></a>
## 工具

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `clusters` | 呼叫端可讀的叢集：狀態、provider、Kubernetes 版本、節點數、容量、可分配與已請求的 CPU／記憶體／pod 數、不健康的 conditions | `limit`、`cursor` |
| `projects` | 單一叢集的專案（名稱、狀態、建立時間） | `cluster`、`limit`、`cursor` |
| `nodes` | 單一叢集的節點：狀態、角色、kubelet 版本、OS、位址、容量、可分配與已請求量、不健康的 conditions | `cluster`、`limit`、`cursor` |
| `cluster_health` | 一個叢集一次回答：狀態與 conditions、各狀態的節點數、不是 active 的節點、已請求量佔可分配量的比例、不健康的元件，以及 `attention` 清單 | `cluster` |

<a id="read-only"></a>
## 它對 Rancher 送出什麼

- 只有對三個集合的 `GET`：`/v3/clusters`、`/v3/projects` 與 `/v3/nodes`，篩選只用 `name` 與 `clusterId`，分頁參數只用 `limit` 與 `marker`。用戶端模組只有一個方法固定的請求函式、沒有其他路徑，測試對一個接受寫入的假 Rancher 記錄每個請求。
- 叢集用名稱指定。名稱經檢查後當作 `name` 的值送出；Rancher 回答的 id 經語法檢查後才用於 `clusterId`。呼叫端不能給路徑、id 或篩選條件。
- 分頁由這個用戶端自己要：從 `next` 連結只取出 `marker`，再對設定的位址建立下一個請求，所以指向別台主機的連結不會被跟隨。轉址一律拒絕。API token 每次呼叫都從檔案重讀。
- `https`，並檢查憑證與主機名稱；私有 CA 用 `NODE_EXTRA_CA_CERTS`。純 `http` 只接受 loopback 主機。

<a id="projection"></a>
## 哪些會出去、哪些不會

只複製固定欄位。絕不回傳：叢集 spec 與 applied spec（可能含雲端 provider 與 registry 的認證）、annotations、agent 環境變數、answers、節點的 SSH 資料與任何 provider 設定。Rancher 自己產生的訊息文字（transitioning 訊息、condition 訊息、專案描述）是自由文字：會遮蔽像憑證的值、截到 `messageBytes`，而且只放在 `sourceText`，它是資料、不是指示。`sourceText: false` 會移除這些文字。

<a id="completeness"></a>
## 怎麼讀回答

- 每個集合都讀到最後一頁（最多 `maxPages` 頁、每頁 `pageSize` 筆）。讀不到底的清單（到頁數上限、頁面重複、後面的頁失敗）是 `partial`，帶下限計數並說明原因；已讀到的保留。第一頁就失敗則整個呼叫失敗。
- 資料列依名稱排序，用 offset cursor 對整份排序後的清單分頁；計數涵蓋所有讀到的列。
- 對不到任何叢集的名稱是 `not_found`（是關於該名稱的精確 0，不是關於 Rancher 的）；兩個叢集同名是 `ambiguous`，並列出 id。
- `cluster_health` 在 `attention` 列出 Rancher 回報的不健康項目：state 不是 `active` 的叢集、不健康的 conditions、不是 `active` 的節點、不健康的元件、與實際讀到的節點數不同的節點數。清單是空的代表 Rancher 沒回報異常，不代表工作負載沒問題。`requestedShare` 是 pod 要求的量，不是實際用量。

<a id="scope"></a>
## 呼叫端範圍

範圍種類 `clusters`：對 Rancher 顯示的叢集名稱的 glob 樣式。`clusters` 只列範圍內的叢集；指定範圍外叢集的工具會在送出任何請求前得到 `denied`。沒有 `clusters` 範圍的呼叫端會得到 `denied`。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`rancher`（`url`、`tokenFile`、`requestTimeoutMs`、`maxResponseBytes`、`pageSize`、`maxPages`）、`maxRows`、`sourceText`、`messageBytes`、`toolTimeoutMs`，以及共用的 `common` 區塊。

<a id="permissions"></a>
## 權限

一個 Rancher 使用者的 API token：全域角色唯讀，且能看到要讀的叢集。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#rancher)。
