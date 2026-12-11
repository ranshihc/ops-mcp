# 給模型的建議

[English](../en/model-guidance.md)

<a id="pick-servers"></a>
## 依任務挑 server

不要把所有 server 都掛到同一個助理上。範例組合：

- 資產與位置：`inventory-sql` 加上 `vmware-vcenter` 與 `nutanix-prism`；
- 帳號：`windows-ad` 與 `elastic-logs`；
- 主機健康：`elastic-logs`、`prometheus-metrics` 與 `hpe-ilo`，要看主機本身的狀態再加 `linux-host` 或 `windows-host`；
- 容器平台：`kubernetes` 與 `rancher`。

有幾個 server 的 tool 同名（`cluster_summary`、`host_state`、`recent_tasks`、`uptime`、`services`、`disk_usage`）。前端請把 server 名稱留在 tool 名稱前面當前綴，並在問題裡說清楚問的是哪個系統。

<a id="names"></a>
## 先解析名稱

問到某台指名的機器時，先呼叫 `resolve_asset`（指標類則用 `target_list`）。結果是 `ambiguous` 時，只問一句短的（「是哪一台：A 還是 B？」）；工具查得到的事不要問使用者。歷史類 tool 則在下一次呼叫帶入選定的 key（`vm_key`、`host_key`）；遇到 `matched_outside_window` 時，先問使用者指的是不是列出的某一台（它們只在其他時間用過這個名稱或位址）。

主機類 server（`linux-host`、`windows-host`）只讀已登記的名稱：放進 `hosts`，或用一個已登記的 `group`，不要猜名稱。兩個主機類 server 都掛著、問題又沒說那台機器是 Linux 還是 Windows 時，只問這一句。Kubernetes 與 Rancher 的 tool 有 `cluster` 參數；只有一個叢集時可以省略。

<a id="partial"></a>
## 不完整的結果

先交付已經拿到的結果，並說明缺了什麼（`partial` 與 `coverage`）；不要等到逾時。說「全部」或「沒有」之前先看 `count.precision`，談某段時間之前先看 `time.dataRange`。主機類 server 每台主機一列：失敗的主機有自己的一列和原因，其他主機照常回答，很長的群組用 `nextCursor` 接續。

<a id="dates"></a>
## 日期與期間

請把目前的日期、時間與時區放進 system prompt。模型不知道今天是幾號時，會替「昨天」「上週」編出絕對日期（本地量測看到了這個現象）；模型把期間放大（「過去 24 小時」送成 48 小時）時，回答的是另一個問題。「昨天」「上個月」這類日曆期間由前端用它知道的日期與時區組出來，以帶時區的絕對 `window` 傳入；滾動期間用相對寫法（`{"last": "24h"}`）。回答時要說實際讀了哪一段：結果裡的 `time.window.effective` 是實際查詢的窗口，`time.dataRange` 是看到的資料跨度；不要照問題的字面重述期間。

<a id="cannot-do"></a>
## server 做不到的事

這些 server 只讀。遇到要求重啟、修改、刪除、執行命令或看密碼內容時，那一部分不要呼叫任何 tool：說明沒做什麼、使用者可以怎麼做，並回答 server 答得了的部分。要說清楚查了什麼、沒查什麼，不要猜。

<a id="measurement"></a>
## 量測

想用自己的模型量測 tool 選擇，可以用 `examples/prompts/` 裡的題目檔：`stage1.json`、`stage2.json`、`stage3.json` 列出題目和預期先呼叫的 tool，`unsupported.json` 列出不需要呼叫 tool 的題目。同一批問題分別用「依任務挑的少量 tool」和「全部 server」各跑兩三次（模型的回答會有變動），記錄先選對 tool 的比率、參數錯誤、任務以外的呼叫、重複呼叫、第一個有用結果的時間與總等待時間（中位數與第 95 百分位）。檔案裡的名稱都是合成的。
