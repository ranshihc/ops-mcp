# 給模型的建議

[English](../en/model-guidance.md)

<a id="pick-servers"></a>
## 依任務挑 server

不要把所有 server 都掛到同一個助理上。範例組合：

- 資產與位置：`inventory-sql` 加上虛擬化的 server；
- 帳號：目錄服務與日誌的 server；
- 主機健康：日誌、`prometheus-metrics` 與硬體的 server；
- 容器平台：Kubernetes 與 Rancher 的 server。

<a id="names"></a>
## 先解析名稱

問到某台指名的機器時，先呼叫 `resolve_asset`（指標類則用 `target_list`）。結果是 `ambiguous` 時，只問一句短的（「是哪一台：A 還是 B？」）；工具查得到的事不要問使用者。歷史類 tool 則在下一次呼叫帶入選定的 key（`vm_key`、`host_key`）；遇到 `matched_outside_window` 時，先問使用者指的是不是列出的某一台（它們只在其他時間用過這個名稱或位址）。

<a id="partial"></a>
## 不完整的結果

先交付已經拿到的結果，並說明缺了什麼（`partial` 與 `coverage`）；不要等到逾時。說「全部」或「沒有」之前先看 `count.precision`，談某段時間之前先看 `time.dataRange`。

<a id="measurement"></a>
## 量測

階段 4 會用本地模型量測 tool 選擇：同一批問題分別用「依任務挑的少量 tool」和「全部 server」測，記錄選對率、參數錯誤、重複呼叫與等待時間。
