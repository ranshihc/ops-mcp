# vmware-vcenter

[English](README.md) | 繁體中文

透過 vSphere API（pyVmomi）讀取一台 VMware vCenter 的唯讀 MCP server。它回答 vCenter 現在看到的狀態（VM、主機、叢集、datastore），以及 vCenter 仍保留的事件與工作紀錄。呼叫端與模型只給名稱與時間窗，從不寫查詢。

<a id="tools"></a>
## Tool

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `resolve_vm` | 某個名稱、FQDN、guest 主機名稱、IPv4 位址、VM id 或 instance UUID 指的是哪台 VM | `vm` |
| `vm_state` | 一台 VM 的電源、連線與健康狀態、VMware Tools、guest 名稱與位址、CPU 與記憶體大小及使用量、已執行時間（`uptimeSeconds`、`upSince`）與 `bootTime`、所在主機與叢集 | `vm` |
| `vm_location` | 一台 VM 現在所在的主機、叢集與 datastore | `vm` |
| `host_state` | 一台 ESXi 主機的連線、電源、維護與健康狀態、硬體、CPU 與記憶體使用量、開機時間與 VM 數 | `host` |
| `host_vms` | 一台 ESXi 主機現在上面的 VM：名稱、電源狀態、guest 名稱、位址、CPU 與記憶體大小；範本不列入 | `host`、`powerState`、`limit`、`cursor` |
| `cluster_summary` | 一個或全部叢集的 DRS 與 HA 設定、主機狀態、VM 數、CPU 與記憶體總量及使用量 | `cluster` |
| `datastore_usage` | 容量、可用空間、已用與已配置百分比，最滿的排前面；只查一個 `datastore` 時另列掛載它的主機和放在上面的 VM（最多列 200 台；有 VM 沒回它用哪些 datastore，或掛載主機、列出的 VM 有欄位沒讀到時，回答是 partial）；給 `minUsedPercent` 時只列已用百分比至少這麼高的 datastore | `datastore`、`cluster`、`minUsedPercent`、`limit`、`cursor` |
| `recent_vm_moves` | 時間窗內的遷移（手動、DRS、relocate）、HA 重啟、開機、註冊、建立、移除與改名，舊的在前 | `window`、`vm`、`cluster`、`host`、`limit`、`cursor` |
| `recent_tasks` | 時間窗內排入的 vCenter 工作，舊的在前：做了什麼、對哪個物件、誰做的、狀態與錯誤 | `window`、`vm`、`host`、`state`、`limit`、`cursor` |

<a id="now-and-history"></a>
## 現況與歷史

- 前七個 tool 一次讀完目前的清冊（在 container view 上用一個 property collector 分頁讀取）。vCenter 沒回的屬性為 `null`，結果為 `partial` 並寫明原因。
- `recent_vm_moves` 與 `recent_tasks` 用 vCenter 的歷史 collector 讀取時間窗 `[start, end)`，依 vCenter 保存的順序，舊的在前列出。collector 每批最多讀 `events.maxRead` 筆，每批都從最後讀到的那一筆之後開始（同一毫秒的多筆也一樣）。一次呼叫會一批接一批讀下去，遇到整批都沒有呼叫端可看的紀錄也照樣往後讀，直到這一頁湊滿 `limit` 筆、越過時間窗結尾、vCenter 沒有更多，或這次呼叫的時間快用完。這時 `nextCursor` 從最後讀到的那一筆之後接著讀，所以一路翻頁會拿到時間窗內的每一筆，各一次，不論有多少筆。要找最近一筆，請一路跟著 `nextCursor` 讀到最後一頁，或改問較短的時間窗。
- 游標保存第一頁的時間窗，所以相對時間窗（`{"last": "24h"}`）翻頁時不會移動。游標裡的讀取位置經過加密，因為最後讀到的那一筆可能是呼叫端看不到的；結果的文字只會提到已交付的紀錄。
- 因為這次呼叫的時間快用完而結束的頁（包括某一批沒有及時回應）為 `partial`（`truncated.byTime`），會保留之前讀到的紀錄並給 `nextCursor`。連續三次呼叫都一筆沒讀到，翻頁就結束、不再給游標，結果會寫出時間窗裡可能沒讀到的區段。翻頁期間 vCenter 刪掉了舊紀錄（包括全部清空）時，之後每一頁直到最後一頁都是 `partial`，並寫出可能缺漏的區段。
- 翻頁會讀到已讀位置之後的紀錄。vCenter 之後才補進、時間卻比已讀位置早的紀錄，正在進行的翻頁不會讀到。
- vCenter 只在保留期限內保留事件與工作。時間窗開始得比 vCenter 還留著的最舊一筆早，或 vCenter 一筆紀錄都沒有時，結果為 `partial`。看得到所有叢集的呼叫端（`"*"`）也會拿到最舊一筆的時間（`time.dataRange.first`）；其他呼叫端拿到 `null`，文字也不寫時間，因為那一筆可能是他們看不到的。
- 時間窗超過 `events.maxWindowDays` 會被拒（`window_too_long`）。看得到所有叢集的呼叫端，拒絕訊息還會寫出 vCenter 從什麼時候開始保留這類紀錄（`vCenter keeps history only from <time>`，或一筆都沒有），這是多查一次最舊那一筆得到的；這一查失敗或來不及時，訊息就只有原本那句。其他呼叫端一律只拿到原本那句、也不會多查，理由同上。
- `recent_vm_moves` 的每筆事件都有 `role`：`landing`（VM 現在在 `host` 上）、`created`（VM 在那裡產生）或 `identity`（被移除或改名）。已經不存在的 VM 也可以用它當時的名稱查。
- `host_vms` 列出一台主機現在上面的 VM，依名稱排序。範本不列入，結果會寫明有幾個。vCenter 沒回的資料不當成「不在這台主機」或「不是這一類」：vCenter 沒回範本旗標或電源狀態（或回的不是已定義的狀態）的 VM 不列入，沒回所在主機的 VM 可能就在這台主機上。結果為 `partial`，數量是下限，文字寫明受影響的 VM 數。只能看部分叢集的呼叫端改得到一則固定說明，不論 vCenter 對叢集外的 VM 回了什麼，內容都相同。
- `recent_vm_moves` 帶 `host` 時，保留以 `host` 或 `sourceHost` 指名這台主機的事件。沒有指名主機的事件，或沒有指名 `sourceHost` 的遷移，可能與這台主機有關；會保留並標 `hostUnknown: true`。計數是已確認與這台主機有關的事件數；讀到任何標記事件時為下限，文字寫明有幾筆，之後每一頁都持續說明。事件只以名稱指名主機，所以 vCenter 沒回名稱的主機會得到 `failed`，而不是一份沒篩選的歷史。已經不在 vCenter 的主機可以用它原來的名稱查；不在清冊裡的 id 或位址為 `not_found`。主機與 VM 以第一頁為準（以 id，事件則以名稱）：翻頁期間主機改名、失去名稱或離開清冊時，之後的頁面繼續用它在第一頁的名稱與同一台主機目前的名稱比對，結果為 `partial`、計數為下限，並寫明變了什麼；查詢文字之後改指另一台主機或 VM 時不會改用它，結果也會說明。事件在 vCenter 有提供時帶主機 id（`hostId`、`sourceHostId`），以 id 為準；只以名稱指名主機、而該名稱現在被清冊中另一台主機使用的事件無法歸屬，標 `hostUnknown: true`；翻頁期間曾看到被另一台主機使用的名稱，在其餘翻頁中一律如此，即使那台主機之後放棄該名稱或所問主機自己改了名稱；超過四個這樣的名稱後，只靠名稱命中的事件一律無法歸屬。
- `datastore_usage` 給 `minUsedPercent` 時，只列 `usedPercent` 大於或等於它的 datastore，一樣最滿的排前面，游標也記住這個值。現在的已用百分比不明的 datastore 不列（沒有回報可用空間，或不確定可以存取——無法存取或沒讀到：vCenter 留著的是最後一次看到的值）：結果寫明少列了幾個、為 `partial`，數量是下限。給了 `cluster` 時，判斷不了是否屬於這個叢集的 datastore（vCenter 沒回掛載它的主機，或它的某台主機屬於哪個叢集）也不列，回答為 `partial`、數量是下限；受限的呼叫端收到同樣的說明，但不含名稱和數量，因為那個 datastore 可能不在它的叢集裡。沒有任何 datastore 達到這個值時，回答是 `ok`、沒有列，並寫出最滿的那個 datastore 和它的已用百分比。找不到 `cluster` 時，訊息列出呼叫端看得到的叢集（最多 20 個，再多就說還有幾個）。
- `vm_state`（rc.20）：`uptimeSeconds` 是 vCenter 回報的 VM 已執行時間（`summary.quickStats`），`upSince` 是觀察時間減去它的估計值（只在 VM 開機中且有 uptime 時給）。`bootTime` 是 vCenter 最後一次記錄 VM 開機的時間。在真實 vCenter 上，許多 VM 的兩者相差好幾週，`bootTime` 那時沒有開機、重新啟動或搬移事件。兩者相差超過一天時，一條限制寫出相差幾天、哪個較晚，並說明 vCenter 沒有 guest 系統重新啟動的紀錄，所以兩者都要給；句子只寫欄位名稱、不寫時間，也不推斷原因。
- 找不到 VM（`not_in_inventory`）時，訊息會提醒這裡只查 VM，datastore 用 `datastore_usage`、叢集用 `cluster_summary` 查。
- 比 vCenter 保留期限更早的位置，請用清冊歷史（例如 `inventory-sql` 的 `location_history`）。

<a id="scope"></a>
## 呼叫端範圍

範圍種類為 `clusters`（叢集名稱 pattern）。`"*"` 看得到所有叢集、不在叢集裡的主機與其上的 VM。較窄的 pattern 只看得到符合的叢集、其中的主機與 VM、它們的 datastore，以及這些物件的事件與工作。範圍外的 VM 回 `not_found`，跟不存在的 VM 一樣。`vm_location` 只列出呼叫端看得到的 datastore，而且每台 VM 都用同一句話說明。

<a id="free-text"></a>
## 自由文字

`recent_tasks` 會回傳失敗工作的錯誤訊息，遮蔽看起來像憑證的文字，並截在 `freeText.maxBytes`。`freeText.taskMessages: false` 會關掉訊息（錯誤類型仍保留）。事件訊息從不回傳；事件只以固定欄位提供。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`vcenter`（`url`、`userFile`、`passwordFile`、`caFile`、`timeoutMs`、`idleLogoutSeconds`）、`events`（`maxWindowDays`、`maxRead`、`pageSize`）、`freeText`、`maxPageRows`、`toolTimeoutMs`，以及共用的 `common` 區塊。

- `url` 為 `https://<vcenter>[:port]`，不含路徑。一律檢查憑證與主機名稱；私有 CA 放在 `caFile`（PEM）。純 `http` 只接受 loopback 主機（本機模擬器）。
- 一個 server 只讀一台 vCenter。session 會重複使用；vCenter 結束 session 時重新登入一次；`idleLogoutSeconds` 內沒有呼叫就登出。
- **登入被拒就停。** 帳號可能和其他程式共用，vCenter 的帳號登入失敗太多次會被鎖。所以 vCenter 第一次拒絕登入（密碼錯誤或過期，重新登入時也一樣），伺服器就不再登入：之後不再嘗試登入；在伺服器重新啟動之前，每個 tool 都回 `failed`、`source_auth_rejected`。`/healthz` 會用 `sourceCredentialsRefusedAt` 顯示被拒絕的時間。帳號沒有某項權限而讀不到，不算登入被拒：回 `source_permission_denied`，伺服器不會停。先修好帳號或密碼檔，再重新啟動伺服器。

<a id="permissions"></a>
## 權限

使用內建 Read-only 角色的 vCenter 帳號。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#vmware-vcenter)。
