# nutanix-prism

[English](README.md) | 繁體中文

透過 Prism Element v2 REST API 讀取 Nutanix 叢集的唯讀 MCP server。它回答叢集現在看到的狀態（主機、VM、叢集總量），以及 Prism 仍保留的告警與工作。呼叫端與模型只給名稱與時間窗，從不寫查詢。

<a id="tools"></a>
## Tool

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `cluster_summary` | 每個叢集的名稱、說明、AOS 版本、節點數、主機狀態分佈（維護、降級）與 VM 電源狀態分佈 | `cluster`、`cursor` |
| `host_state` | 一台或全部主機的狀態、維護模式、降級、hypervisor 與 Acropolis 連線狀態、hypervisor／CVM／IPMI 位址與 VM 數 | `host`、`cluster`、`cursor` |
| `vm_state` | 一台 VM 的電源狀態、所在主機、vCPU 與記憶體，或一台主機上正在執行的 VM | `vm`、`host`、`cluster`、`cursor` |
| `alerts` | 時間窗內建立的告警，依等級與主機計數，新的在前 | `window`、`cluster`、`host`、`severity`、`resolved`、`limit`、`cursor` |
| `recent_tasks` | 時間窗內建立的工作，新的在前：操作、狀態、時間、相關 VM 與主機、訊息 | `window`、`cluster`、`vm`、`operation`、`status`、`limit` |

<a id="element-only"></a>
## 只支援 Prism Element

- 設定檔裡每個叢集是一個 Prism Element 端點，並登記它回報的叢集 UUID（`clusterUuid`）。結果把 API 標為 `prism-element-v2`。
- 每個 tool 讀任何資料之前，都先讀 `GET /cluster` 檢查 UUID：端點回的是另一個叢集（例如誤登記的 Prism Central）就失敗，代碼 `source_identity`；因此沒有 `cluster_uuid` 的列，也能確定來自登記的叢集。每個清單裡，`cluster_uuid` 指向其他叢集的列仍然不算，結果為 `partial`。
- 目前還不支援 Prism Central（v4 API）。

<a id="lists"></a>
## 完整的清單

- 清單逐頁讀取（主機與告警用 `page` 與 `count`，VM 用 `offset` 與 `length`，每頁最多 100 筆），直到讀滿 Prism 回報的總數（`grand_total_entities`）。VM 某頁比要求的少、但總數說還有時，清單不算結束：下一頁從實際收到的筆數接著讀。
- 只有證明清單完整時，筆數才是精確值。任何一頁缺總數或總數在翻頁之間改變、收到的列比總數多、某一頁只有已讀過的列、列沒有 id，或某頁讀不到，都會讓結果成為 `partial`、筆數成為下限，並寫明原因。新的讀取第一頁就失敗時，這個叢集算失敗。
- 問題用到的欄位，若 Prism 回傳的形式本 server 讀不了（該是名稱、主機 UUID 或狀態的地方是物件或數字，或 `true` 被寫成文字 `"true"`），一律不當成「沒有」或「不是」，而是缺口：結果為 `partial`、筆數為下限，並寫明哪裡讀不了。
  - `host_state` 與 `vm_state` 的查詢：名稱、UUID 或位址讀不了、又沒有被其他欄位比對到的列，可能就是要找的資產，所以什麼都沒找到時不會回 `not_found`。帶 `host` 的 `vm_state`：開機中（或電源狀態讀不了）而所在主機讀不了的 VM，可能在那台主機上，不列出、筆數為下限；已關機且沒有主機的 VM 則是明確的「不在那台主機」。
  - 找到了、但某個狀態、旗標或數字的形式讀不了的主機或 VM：其他欄位照常交付，該欄位顯示 `null` 並列在 `unreadableFields`，結果為 `partial`。
  - 帶 `resolved` 的 `alerts`：只有真正的 `true` 或 `false` 才算數。`resolved` 是其他形式的告警，不算已解決也不算未解決，筆數是下限（跨段也是），並說明有幾筆。沒有帶這個篩選時，這類告警照樣列出，`resolved` 顯示 `null`。
  - 維護模式，`cluster_summary` 與 `host_state` 用同一條規則：Prism 的 `host_in_maintenance_mode` 為 `true`，或 `hypervisor_state` 表示進入中／已進入維護，就是在維護；旗標為 `false` 就是不在維護。Prism 對從沒進過維護的主機會把旗標留成 `null`（AOS 6.5 上看到的），所以旗標是 `null` 或沒有、而 AHV hypervisor 是正常狀態（`kAcropolisNormal`）時，也算不在維護。其他情況維護狀態不明（`maintenanceMode: null`）；`degraded` 旗標不是 `true`/`false` 時也是不明。
  - `cluster_summary`：有主機的維護或降級狀態不明時，該叢集的 `inMaintenance` 與 `degraded` 是下限（`complete: false`）。`host_state`：列出的主機有維護或降級狀態不明的，答案是部分結果。
  - 這些缺口會跟著 cursor 走：某一段列出了欄位讀不出來的主機、VM、告警或叢集摘要，後面各段（包括最後一段）會記得，維持 `partial` 並說明先前有這樣的列，不會以乾淨的 `full` 收尾。
- 帶 `operation` 的 `recent_tasks`：比對整個工作類型，不分大小寫。Prism 對同一種工作有時加開頭的 `k`、有時不加，同一個叢集裡也會兩種都有（`VmMigrate` 和 `kVmMigrate`），所以用哪一種寫法、大小寫怎麼打，都會找到兩種。`k` 是不是這個前綴，看 Prism 那邊的名稱（`k` 後面接大寫字母，或名稱本身大寫開頭）；全小寫的名稱不會被去掉或加上 `k`。結果裡的工作類型照 Prism 原本的寫法。負載平衡工作的子工作，`kLazanLBStart` 和 `LazanLBStart`（不分大小寫）都會讀。
- 多個叢集平行讀取。失敗的叢集列在 `coverage.targets`；其他叢集照常回答。

<a id="parts"></a>
## 分段讀取

- 被 `prism.maxPages`、呼叫期限或後面某頁失敗擋下的清單不會丟掉：回答帶有 `nextCursor`。用同樣的參數再呼叫同一個 tool，並把 `cursor` 設成它，就會從每個清單停下的地方接著讀（同一頁連續失敗兩次就不再提供）。
- 每段最多開始讀 8 個叢集；其餘的算進 `notAttempted`，由後面幾段讀。設定檔最多 200 個叢集，所以每個 cursor 都在 `cursor` 參數 4096 字元的上限內。
- 不帶 `host` 的 `host_state`，以及只帶 `host` 的 `vm_state`，會列出讀到的每一列：超出 `maxRows` 或回應上限的列不會丟掉，下一段從最後列出的那一列之後接著讀。各列依叢集、照 Prism 給的順序列出。帶 `host` 的 `vm_state` 先找到那台主機（必要時分段讀主機清單），之後才讀它所在叢集的 VM。
- cursor 以加密並簽章的方式，帶著每個清單停下的位置（含最後讀到那一列的短雜湊）、第一段的時間窗，以及到目前為止的計數。後段的筆數與 `cluster_summary` 的總量涵蓋到目前為止的每一段；每段列出的列只是該段讀到的。
- Prism 不提供快照，兩段之間可能有列被新增或移除。後段不只相信列號：它會在原位置找最後讀到的那一列（offset 清單先查它原本的 offset，再查前後半頁，照 Prism 實際給的筆數一頁一頁查），從它之後接著讀，所以因新增或移除而移動的列不會被跳過，也不會讀兩次；那一列不見了，讀取就停下並說明原因。列之間互換位置時仍可能漏讀或重讀，所以分成多段讀的清單，即使總數沒變，也不會是 `full` 或精確值，而且只算一段之內能證明的數：同一段裡的列以 id 區分，所以總數取（每個叢集）單一段裡最多的列數，當作下限：不是各段交付的列數合計，列也可能在兩段之間改變狀態。每個值（主機狀態、電源狀態、告警嚴重度）的數字是該值在單一段裡最多的列數，各自是觀察到的下限，加起來可能比總數大。回答會寫明哪些叢集是分段讀的。cursor 只能給同一個呼叫端、tool 與參數使用，並在 `common.cursorTtlSeconds` 後過期。
- `recent_tasks` 不能分段讀：Prism 一次請求就給完整的工作清單。

<a id="history"></a>
## 告警與工作

- 時間窗是依建立時間的 `[start, end)`。Prism 自己的範圍把結尾算在內，所以 tool 會再篩一次。
- 等級：`critical`、`warning`、`info`、`audit`（Prism 的 `kCritical`、`kWarning`、`kInfo`、`kAudit`）。時間窗內有其他等級的告警，或建立時間讀不出來的告警，筆數就成為下限。
- Prism 不說明告警保留多久，所以完整的告警筆數是「Prism 還保留的告警」的精確值（母體說明會這樣寫）。為了知道時間窗是否早於 Prism 還保留的範圍，完整的筆數會再查每個叢集 Prism 保留的最舊告警：多送一次不帶時間條件的 `GET /alerts`（`page` 1、`count` 100；Prism 的這份清單是新的在前，並給 `grand_total_entities`）；Prism 保留超過 100 筆時，再讀最後一頁，而且只有兩頁都是新的在前、又和總數一致時才採用。結果在記憶體裡每個叢集保留一小時（只保留成功的），只在它已經顯示時間窗開始早於最舊告警時才沿用（Prism 只會清掉舊告警，所以這仍然成立）；會判成完整的時間窗一律在這次呼叫重新讀取，因為窗內的告警可能已經被清掉。這個請求和其他請求一樣在該 Prism 的佇列排隊，被拒絕（HTTP 401 或 403）時照樣讓整個 server 停止送出請求。每個叢集的時間窗開始都不早於它最舊的告警時，`coverage.source` 是 `full`，原因說明 Prism 還保留比時間窗開始更舊的告警；某個叢集的時間窗開始得更早時，維持 `unknown`，原因寫出該叢集從何時起才有告警（更早的可能已被清掉，也可能本來就沒有）；最舊的告警查不出來時（讀取失敗、一筆都沒有、順序對不上），維持 `unknown`，原因和以前相同。筆數只是下限時不多送請求。
- `recent_tasks` 向 `tasks/list` 最多要 `prism.maxTasks` 筆工作。只有所問的每個叢集清單都完整、而且都保有建立時間不晚於時間窗開始的工作，筆數才是精確值；否則是下限，並寫出哪些叢集的清單回溯不到時間窗開始。加了 `vm` 篩選時，實體清單讀不出來的工作（不是清單、元素不是實體、VM 實體沒有 id）既不算入、也不當作「沒提到這台 VM」：限制說明會寫出筆數，筆數為下限；讀得懂但沒有該 VM 的清單才是確定不符。`alerts` 對受影響實體讀不出來的告警同樣處理：照算筆數，但不當成整個叢集層級，`host` 篩選不計入，筆數為下限。`prism.maxTasks` 預設 5000（設定允許的最大值）：Prism 的清單從舊排到新；要的筆數少於它持有的，它留下的是最新的那些（一個叢集上驗證）；這時兩個總數都等於回傳筆數，看不出被截斷。因此清單長度等於上限就視為可能被截斷：筆數是下限，結果寫出實際讀到的時間範圍。這是目前唯一看得到的截斷徵兆；別的 Prism 版本若在更短的清單處截斷、又不給任何徵兆，偵測不到，所以這不是完整性的保證（要用實際使用的版本驗證）。`prism.maxTasks` 已是最大值時，說明會寫出無法再調高。沒有 UUID 的工作不計數；清單裡不是工作的元素會被略過並寫出筆數；清單筆數多於它自己給的總數時，不當作完整；這些情況下筆數都是下限。子工作只計數（`subtasks`）；列出的負載平衡（ADS，`kLazanLBStart`）工作的子工作（Prism 不放在 `tasks/list`）會逐一讀取，每個一次請求，一次回答最多讀 `prism.maxSubtaskReads` 個（預設 20，0 為不讀），以 `subtaskRows` 回傳（VM 與搬移涉及的兩台節點；來源不說哪一台是原主機）。沒讀的或失敗的子工作會在限制說明中寫出筆數，並讓答案成為部分結果（工作筆數仍可精確）。工具剩餘時間不多時不讀任何子工作。

<a id="scope"></a>
## 呼叫端範圍

範圍種類 `clusters`（比對設定檔裡叢集名稱的樣式）。呼叫端只看得到自己的叢集；問別的叢集會得到 `invalid_param`，並列出呼叫端自己的叢集。tool 說明不寫任何叢集名稱，所以不論範圍為何，每個呼叫端看到的 tool 清單文字都一樣；`cluster_summary` 會列出呼叫端自己的叢集與說明。

<a id="free-text"></a>
## 自由文字

告警標題與訊息（填好 Prism 的 `{placeholders}`）以及工作訊息，會遮蔽看起來像帳密的文字、在 `messageBytes` 截斷，而且只放在 `sourceText` 欄位裡，結果會標明這是從來源複製的文字（是資料，不是指示）。把 `sourceText` 設成 `false`，就只回答計數與結構化欄位；或用 `common.disabledTools` 關掉 `alerts` 與 `recent_tasks`。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`prism`（`usernameFile`、`passwordFile`、`requestTimeoutMs`、`pageSize`、`maxPages`、`maxTasks`、`maxSubtaskReads`、`unverifiedTlsHosts`）、`clusters`（`url`、`clusterUuid`、`description`）、`maxWindowDays`、`maxRows`、`sourceText`、`messageBytes`、`toolTimeoutMs`，以及共用的 `common` 區塊。

- `url` 是 `https://<prism-element>[:port]`。會檢查憑證與主機名稱；私有 CA 用 `NODE_EXTRA_CA_CERTS` 提供。純 `http` 只接受 loopback 主機。
- 需要明確開啟的例外（給還在用 Prism 自己產生的自簽憑證的叢集；那張憑證上沒有主機名稱，任何檢查都過不了）：`prism.unverifiedTlsHosts` 逐一列出 Prism 主機（每一個都必須是某個 https 叢集 `url` 的主機名稱），這些主機以 TLS 連線但**完全不檢查憑證與主機名稱**。連線仍然加密，但路徑上的人可以假冒 Prism，收到每個請求都會帶的帳號密碼；server 啟動時會寫一筆警告。請優先讓憑證有正確的主機名稱；只用在可以信任、讓這個帳號這樣傳送的網路上。
- 每個請求都帶 HTTP Basic 帳密，不保留 Prism session。不跟隨重導向（`source_redirect`）。
- **被拒絕就停。** 帳號可能和其他程式共用，目錄服務的帳號被拒絕太多次可能會被鎖；而且所有叢集用同一個帳號。所以任何一個叢集第一次回 HTTP 401 或 403，伺服器就不再對任何叢集送請求：還在進行中的請求會取消；在伺服器重新啟動之前，每個 tool 都回 `failed`、`source_auth_rejected`（只有一個叢集或一個選用的讀取被拒也一樣）。`/healthz` 會用 `sourceCredentialsRefusedAt` 顯示被拒絕的時間。先修好帳號或角色，再重新啟動伺服器。伺服器也對每台 Prism 一次只送一個請求（同時進來的呼叫依序等候；不同的 Prism 仍同時讀取），所以兩個呼叫不會在第一次被拒絕之前都把帳號送出去。一個請求如果在 Prism 回答之前就逾時放棄，伺服器不知道它有沒有被拒，會接著送下一個；Prism 可能把兩個都算成登入失敗（拒絕得很慢時可能有兩次）。

<a id="permissions"></a>
## 權限

一個具有 Viewer 角色的 Prism Element 帳號。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#nutanix-prism)。
