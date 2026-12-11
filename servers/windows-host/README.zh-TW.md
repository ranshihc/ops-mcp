# windows-host

[English](README.md) | 繁體中文

Windows 主機的唯讀 MCP server，經 WinRM 連進 JEA 端點。它回答主機「現在」回報的開機時間與負載、Windows 服務、磁碟區使用量、已安裝更新，以及 System 與 Application 事件記錄。呼叫端與模型只用設定檔裡的主機名稱，不用位址。

<a id="tools"></a>
## 工具

每個 tool 都收 `hosts`（已登記主機名稱的清單）或 `group`（已登記的群組），以及 `cursor`。一次呼叫會同時讀它的各台主機；一台失敗不會蓋掉其他台。

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `uptime` | 每台主機開機多久、何時開機，目前處理器負載、記憶體、OS 版本、是否有待處理的重新啟動，以及主機時鐘與我們的差 | `hosts`、`group`、`cursor` |
| `services` | 處於某個狀態（預設 `problem`：設為自動啟動但沒有在執行）的 Windows 服務，含啟動模式與結束碼，以及各狀態的數量 | `hosts`、`group`、`state`、`name`、`cursor` |
| `disk_usage` | 本機磁碟區：容量、已用與可用位元組、使用百分比，最滿的排最前 | `hosts`、`group`、`min_used_percent`、`cursor` |
| `installed_updates` | 最多 20 個指定更新（KB 編號）是否已安裝與何時安裝，或最近 N 天安裝的更新 | `hosts`、`group`、`kbs`、`since_days`、`cursor` |
| `event_log_summary` | 時間窗內某等級（含更嚴重）的 System 或 Application 事件：依等級、來源與事件編號的筆數，以及最新的幾則訊息（自由文字工具，預設開啟） | `hosts`、`group`、`log`、`window`、`level`、`provider`、`cursor` |

<a id="read-only"></a>
## 它對主機送什麼

- 只有一件事：對設定檔指定的 JEA 端點（預設 `opsmcp.readonly`）開一個 PowerShell 遠端連線，執行五個固定函式之一，參數是固定格式。用戶端模組（`src/ops_mcp_windows_host/client.py`）是唯一跟主機講話的程式；它從固定的表組出呼叫，對函式庫只用「帶端點名稱的 runspace pool」與「一個命令加它的參數」：沒有腳本文字、沒有自由的命令列。測試讀它的原始碼，並把每個呼叫記錄在一個「收到什麼就執行什麼」的假主機上：到得了的只有固定格式。另一個測試用真正的函式庫證明端點名稱確實出現在線路上的第一個要求裡（函式庫會悄悄忽略放錯位置的設定，所以這點是檢查出來的，不是假設的）。
- 一律用 HTTPS 並檢查憑證（私有 CA 以 `winrm.caFile` 提供）；沒有關掉這兩件事的設定。只連已登記的主機；沒登記的名稱，或不在呼叫端範圍內的名稱，得到同樣的拒絕、也不會被連線。
- 主機上能執行什麼，由主機那邊決定，不是這裡：JEA 端點（`remote/OpsMcpRead.psrc` 與 `remote/Register-OpsMcpEndpoint.ps1` 產生的 session 檔）只顯示五個函式、沒有別的，用 `NoLanguage` 模式，只給一個群組的成員，以非系統管理員的虛擬帳號執行。每個函式參數都經過驗證（集合、樣式或範圍）：不能要求 Security 記錄，服務名稱只是萬用字元樣式。測試把這些檔案和用戶端的表對照，並在 Windows 上真的執行這些函式。
- 主機回導（redirect）一律不跟隨（回答是 `source_redirect`）：函式庫把每個要求交給 Requests，而 Requests 預設會跟隨回導，所以用戶端在工作階段的連線轉接器上（在驗證往返之下，驗證往返會直接呼叫轉接器）放一道守衛，在讀回應內容之前就拒絕回導。每台主機可用的時間（連線用 `connectTimeoutMs`、操作用 `commandTimeoutMs`，都在整個呼叫的時間之內）是一個期限，涵蓋函式庫的每個要求、重試與輪詢，每次等待都縮到剩餘的時間；到期限時回答是 `timeout`，期限之後才回來的答案不採信。回應本文由守衛自己分段讀取，每一段都在剩餘時間內（主機一直慢慢送資料也超不過期限）。每台主機的讀取在自己的執行緒裡跑，呼叫端只等到期限（再加四分之一秒）：函式庫的阻塞呼叫無法從外面切斷，所以它之後做的事在下一個要求時被拒絕，這台主機在同一批裡占的名額立刻釋出。呼叫端不再等待時，會切斷該主機的連線（對 socket 做 shutdown 與 close，卡在上面的等待會立刻以錯誤結束；只關閉 session 只會清空連線池，進行中的請求照常繼續），執行緒因此結束並歸還名額。連線從 socket 建立的那一刻起就讓守衛知道，所以還在建立中的連線（TLS 握手進行中）也會被切斷；切斷之後、或主機的期限之後才建立好的連線，在建立好時就被切斷，不會被使用。401 的本文不由守衛讀：函式庫的認證要在讀那個本文之前，先從連線取憑證做通道繫結。還在收尾的執行緒有計數（太多時新的讀取被拒絕）；遠端工作階段在那個執行緒裡用一段固定的短時間結束，時間到時會切斷連線並關閉 session，就算 runspace 沒有關閉也一樣。本服務不使用 proxy：函式庫會把行程環境的 proxy 變數帶進 session，守衛把它關掉（守衛的 session 不看環境、沒有 proxy，呼叫轉接器時也不帶 proxy），因為經 proxy 的連線是由守衛不認得的連線池建立，無法切斷。
- WinRM 密碼每次連線從檔案讀取，所以換了密碼不用重啟。Kerberos 靠行程的環境變數運作：服務自己設定 `KRB5_CLIENT_KTNAME`（有 keytab 時的 keytab）與 `KRB5CCNAME`（記憶體內的票證快取），取代容器環境原有的值，同一個行程裡出現第二組 keytab 或快取就拒絕。已取得的票證在到期前會繼續使用，所以換了 keytab 或密碼，要到下一張票證才生效，重啟後則立刻生效（函式庫在這裡的實際行為，在真實網域驗收時讀回）。

<a id="host-side"></a>
## 主機上要設定什麼

一個端點、一個群組、一個帳號。細節與理由見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#windows-host)。

- 一個 HTTPS 的 WinRM 接聽（預設連接埠 5986），憑證要寫本服務用的位址。
- 端點由本機系統管理員用 `remote/Register-OpsMcpEndpoint.ps1 -ReaderGroup <group>` 註冊一次（它在改任何東西前會先詢問、支援 `-WhatIf`，而且除非加 `-NoServiceRestart`，否則會重啟 WinRM 服務）。它會印出角色檔的檢查碼；記下來，每次異動後比對。
- 本服務的帳號（網域帳號，或用 NTLM 的本機帳號）放進那個群組，不需要別的：不需要系統管理員或遠端管理群組。

<a id="projection"></a>
## 什麼會出去、什麼不會

只回固定欄位：每個函式只印幾個欄位，server 只複製那些。絕不回傳：位址、連接埠、帳號名稱、處理序清單、登錄值、檔名、訊息以外的事件資料。事件訊息是自由文字：會遮蔽像憑證的值、截到 `messageBytes`，只放在 `sourceText`，結果會標明那是資料、不是指令。`sourceText: false` 會把它們拿掉、保留筆數。遮蔽是盡力而為、不是保證：哪些呼叫端能用 `event_log_summary` 由部署者決定。

<a id="completeness"></a>
## 怎麼讀回答

- 每台主機有自己的一列（`status` 是 `ok` 或 `failed`，附原因碼）；任何一台失敗或沒讀到，結果就是 `partial`。`source_auth_rejected`、`source_tls_failed`、`source_unreachable`、`timeout`、`source_permission_denied` 與 `source_schema_mismatch`（主機上的端點是別的版本，或拒絕某個格式）能區分各種情況。
- 一次呼叫最多讀 `maxBatchTargets` 台主機；`nextCursor` 用同樣的引數接續同一個問題。會預留時間給回答：太慢的主機只賠它自己那一列，不賠整個回答。一次呼叫的各列放不進回應大小上限時，放得下的主機先交付，`nextCursor` 讀其餘；單獨一台就太大的主機列會縮短它的清單再交付並說明（`detailCut`），所以一個群組不會被切斷在接續之外。
- `services`：符合條件卻讀不懂的服務會計入 `unreadableRows`，回答是 `partial`。數量涵蓋主機回報的每個服務。`problem` 是設為自動啟動但沒有在執行的服務；其中有些是設計上就會停（延遲啟動還沒跑、自己結束的服務），所以要看結束碼與啟動模式，不是只看清單。每台主機最多列 `maxRows` 個服務，回答會說有多少沒列。
- `disk_usage`：只有本機磁碟區；沒有磁碟機代號也沒有資料夾的磁碟區（復原分割區）只計數、不列出。已掛載但沒回報容量的磁碟區計入 `volumesWithoutSizeData`，回答是 `partial`；主機只送來部分清單時（`sourceListCut`），`volumesMatching` 是下限。
- `installed_updates`：只有 Windows 保存的已安裝更新清單（`Win32_QuickFixEngineering`）。它不會說有哪個更新缺少，也不列出每一種更新；找不到某編號是「不在那份清單裡」，不能證明「沒有安裝」。主機只送來部分清單、或有讀不懂的列時，找不到的編號是未知（`installed: null`）；沒有安裝日期的更新無法歸入某段期間，所以近期清單會說明（`updatesMatchingIsLowerBound`）。
- `event_log_summary`：每台主機讀時間窗內最新的 `eventsMaxEvents` 筆事件；到上限時筆數是下限，回答會說明（依主機送來的筆數判斷，在這裡套用時間窗之前）。主機只收整秒，所以向它要的是向外取整到整秒的時間窗，再在這裡用精確的時間窗逐筆檢查，精度是主機給的精度（100 ns）。訊息名額分給精確時間窗內的事件；主機讀不到的訊息會顯示成 `message` 為 null（`messageUnavailable`），不是空白文字，回答是 `partial`。`nextCursor` 沿用第一次呼叫的時間窗。事件記錄只保留它的大小允許的量，所以較舊時間窗的空回答說明不了當時發生什麼；主機上不存在的來源（`provider`）會明說，不會當成零筆事件。

<a id="scope"></a>
## 呼叫端範圍

只有一種，`hosts`：主機名稱的 glob 樣式（例如 `win-app-*`）。群組是設定檔裡有名字的清單；呼叫端只看得到群組裡它能讀的主機。沒有符合授權的呼叫端，在任何連線之前就得到 `denied`。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`winrm`（`username`、`auth` 為 `ntlm` 或 `kerberos`、`passwordFile`、`keytabFile`、`caFile`、`endpoint`、`connectTimeoutMs`、`commandTimeoutMs`）、`hosts`（`address`、`port`、`description`）、`groups`、`maxBatchTargets`、`concurrency`、`maxRows`、`eventsMaxDays`、`eventsMaxEvents`、`eventsSamples`、`sourceText`、`messageBytes`、`toolTimeoutMs`，以及共用的 `common` 區塊。

- NTLM 需要 `passwordFile`；Kerberos 需要 `passwordFile` 或 `keytabFile`（擇一、不能兩個都給），而且主機 `address` 要是 DNS 名稱（Kerberos 票證指名主機）。容器需要該網域的 `krb5.conf`，用 keytab 的話還要 keytab 檔：都由部署者掛進去，不在映像裡。見 [deploy-docker](../../docs/zh-TW/deploy-docker.md)。

<a id="permissions"></a>
## 權限

一個只能連到 JEA 端點的專用帳號。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#windows-host)。
