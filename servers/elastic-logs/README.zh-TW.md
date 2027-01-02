# elastic-logs

[English](README.md) | 繁體中文

唯讀的 MCP server，查 Elasticsearch 裡的日誌，回答「誰在哪裡登入」（某個帳號在一段時間內成功登入了哪些主機，以及某台主機有哪些帳號登入）、主機出了什麼問題（Windows、Linux、ESXi 的錯誤與警告）、哪些虛擬機器被 vMotion 搬移過，以及一個帳號發生了什麼事（鎖定、登入失敗、密碼變更、停用與啟用）。讀 Windows 登入與 Security 事件（Winlogbeat 格式）、Windows System 與 Application 事件、Linux 系統日誌與 sshd 紀錄，以及 ESXi syslog。索引與欄位名稱都是設定；預設值用 Elastic Common Schema 與 Winlogbeat 的名稱。每一組 tool 只有在設定了對應區塊（`logon`、`events`、`accountEvents`）時才開啟。

<a id="tools"></a>
## Tools

| tool | 回答 | 主要參數 |
|---|---|---|
| `logons_by_account` | 帳號成功登入了哪些主機，每台主機的次數與最近時間；Windows 的人員登入與網路登入分開計；以及登入來自哪些位址，每個位址附上在那裡看到的電腦名稱 | `account`、`window`、`source` |
| `logons_by_host` | 哪些帳號登入了這台主機，每個帳號的次數、最近時間與來源位址；也回報這台主機在這段時間內到底有沒有送出任何紀錄，沒有送時，列出網域從它的位址驗證過的帳號。不給 `host`：這段時間的所有主機，依帳號 | `host`（可省略）、`window`、`source` |

| `host_events` | 這些主機（或所有主機）記錄了多少錯誤與警告，依等級、依主機、依訊息來源，附最新範例；也回報這些主機到底有沒有送出任何紀錄（需要 `events`） | `hosts`、`levels`、`window`、`source` |
| `vmotion_events` | 哪些虛擬機器被 vMotion 搬移，從哪裡到哪裡、誰發起、結果如何（需要 `events.esxi.vmotion`） | `window`、`vm`、`host` |
| `account_events` | 一個帳號的鎖定（以及造成鎖定的電腦）、登入失敗（依原因與來源）、密碼變更與重設、停用與啟用（以及誰做的）；不給 `account` 時列出所有帳號的鎖定與登入失敗，事件多的排前面（需要 `accountEvents`） | `account`、`window`、`kinds` |

`account` 是登入名稱：`jdoe`、`DOMAIN\jdoe` 或 `jdoe@example.local`。`window` 是 `{ "last": "24h" }` 或 `{ "start": ..., "end": ... }`（ISO 8601，要有時區），最長 `maxWindowDays`。登入類 tool 的 `source` 是 `windows`、`linux` 或 `both`（預設），`host_events` 的是 `windows`、`linux`、`esxi` 或 `all`（預設）。`hosts` 是最多 20 個主機名稱或 IPv4 位址的清單；不給就是所有主機。`levels` 是 `error`、`warning` 或兩者。`kinds` 是 `lockout`、`failed_logon`、`password_change`、`password_reset`、`disabled`、`enabled` 的任意組合。

讀好幾個來源的回答（rc.20）先放每個來源的摘要，再把各清單的列（主機、群組、帳號、位址）依來源輪流一列一列放，最後同樣輪流放單筆紀錄（範例、Linux 登入紀錄）；同一個來源內的順序不變。從上往下讀的呼叫端，會先看到每個來源，而不是先看完某一個來源的長清單。好幾個來源都會說的同一句話只說一次。

<a id="read-only"></a>
## 它對 Elasticsearch 送什麼

- 只有四種請求，沒有別的：搜尋索引（`POST /<index>/_search`）、在索引上開 point in time（`POST /<index>/_pit`）、用該 point in time 搜尋（`POST /_search`）、關閉它（`DELETE /_pit`）。測試會記錄假叢集收到的每一個請求，確認不會送出別的請求，也不會送出任何 script。
- 索引來自設定檔。請求內容由固定範本組成；呼叫端給的值（帳號、主機、時間）只是請求內容裡的一個值，絕不成為查詢文字或路徑的一部分，而且先經檢查（不得有空白、萬用字元、引號或路徑字元）。
- point in time 是一致的讀取視圖，讓同一個問題的各頁讀到同一份資料。頁與頁之間最多保留 `pitKeepAlive`（不會超過 5 分鐘），問題結束就關閉，某一頁失敗時也一樣關閉。
- **被拒絕就停。** 帳號可能和其他程式共用，目錄服務的帳號被拒絕太多次可能會被鎖。所以叢集第一次回 HTTP 401 或 403，伺服器就不再送任何請求：還在進行中的請求會取消，也不改用其他方式（不改成掃描索引，也不關閉已開的讀取視圖，由叢集自己讓它過期）。在伺服器重新啟動之前，每個 tool 都回 `failed`、`source_permission_denied`。`/healthz` 會用 `sourceCredentialsRefusedAt` 顯示被拒絕的時間。先修好帳號或角色，再重新啟動伺服器。
- 每個回答的數字在使用前都先檢查：HTTP 200、搜尋沒有逾時、每個 shard 都有回應、總數是精確值、搜尋沒有提前結束。沒通過檢查的頁不當成精確的頁。
- 一律用 HTTPS 並檢查憑證與主機名稱（私有 CA 用 `NODE_EXTRA_CA_CERTS`）；純 `http` 只接受 loopback 主機。

<a id="reading"></a>
## 怎麼讀這個回答

- **Windows**：對成功登入事件做一次彙總，計算人員的登入（登入類型 `humanTypes`，預設是主控台、解鎖、遠端桌面與快取登入），以及另外計算的網路登入（`networkType`）。系統帳號（`systemAccounts`）、電腦帳號（名稱以 `$` 結尾）與 `excludePrefixes` 在來源端就排除。總數是來源自己的精確計數。主機或帳號清單超過 `hostTerms` 或 `accountTerms`、或來源的彙總只是近似值時，會回報為「清單被截斷」：結果是 `partial`，總數仍然精確。
- **Windows，從哪裡來**（rc.16）：同一次彙總另外依 `sourceIpField`（預設 `winlog.event_data.IpAddress`）分組成 `logon_source` 列，最多 `sourceTerms` 個；值在 `noSourceValues`（預設 `-`、`127.0.0.1`、`::1`）裡或沒有值，就不算來源，另外在摘要計數。記在網域控制站上的網路登入，是網域在驗證這個帳號：來源位址才是帳號所在的地方，不是控制站。再多問一次，用這段時間從這些位址做網路登入的電腦帳號（`NAME$`，名稱加 `$`）替位址標上電腦名稱：一個位址有多個名稱時全部列出（`namesAmbiguous`；超過三個或清單是近似值時另標 `namesMore`），`[]` 是讀到了但沒有電腦帳號，`null` 是不知道（查詢失敗，或它的分組裝的登入比它數到的少）。只限某些主機的呼叫端只拿到位址、不給名稱（名稱來自其他主機的紀錄）。位址分組加上沒有來源的筆數，會依登入類型分別和總數核對，並另外數位址值的個數：位址值比登入多，表示一筆登入帶了多個位址（`sourcesOverlap`：各位址的筆數有重疊）；分組裡的登入或位址值比數到的少，表示回答缺了分組（結果是 `partial`）。
- **Windows，所有主機**（rc.16）：`logons_by_host` 不給 `host` 就讀這段時間的所有主機，依帳號列出，每個帳號附上前三台記錄主機與前三個來源位址；只限某些主機的呼叫端必須指名主機。
- **Windows，沒送紀錄的主機**（rc.16）：問的主機在這段時間沒有任何 Windows 紀錄時，`logon_from_host` 列出來源位址是它的網路登入（只看 `networkType`）的帳號（給 IPv4 就用該位址；給名稱就用它的電腦帳號登入時的位址，最多三個）。這些紀錄寫在其他主機上——寫在網域控制站是網域在驗證帳號，寫在別台是帳號從這台經網路連到那台：是誰在這台主機上工作的跡象，不併入計數；只限某些主機的呼叫端不查。問的位址在 `noSourceValues` 裡時，它不代表任何機器（`not_a_source`）。`unattributedLogons` 是不在任何帳號列裡的登入（沒有帳號值，或回答缺了分組）；`rowsOverlap` 表示有登入同時在好幾列（欄位有多個值），這些列不能相加。位址多於讀到的、帳號清單被截斷或是近似值、列有重疊、或有登入不在帳號列裡時，`complete` 是 false；電腦帳號的位址分組裝的登入比數到的少時是 `failed`，不是 `no_address`。
- **Linux**：用 point in time 一頁一頁讀出寫著 `Accepted` 的 sshd 紀錄，**每一筆都由程式自己解析**（`regex`）。只有每個候選紀錄都在同一個讀取視圖裡讀完、每一行都解析成功，次數才是 `exact`；否則是 `lower_bound`，並說明原因：開不出讀取視圖（這時改為掃描索引）、某一頁失敗、候選超過 `maxRecords`、時間用完、有一行解析不了。
- **帶網域的帳號**：Linux 的紀錄通常只寫帳號、沒有網域。問 `DOMAIN\jdoe` 或 `jdoe@example.local` 時，沒有網域、或網域寫法不同（NetBIOS 名稱與 realm 在這裡沒有對照）的紀錄只是「同名」：會列出來，但**不算**成那個人。寫著別的網域的紀錄是另一個帳號。只問 `jdoe` 時，來源端只取 `for jdoe from` 的紀錄；帶網域或 realm 寫法的紀錄就讀不到，回答會說明（改問 `DOMAIN\jdoe` 才會讀每一筆 accepted 紀錄）。
- **主機寫的網域（`accountDomains`）**：主機把網域帳號寫成 `DOMAIN\jdoe` 時（例如透過 SSSD），把這些 NetBIOS 名稱列在 `logon.linux.accountDomains`。sshd 寫日誌時會把反斜線跳脫，紀錄上寫的是 `DOMAIN\\jdoe`；程式會把它讀成 `DOMAIN\jdoe`（只還原連續兩個反斜線，其他跳脫照原樣保留）。只問 `jdoe` 時，也會讀進這些網域的 `for DOMAIN\jdoe from` 紀錄；程式只在紀錄寫的帳號是 `jdoe` 或列出網域的 `DOMAIN\jdoe`（不分大小寫）時才算，其他網域或 realm 的紀錄不算，回答會說明。問列出網域的 `DOMAIN\jdoe` 時，只讀它自己的紀錄和沒寫網域的紀錄（只算同名），比讀全部 accepted 紀錄少很多，但仍受 `maxRecords` 與時間上限限制。這時其他寫法（DNS 網域或 realm）的同名紀錄不會讀，所以計數是已讀紀錄裡確認的登入數，只是下限（`otherNotationsRead: false`）。沒寫網域的紀錄不會被當成列出的網域，因為它可能是本機帳號。
- **大小寫**：主機名稱、帳號與網域名稱不分大小寫比對（`case_insensitive` 的 term 與 prefix 查詢，需要 Elasticsearch 7.10 以上，和讀取視圖的需求相同）。Elasticsearch 只折疊 ASCII 字母，所以帶其他字母（例如帶重音的大寫）的帳號或網域，另外會用原樣、全小寫、全大寫各查一次；這類名稱的其他大小寫混合找不到。這些欄位（主機、帳號、網域）必須是存整個值的 keyword，且沒有會改變大小寫的 normalizer。
- **`jdoe@example.local` 這種帳號**：後綴不是 Windows 網域名稱，所以每個網域裡叫 `jdoe` 的帳號的 Windows 登入都只列為「同名」、不算成那個人（次數是 `lower_bound`；Windows 摘要會寫 `identityConfirmed: false`）。問 `jdoe` 或 `DOMAIN\jdoe` 時，Windows 次數維持精確。
- **來源給了總數卻分不出組**：在來源裡沒有主機或帳號值的登入會被說明（`unattributedLogons`），結果是 `partial`。缺少計數或分組的回答是來源失敗，不會當成零。
- **關閉讀取視圖**：在頁面之後、工具自己的時間內嘗試；叢集沒有回 `succeeded: true` 的關閉會說明，讀取視圖在 `pitKeepAlive` 後自己到期。同一個讀取視圖的各頁必須給出相同的來源總數，否則次數是 `lower_bound`。
- **來源裡有什麼**：`logon_observe` 說明被問的主機在這段時間內有沒有送出任何紀錄（Windows 與 Linux），或大約有多少台主機有 Windows 紀錄。沒有送出日誌的主機看起來就是沒有登入，這不能證明沒有人登入過；回答一律會這樣說。
- 結果不帶 cursor：需要讀超過 `maxRecords` 筆 Linux 紀錄的問題是不完整的，回答會要你縮小時間範圍或指定主機。

<a id="host-events"></a>
### 主機事件（`host_events`）

- 每個數字都是來源的彙總，所以不取決於程式讀了幾筆紀錄。列出的紀錄只是最新的 `detailShown` 筆範例；數字涵蓋的比範例多時，回答會說明。
- **Windows**：`channels`（預設 System 與 Application）的紀錄，且 `levelField` 的值屬於 `levels.error` 或 `levels.warning`。**ESXi**：syslog 嚴重度（`levels`：預設 0～3 是錯誤、4 是警告）；`routine` 規則列出的行不計入數字、另外計數。**Linux**：系統日誌沒有等級欄位，訊息含 `rules.error` 其中一個字就算錯誤、含 `rules.warning` 其中一個字就算警告（錯誤字優先）；含這些字的行不一定是故障，回答會說明。
- 依等級、依主機、依程序或 provider 的數字會和總數對帳：清單被截斷、只是近似值、或加起來對不上（有紀錄沒有等級、主機或群組值），都會說明並讓結果是 `partial`；總數仍然精確。缺少計數或清單的回答是來源失敗，不會當成零。
- 沒給 `hosts` 時，回答也會列出這段時間哪些主機送出過任何紀錄。給了主機時，會說這些主機一共送出幾筆紀錄（任何等級），這樣「沒有事件」和「沒有日誌」才分得開。
- 時間範圍的開頭早於 `earliestCheckDays` 天前時，會問最舊紀錄，主機條件和問題相同（所問主機的最舊紀錄；沒指名主機就是所有主機的，回答會說是哪一種）；開頭早於它的部分會說明沒有資料。
- 清單裡的事件比總數少（紀錄沒有 provider、程序或等級值）、某台主機的等級加起來對不上、主機清單被截斷、只是近似值或沒涵蓋所有紀錄，都會說明並讓結果是 `partial`；總數仍精確。
- 訊息文字（範例，以及每台 Linux 主機的最新一行）是從來源複製的：疑似憑證的文字會遮蔽、截成 `messageBytes`、只放在 `sourceText` 欄位，那是資料、不是指令。`events.sourceText: false` 就不複製文字。

<a id="vmotion-events"></a>
### vMotion 搬移（`vmotion_events`）

- 時間範圍內、元件欄位（`esxi.subField`）以 `vmotion.subPrefixes` 之一開頭、或等於 `vmotion.subTerms` 之一的 ESXi syslog 行，用一次搜尋讀出（最舊的 `vmotion.maxLines` 行），依搬移編號組成搬移：來源與目的位址、VM 資料夾名稱、誰發起、第一行與最後一行，以及結果（指名來源端的一行與指名目的端的一行都說成功才是 `succeeded`；有一行說失敗是 `failed`；其餘是 `unknown`；沒有指名任何一端的成功行不能證明哪一端，另外計數）。
- 這些行只用 `.vmx` 檔的資料夾名稱稱呼 VM（可能是改名前的名稱）；`vm` 用那個名稱比對，`host` 用來源或目的位址比對。訊息格式是 VMware ESXi 的，依在某個版本上量測到的樣子讀取：請在你用的版本上確認。
- 行數超過 `maxLines` 是 `lower_bound`（後面的搬移讀不到），回答會說明讀了幾行。選中但無法歸入任何搬移的行（沒有搬移編號，或時間讀不出來）另外計數，搬移次數因此是下界，有沒有過濾都一樣。
- 用 VM 或位址問時：行裡沒有 VM 資料夾名稱或位址組的搬移，既不能確認也不能排除；這種搬移另外列出（`matchesFilter: unknown`）、不計入、讓次數成為 `lower_bound`。開始於窗口之前或結束於窗口之後的搬移，只看得到窗口內的行（位址、VM 資料夾或結果可能缺）。

<a id="account-events"></a>
### 帳號事件（`account_events`）

- 一次彙總算出這個帳號每一種事件的次數（精確，來自來源），並且每一種列出最新的範例與主要原因與來源：登入失敗依原因（子狀態碼的值不是空字串、`0x0`、`0x00000000`、`0`（照寫入的值比對，不分大小寫，不去空白）就用它，否則用狀態碼，附意思；保留原始代碼）、來源位址與工作站；鎖定依造成鎖定的電腦；變更依誰做的。不複製訊息文字。
- 密碼變更與重設（4723、4724）每次嘗試都會寫，失敗的也會寫：次數是嘗試，每筆依來源的 `outcomeField`（ECS `event.outcome`）標成功（`success`）、失敗（`failure`）或未知；其他值或沒有欄位都維持未知。成功與失敗的次數來自來源的兩個固定條件、不是清單，所以 `groupTerms` 不會改變它們。`doneBy` 是發起這次嘗試的人。
- 鎖定事件在網域該放的位置寫的是造成鎖定的電腦，所以鎖定事件無法檢查 `DOMAIN\jdoe`：任何叫 `jdoe` 的帳號的鎖定都列為「同名」、不計入。其他種類會檢查網域。`jdoe@example.local` 的後綴不是 Windows 網域名稱：沒有任何事件能確認是那個身分，次數是 `lower_bound`，每個事件都列為同名。
- 各種事件的次數會和搜尋到的紀錄數對帳：對不上時，來源的分類不可信，回答是來源失敗（`source_shape`），不給任何次數。每一種事件要有自己的事件代碼（兩種共用一個代碼的設定會被拒絕）。
- 第二個問題說明這段時間哪些主機送出過任何 Security 紀錄。`domainControllers` 裡沒有送出紀錄的網域控制站會點名：它記錄的事件不在回答裡。只有主機清單沒被截斷、不是近似值、且涵蓋所有紀錄時才這樣判斷；否則不點名任何控制站，並說明。
- 帳號事件記在網域控制站與相關電腦的 Security 日誌；事件只有在記錄它的主機送出日誌時才看得到。
- 不給 `account` 時只能問 `lockout` 與 `failed_logon`（預設兩種都問；其他種類回 `invalid_param` / `invalid_enum`）。每一種的次數涵蓋所有帳號、是精確值；帳號依事件裡的名稱分組（任何網域、不分大小寫），列出事件最多的 `listShown` 個，每個帳號附鎖定次數、登入失敗次數、最後一次事件、記錄事件的主機，鎖定另附被寫成原因的電腦。不列範例：原因與來源請帶帳號再問。向來源最多讀 500 個名稱，先不分大小寫合併再排序；名稱多於讀到的時，排序只在讀到的名稱之間（`orderAmongRead`，並用限制說明）。事件裡沒有帳號名稱的筆數照樣算進各種次數，另以 `unattributedEvents` 列出；有這種事件、清單被截斷、或主機／電腦清單被截斷時，結果是 partial。最後一次事件時間取所有命中事件的最大值。

<a id="scope"></a>
## 呼叫端範圍

範圍種類 `logsources`：`windows`、`linux` 與 `esxi`。沒有其中一個的呼叫端讀不到那個來源：問題讀好幾個來源時（預設的 `both` 或 `all`）只讀允許的來源，其餘回報為未嘗試（`partial`）；指名要那個來源則是 `denied`。`account_events` 需要 `windows`，`vmotion_events` 需要 `esxi`。

範圍種類 `hosts`：主機名稱（glob 樣式）。只限某些主機的呼叫端只能對那些主機問 `logons_by_host`，**不能**問 `logons_by_account`（那個回答會列出無法隱藏的主機）；兩者都回 `denied` / `scope_not_granted`。對這種呼叫端，主機只用完整名稱（不分大小寫）比對，不會當成更長名稱的第一段，而且必須用名稱問、不能用位址；回答因此碰不到範圍沒檢查過的名稱。`host_events` 也一樣：這種呼叫端必須指名主機（不給主機是 `denied`）。`vmotion_events`（一次搬移涉及兩台主機）與 `account_events`（回答會列出主機）對只限某些主機的呼叫端是 `denied`。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`elastic`（`url`、`apiKeyFile`，或 `usernameFile` 加 `passwordFile`、`requestTimeoutMs`、`maxResponseBytes`）、`logon.windows`（`index` 與欄位名稱與值：`timeField`、`eventField`、`event`、`accountField`、`domainField`、`logonTypeField`、`hostField`、`ipField`、`humanTypes`、`networkType`、`systemAccounts`、`excludePrefixes`、`hostTerms`、`accountTerms`、`sourceIpField`、`noSourceValues`、`sourceTerms`）、`logon.linux`（`index`、`timeField`、`hostField`、`ipField`、`messageField`、`accountPhrase`、`accountDomains`、`regex`、`pageSize`、`maxRecords`、`pitKeepAlive`）、`events`（`windows`、`linux`、含 `vmotion` 的 `esxi`，以及 `detailShown`、`messageBytes`、`hostTerms`、`groupTerms`、`earliestCheckDays`、`searchTimeoutMs`、`sourceText`）、`accountEvents`（`index`、欄位名稱、`channel` 與每一種事件的事件代碼）、`domainControllers`、`maxWindowDays`、`listShown`、`toolTimeoutMs`，以及共用的 `common` 區塊。`logon`、`events`、`accountEvents` 至少要有一個；沒有對應區塊的 tool 組不會提供。

- 帳號欄位與登入類型要對應成 `keyword` 欄位（Winlogbeat 就是這樣）；Linux 的 message 要是 text 欄位。
- 事件類 tool 的等級欄位（Windows level、ESXi 嚴重度）、channel、provider，以及主機與元件欄位也必須是 `keyword` 欄位。ESXi 的元件欄位（`esxi.subField`）不是 ECS 欄位：請填你的管線實際寫入的欄位名稱，或不開 `vmotion_events`。`search` 會帶 `searchTimeoutMs` 的 `timeout`；被它截斷的回答不是精確頁。
- `domainControllers` 填網域控制站的主機名稱（第一段）：在這些主機上的列會被標記，因為控制站看到的是網域帳號的登入，不只是自己的。
- `regex` 需要三個擷取群組：方式、帳號與來源位址。只比對每則訊息的前 2000 個字元。
- `toolTimeoutMs` 至少 4 秒：Linux 的讀取會從中留 3 秒給頁面之後的問題（來源裡有什麼、關閉讀取視圖）。時間不夠時讀取會停下來，回答會說明。

<a id="permissions"></a>
## 權限

一把 API key（或一個使用者），對設定的索引有 `read` 與 `view_index_metadata` 索引權限，沒有任何叢集權限。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#elastic-logs)。
