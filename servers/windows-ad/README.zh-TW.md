# windows-ad

[English](README.md) | 繁體中文

透過 LDAP 讀取 Active Directory 的唯讀 MCP server。它回答網域控制站「現在」回報的使用者帳號狀態（啟用、鎖定、密碼狀態、最後登入），依名稱找帳號，列出群組的直接成員，並顯示網域控制站本身的狀態。呼叫端與模型用設定檔裡的網域 key 指定網域，從不給位址。

<a id="tools"></a>
## Tool

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `account_status` | 一個使用者帳號是否啟用、鎖定、密碼是否過期、最後登入時間、密碼設定與到期時間；向網域的每一台控制站詢問 | `account`、`domain` |
| `account_search` | 登入名稱、使用者主體名稱（UPN）、顯示名稱或一般名稱以給定文字開頭的使用者帳號 | `query`、`domain`、`limit` |
| `group_members` | 群組的直接使用者成員，以及直接巢狀在內的群組 | `group`、`domain`、`limit` |
| `locked_accounts` | 現在被鎖住的使用者帳號（依計算出的鎖定旗標），最近鎖定的排前面，以 PDC emulator 為準 | `domain`、`limit` |
| `domain_controllers` | 每台設定的控制站：有沒有回應、主機名稱、時鐘與本服務的差距、是否擁有 PDC emulator 角色 | `domain` |

<a id="read-only"></a>
## 它對目錄送什麼

- 只有 bind（簡單綁定，用唯讀帳號）、search 與 unbind。client 模組沒有 add、modify、delete 或擴充操作的程式路徑（StartTLS 除外），測試會記錄假目錄收到的每個操作來證明。
- 每個 search 都由固定的 filter 模板組成。呼叫端給的值先檢查（帳號名稱不可有萬用字元、括號或 `=`、`,`），再依 RFC 4515 跳脫後放進模板的一個位置；沒有任何方式能傳入 filter。每個 search 都有筆數上限與固定的屬性清單（從不要求全部屬性）。
- 預設使用 TLS：LDAPS，或在一般埠上先 StartTLS 再 bind。檢查憑證與主機名稱；私有 CA 用 `NODE_EXTRA_CA_CERTS` 提供。沒有任何設定可以關閉檢查。
- 需要明確開啟的例外（給沒有憑證的控制站）：`ldap.security` 設成 `plain`，就用純 LDAP 連線，而且只連 `ldap.plainLdapHosts` 逐一列出的主機（每台控制站的主機都要列出，列出的每台也都必須是控制站）。這時 bind 名稱、密碼和所有回答都以明碼在網路上傳送，路徑上的人可以讀取或竄改，所以 server 啟動時會寫一筆警告。請優先讓控制站有憑證；只在本來就信任、可以讓這個帳號這樣傳送的網路上使用。
- 每次使用一條連線，工作完成就關閉。一個 session 只用那一條連線：兩次 search 之間連線斷了，session 就結束（`source_unreachable`）；套件自己的重新連線不會做 TLS 升級也不會 bind，一律不使用。

<a id="status"></a>
## 讀取帳號狀態

- `account_status` 向網域**每一台**設定的控制站詢問，因為鎖定與登入的值是各控制站各自保存的。回答在 `controllers[]` 列出每台控制站自己的值。
- `enabled` 來自 `userAccountControl`（第 2 位元）。`locked` 與 `passwordExpired` 只來自計算屬性 `msDS-User-Account-Control-Computed`；單看 `lockoutTime` 不能判斷（鎖定時窗過了以後它還會留著）。目錄沒有回傳的值是 `unknown`，絕不當成 `no`。
- 控制站對某個狀態看法不同時，值是 `differs`、`controllersAgree` 是 `false`，並用限制說明；不取平均也不挑一個。鎖定以擁有 PDC emulator 角色的控制站為準（`domain_controllers` 會指出是哪一台）。`locked_accounts` 讀 `lockoutTime` 有值的帳號（固定的過濾條件 `lockoutTime>=1`，用分頁控制一頁一頁讀到控制站的最後一頁，每個可讀的 OU 最多 2000 個；不送筆數上限，所以控制站若以「超過筆數上限」提早結束，會當成這台沒回應，不會把前段當成全部；超過 2000 個時數量是下限），列出計算旗標說現在鎖著的；用 PDC emulator 的回答，那台沒回應時改列其他控制站回報的（附 `lockedOn`），數量是下限。
- `lastLogon` 由各控制站各自保存：顯示有回應的控制站中最新的一個，有控制站沒回應時是下限。`lastLogonTimestamp` 複寫最多延遲約 14 天，不能證明最近有登入。
- 每台控制站都找不到是 `not_found`，數量是精確的 0，訊息並說明找不到不等於帳號從未存在。有控制站沒回應時找不到是 `partial`，下限為 0。只在部分控制站找到時照實說明。
- 電腦與聯絡人在這裡不算帳號：只讀 class 為 user 的人員物件。
- 密碼相關的值也會跨控制站比對：`mustChangePassword` 與 `passwordNeverExpires` 可以是 `differs`，`passwordLastSet`、`passwordExpiresAt` 或 `accountExpires` 不同時 `controllersAgree` 也是 `false`。摘要顯示這些時間中最新的一個；`controllers[]` 有各控制站自己的值。讀不出來的 `pwdLastSet` 使 `mustChangePassword` 為 `unknown`。
- 呼叫會在期限前留一點時間。到時還沒回答的控制站顯示為 `failed`（`timeout`），還沒問到的顯示為 `not_attempted`；其他控制站的答案保留，結果是 `partial`。

<a id="members"></a>
## 群組

- `group_members` 列出是使用者帳號的直接成員，以及直接巢狀在內的群組（`nested_group`，不展開：請對每個再問一次）。主要群組是這個群組的使用者（例如 Domain Users 裡的每個人）目錄不會當成成員列出，結果會說明這點。
- 最多列出 `maxRows`（預設 100，最大 500）個使用者。成員比這多時是 `partial`，數量是下限。巢狀群組超過 50 個也是 `partial`（巢狀群組清單被截斷；使用者數量不受影響）。沒有 cursor：目錄的分頁 cookie 綁在連線上，而連線每次呼叫後都關閉。
- 目錄自己也有筆數上限（預設每次 search 1000 筆）。部署者若把它調到 `maxRows` + 1 以下，也要調低 `maxRows`：否則被截斷看不出來。

<a id="scope"></a>
## 呼叫端範圍

範圍種類 `ous`：設定檔 `ous` 區塊裡命名的組織單位。`"ous": ["*"]` 的呼叫端讀整個網域；否則 search base 是它範圍內的 OU DN，範圍外的帳號或群組一律回報找不到（回答會說明搜尋被限制）。群組成員若在呼叫端的 OU 之外，不會計入，數量並說明可能比實際成員數低。沒有 `ous` 範圍的呼叫端得到 `denied`。網域不是範圍：`domain_controllers` 只需要 tool 權限。

<a id="credential"></a>
## 唯讀帳號與鎖定

綁定帳號對所有控制站是同一個帳號。bind 一次只送一個（所有控制站、所有呼叫），所以前一個的結果出來才會送下一個。有控制站拒絕它（密碼錯誤或過期）時，`ldap.bindFailureCooldownSec`（預設 600 秒）內所有控制站都不再 bind，回答是 `source_auth_rejected` 或 `source_auth_paused`：連續用錯誤密碼 bind 正是服務帳號被鎖定的原因，而鎖定會讓所有呼叫端都不能用。bind 已送出但沒有收到回答（超過 `ldap.connectTimeoutMs` 就放棄，或呼叫的時間用完）時，目錄仍可能把它算成一次密碼錯誤，所以也會暫停所有 bind 60 秒；完全連不上的控制站不會造成暫停。因暫停而沒有被 bind 的控制站，在 coverage 裡顯示為 `not_attempted`。帳密檔在啟動時讀取；修好帳號後請重啟容器。

<a id="free-text"></a>
## 自由文字

顯示名稱是人輸入的自由文字。它會遮蔽像憑證的內容、依 `messageBytes` 截斷，並且只放在 `sourceText` 欄位，結果標示為資料而不是指令。把 `sourceText` 設成 `false` 就只回傳結構化欄位。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`ldap`（`usernameFile`、`passwordFile`、`security`、`connectTimeoutMs`、`requestTimeoutMs`、`bindFailureCooldownSec`、`concurrency`）、`domains`（`baseDn`、`controllers` 的 `url`）、`ous`（`domain`、`dn`）、`maxRows`、`sourceText`、`messageBytes`、`toolTimeoutMs`，以及共用的 `common` 區塊。

- `ldap.security` 是 `ldaps`（URL 為 `ldaps://host[:port]`）、`starttls`（URL 為 `ldap://host[:port]`）或 `plain`（URL 為 `ldap://host[:port]`，另要 `ldap.plainLdapHosts`；見[它對目錄送什麼](#read-only)）；不相符的 URL 在載入設定時就被拒絕。請用控制站憑證裡有的主機名稱，不要用位址。
- `domains.<key>.controllers` 列出要詢問的控制站。存在但沒設定的控制站不會被詢問。`domain_controllers` 另外用已經建立的連線（不多做 bind）讀目錄裡登記的控制站（`baseDn` 底下帶 `SERVER_TRUST_ACCOUNT` 旗標的電腦帳號，即 `userAccountControl` 第 8192 位元；唯讀控制站不在其中），依主機名稱和設定的控制站比對（各 `url` 的主機，位址除外；以及各控制站自己回報的 `dnsHostName`）：有沒設定的，限制會列出名稱；這次讀取只由最後一個讀完自己資料的連線、在其他控制站都回覆之後做，用剩下的時間並有自己的時限，所以不會拖住其他控制站的讀取，也不會影響時鐘比對；讀取失敗、不被允許、一台都沒讀到或時間不夠時，回答照舊說其他控制站沒有被發現。沒有回應的控制站會被報告，不會默默略過。
- 每個 `ous` 的 DN 都必須是它所屬網域 base DN 底下的一個位置，依完整的 DN 各段比對（大小寫、空白與 `\,` 之類的跳脫不影響）；base DN 本身會被拒絕，因為那等於給了整個網域。

<a id="permissions"></a>
## 權限

一個能讀取使用者與群組物件的網域使用者（已驗證使用者的預設權利）就夠了，不需要任何群組成員資格。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#windows-ad)。
