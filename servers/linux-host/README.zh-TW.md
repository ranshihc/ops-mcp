# linux-host

[English](README.md) | 繁體中文

Linux 主機的唯讀 MCP server（RHEL 7、8、9），經 SSH 連線。它回答主機「現在」回報的開機時間與負載、systemd 服務、檔案系統使用量、已安裝套件，以及 systemd journal。呼叫端與模型只用設定檔裡的主機名稱，不用位址。

<a id="tools"></a>
## 工具

每個 tool 都收 `hosts`（已登記主機名稱的清單）或 `group`（已登記的群組），以及 `cursor`。一次呼叫會同時讀它的各台主機；一台失敗不會蓋掉其他台。

| tool | 回答什麼 | 主要參數 |
|---|---|---|
| `uptime` | 每台主機開機多久、何時開機，負載平均與每個 CPU 的 15 分鐘負載、CPU 數、kernel、OS 版本，以及主機時鐘與我們的差 | `hosts`、`group`、`cursor` |
| `services` | 處於某個狀態（預設 `failed`）的 systemd 服務，含 load、active、sub 狀態、unit file 是否 enabled，以及各狀態的數量 | `hosts`、`group`、`state`、`name`、`cursor` |
| `disk_usage` | 本機檔案系統：容量、已用與可用位元組、使用百分比、inode 使用百分比，最滿的排最前 | `hosts`、`group`、`min_used_percent`、`cursor` |
| `package_versions` | 最多 20 個指定套件的已安裝 RPM 版本，或該套件沒有安裝 | `hosts`、`group`、`packages`、`cursor` |
| `journal_summary` | 時間窗內某優先等級（含更嚴重）的 journal 紀錄：依優先等級與 unit 的筆數，以及最新的幾則訊息（自由文字工具，預設開啟） | `hosts`、`group`、`window`、`priority`、`unit`、`cursor` |

<a id="read-only"></a>
## 它對主機送什麼

- 只有一件事：SSH `exec` 一段要求文字，例如 `disk` 或 `services failed -`。用戶端模組（`src/client.ts`）是唯一跟主機講話的程式；它對 SSH 函式庫只用連線與 `exec`：沒有 shell、沒有 pty、沒有連接埠或 agent 轉送、沒有 sftp、沒有密碼或鍵盤登入（只用公開金鑰）。有一個測試讀它的原始碼，另一個測試對「收到什麼就執行什麼」的假主機記錄每一個要求：到得了的只有固定的要求格式。
- 每次連線都用設定檔裡的指紋核對主機金鑰（`hostKeys`）；金鑰不同的主機什麼都收不到，連登入都不會（`source_identity`）。沒有第一次連線就信任，也沒有關閉檢查的設定。只會連已登記的主機；沒登記的名稱，或不在呼叫端範圍內的名稱，一律同樣被拒絕，也不會去連。
- 在主機上執行的不是這段要求，而是固定的腳本 `remote/ops-mcp-ro`，由 sshd 取代任何命令或 shell 來啟動它。它只接受操作代號 `uptime`、`services`、`disk`、`packages`、`journal`，引數符合固定樣式；用絕對路徑呼叫固定的命令，值只當一般引數（沒有 `eval`、沒有 shell 字串）；其他任何東西一律什麼都不執行。測試用各種攻擊形式的要求去跑它（串接與替換的命令、用選項取代值、過長與奇怪字元），確認沒有任何命令被呼叫；也把同一份腳本原封不動拿去對真正的 sshd 跑。
- 專用帳號的金鑰在每次連線時從檔案讀取，所以換了金鑰不用重啟。

<a id="host-side"></a>
## 主機上要設定什麼

什麼都不用安裝：三個檔案加一個帳號。細節與理由見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#linux-host)。

- 腳本 `remote/ops-mcp-ro` 放成 `/usr/local/libexec/ops-mcp-ro`，擁有者 root，權限 `0755`。用 `sha256sum` 記下它的雜湊，每次異動後比對。
- 帳號（這裡叫 `opsmcp`）：沒有 sudo、不在 `wheel`、家目錄與 `~/.ssh` 屬於 root。要用 `journal_summary` 還要有 `systemd-journal`（或 `adm`）群組；沒有的話 journal 只看得到帳號自己的紀錄，回答會明說。
- 它的 `authorized_keys` 裡一行，見 `remote/authorized_keys.example`：`restrict,command="/usr/local/libexec/ops-mcp-ro"`，並在 `from=` 填本服務的位址。第二道防線是 `remote/sshd_config.example` 的 `Match User` 區塊，在 `sshd_config` 設同樣的限制。

<a id="projection"></a>
## 哪些會出去，哪些不會

只回固定欄位：主機腳本每個操作只印幾個欄位，server 只複製那些。絕不回傳：位址、連接埠、金鑰路徑或指紋、程序命令列、環境變數、journal 的其他欄位、檔案名稱。journal 訊息是自由文字：會遮蔽像憑證的值、截到 `messageBytes`，並只放在 `sourceText`，結果會標明那是資料、不是指令。`sourceText: false` 會把它們拿掉、保留筆數。遮蔽是盡力而為，不是保證：哪些呼叫端能用 `journal_summary` 由部署者決定。

<a id="completeness"></a>
## 怎麼讀回答

- 每台主機各有一列（`status` 是 `ok`，或 `failed` 並附原因碼）；有任何主機失敗或沒讀到，結果就是 `partial`。`source_identity`（主機金鑰）、`source_auth_rejected`（帳號的金鑰被拒）、`source_unreachable`、`timeout`、`source_schema_mismatch`（主機上的腳本是另一個版本）可以分辨各種情況。
- 一次呼叫最多讀 `maxBatchTargets` 台；`nextCursor` 用同樣的引數接著問同一個問題。會留一段時間組裝回答：太慢的主機只損失它自己的那一列，不是整個回答。如果一次呼叫的各列放不進回應大小上限，就只交付放得下的主機，其餘由 `nextCursor` 接著讀；單獨一列就太大的主機，會把它的清單縮短後交付並明說（`detailCut`），所以群組不會因為大小上限而失去續頁。
- `services`：數量涵蓋 systemd 已載入的 unit，不是磁碟上每個 unit file；`active=failed` 表示上次執行以失敗結束、而且沒人重設。每台最多列 `maxRows` 個 unit，回答會說被省略幾個。`enabled` 來自對主機的第二次讀取：它失敗或被截斷時，數量仍然正確，但 `enabled` 是 `null`，該主機那列會在 `notes` 說明（結果是 `partial`）。
- `disk_usage`：只讀本機檔案系統（沒回應的網路分享不能拖住這次讀取）；使用百分比是 used / (used + free)，跟 `df` 的算法一樣。inode 使用量是第二次讀取：它失敗或被截斷時，容量仍然正確，但 `inodesUsedPercent` 是 `null`，該列會在 `notes` 說明（結果是 `partial`）。
- `package_versions`：只看已安裝清單。它不說有沒有更新的版本，也不說修補是否已回移（backport）到舊的版本號裡。
- `journal_summary`：每台主機讀時間窗內最新的 `journalMaxLines` 筆；到上限時筆數是下限，回答會明說。主機的輸出在 3 MB 就停止（很多筆、訊息又長）時也一樣：主機只交出完整的行並明說，回答會說更舊的紀錄沒有讀到。到上限的判斷是看主機送來幾筆（在這裡套用時間窗之前）。如果帳號不能讀系統 journal，該主機那列會有 `journalGroupMissing`，筆數是下限，結果是 `partial`：這時的零不代表「沒有錯誤」；讀不懂的行也有同樣的效果。主機只收整秒，所以會向它要往外擴到整秒的時間窗，再在這裡用精確的時間窗檢查每一筆。`nextCursor` 會保留第一次呼叫的時間窗，所以同一個問題的每一段讀的是同一個時間窗。journal 只留它的上限允許的量，所以問較舊的時間窗而得到空答案，不能說明當時發生了什麼。

<a id="scope"></a>
## 呼叫端範圍

只有一種，`hosts`：對主機名稱的 glob 樣式（例如 `web-*`）。群組是設定檔裡有名字的清單；呼叫端看到的群組只含它能讀的主機。沒有任何相符授權的呼叫端，在連線之前就得到 `denied`。

<a id="configuration"></a>
## 設定

見 `config.example.json`。主要區塊：`ssh`（`username`、`keyFile`、`passphraseFile`、`connectTimeoutMs`、`commandTimeoutMs`、`maxOutputBytes`）、`hosts`（`address`、`port`、`description`、`hostKeys`）、`groups`、`maxBatchTargets`、`concurrency`、`maxRows`、`journalMaxDays`、`journalMaxLines`、`journalSamples`、`sourceText`、`messageBytes`、`toolTimeoutMs`，以及共用的 `common` 區塊。主機金鑰指紋要走可信的路徑取得，例如在主機本機執行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`。

<a id="permissions"></a>
## 權限

一個專用帳號，除了執行那支腳本之外沒有別的權限。見 [accounts-and-permissions](../../docs/zh-TW/accounts-and-permissions.md#linux-host)。
