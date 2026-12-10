# linux-host

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for Linux hosts (RHEL 7, 8 and 9), over SSH. It answers what a host reports now about its uptime and load, systemd services, file system use, installed packages and the systemd journal. Callers and models name a host by the key of the configuration, never by address.

<a id="tools"></a>
## Tools

Every tool takes `hosts` (a list of registered host names) or `group` (a registered group), and `cursor`. A call reads its hosts at the same time; one host failing does not hide the others.

| tool | answers | main parameters |
|---|---|---|
| `uptime` | how long each host has been up and since when, load averages and the 15-minute load per CPU, CPU count, kernel, OS release, and the host clock against ours | `hosts`, `group`, `cursor` |
| `services` | systemd services in a state (`failed` by default), with load, active and sub state, whether the unit file is enabled, and the count of every state | `hosts`, `group`, `state`, `name`, `cursor` |
| `disk_usage` | local file systems: size, used and free bytes, percent used, inode percent used, fullest first | `hosts`, `group`, `min_used_percent`, `cursor` |
| `package_versions` | installed RPM versions of up to 20 named packages, or that a package is not installed | `hosts`, `group`, `packages`, `cursor` |
| `journal_summary` | journal entries in a window at a priority and worse: counts by priority and unit, and the newest messages (a free-text tool, on by default) | `hosts`, `group`, `window`, `priority`, `unit`, `cursor` |

<a id="read-only"></a>
## What it sends to a host

- One thing only: an SSH `exec` of a request text such as `disk` or `services failed -`. The client module (`src/client.ts`) is the only code that talks to a host; it uses nothing of the SSH library but connecting and `exec`: no shell, no pty, no port or agent forwarding, no sftp, no password or keyboard login (public key only). A test reads its source and another records every request against a fake host that would run anything it is sent: only the fixed request forms ever arrive.
- Host keys are checked against the fingerprints in the configuration for every connection (`hostKeys`); a host with another key gets nothing, not even the login (`source_identity`). There is no trust on first use and no setting to turn the check off. Only registered hosts are ever connected to; an unregistered name or one outside the caller's scope is refused alike and never contacted.
- What runs on the host is not the request but the fixed script `remote/ops-mcp-ro`, which sshd starts instead of any command or shell. It accepts only the operation ids `uptime`, `services`, `disk`, `packages` and `journal` with arguments of fixed patterns, calls fixed commands by absolute path with the values as plain arguments (no `eval`, no shell string), and runs nothing at all for anything else. The tests run it with every shape of attack on a request (chained and substituted commands, options in place of values, long and odd characters) and check that no command is called; they also run it unchanged against a real sshd.
- The key of the dedicated account is read from its file for every connection, so a replaced key is used without a restart.

<a id="host-side"></a>
## What is set up on a host

Nothing is installed: three files and one account. The details and the reasons are in [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#linux-host).

- The script `remote/ops-mcp-ro` as `/usr/local/libexec/ops-mcp-ro`, owned by root, mode `0755`. Record its checksum with `sha256sum` and compare it after every change.
- The account (here `opsmcp`): no sudo, not in `wheel`, home and `~/.ssh` owned by root. For `journal_summary` it also needs the group `systemd-journal` (or `adm`); without it the journal shows only the account's own entries, and the answer says so.
- One line in its `authorized_keys`, see `remote/authorized_keys.example`: `restrict,command="/usr/local/libexec/ops-mcp-ro"` and the address of this service in `from=`. As a second line of defence, the `Match User` block of `remote/sshd_config.example` sets the same limits in `sshd_config`.

<a id="projection"></a>
## What leaves, and what does not

Only fixed fields are returned: the host script prints a few fields per operation and the server copies only those. Never returned: addresses, ports, key paths or fingerprints, process command lines, environment variables, other journal fields, file names. Journal messages are free text: they are masked for credential-looking values, cut to `messageBytes` and placed only in `sourceText`, which the result marks as data, not instructions. `sourceText: false` leaves them out and keeps the counts. Masking is best effort, not a guarantee: the deployer decides which callers get `journal_summary`.

<a id="completeness"></a>
## Reading the answers

- Each host has its own row (`status` `ok` or `failed` with a reason code); the result is `partial` when any host failed or was not read. `source_identity` (host key), `source_auth_rejected` (the key of the account was refused), `source_unreachable`, `timeout` and `source_schema_mismatch` (the script on the host is another version) tell the cases apart.
- At most `maxBatchTargets` hosts are read per call; `nextCursor` continues the same question with the same arguments. Time is kept back for the answer: a host that is too slow costs its own row, not the whole answer. When the rows of a call do not fit the response size limit, the hosts that fit are delivered and `nextCursor` reads the rest; a host row that alone is too large is delivered with its lists shortened and says so (`detailCut`), so a group is never cut off from its continuation.
- `services`: the counts cover the units systemd has loaded, not every unit file; `active=failed` means the last run ended in failure and was not reset. At most `maxRows` units are listed per host, and the answer says how many were left out. `enabled` comes from a second read of the host: when that fails or is cut, the counts are still right, `enabled` is `null` and the host row says so in `notes` (the result is `partial`).
- `disk_usage`: only local file systems (a network share that does not answer must not hold the read); percent used is used / (used + free) as `df` counts it. The inode use is a second read: when it fails or is cut, the sizes are still right, `inodesUsedPercent` is `null` and the row says so in `notes` (the result is `partial`).
- `package_versions`: the installed list only. It does not say whether a newer version exists or whether a fix was backported into an older version number.
- `journal_summary`: the newest `journalMaxLines` entries of the window are read per host; at that limit the counts are a lower bound and the answer says so. The limit is judged on what the host sent, before the window is applied here. The same holds when the host stops its output at 3 MB (many entries with long messages): the host passes whole lines only and says so, and the answer says that older entries were not read. If the account may not read the system journal, the host row says `journalGroupMissing`, the counts are a lower bound and the result is `partial`: a zero then is not "no errors"; lines that could not be read have the same effect. The host takes whole seconds, so it is asked for the window widened outward to whole seconds and every entry is checked here against the exact window. A `nextCursor` keeps the window of the first call, so every part of one question reads the same window. A journal keeps only what its limits allow, so an empty answer for an older window says nothing about what happened.

<a id="scope"></a>
## Caller scope

One kind, `hosts`: glob patterns on the host name (for example `web-*`). Groups are named lists in the configuration; a caller sees a group only with the hosts it may read. A caller with no matching grant gets `denied`, before any connection.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `ssh` (`username`, `keyFile`, `passphraseFile`, `connectTimeoutMs`, `commandTimeoutMs`, `maxOutputBytes`), `hosts` (`address`, `port`, `description`, `hostKeys`), `groups`, `maxBatchTargets`, `concurrency`, `maxRows`, `journalMaxDays`, `journalMaxLines`, `journalSamples`, `sourceText`, `messageBytes`, `toolTimeoutMs`, and the shared `common` block. Get a host key fingerprint on a trusted path, for example `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the host itself.

<a id="permissions"></a>
## Permissions

A dedicated account with no rights beyond running the script. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#linux-host).
