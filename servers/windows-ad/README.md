# windows-ad

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for Active Directory, over LDAP. It answers what the domain controllers report now about a user account (enabled, locked, password state, last logon), finds accounts by name, lists the direct members of a group and shows the state of the domain controllers. Callers and models name a domain by the key of the configuration, never by address.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `account_status` | whether one user account is enabled, locked, has an expired password, when it last logged on and when its password was set and expires; asked of every controller of the domain | `account`, `domain` |
| `account_search` | user accounts whose sign-in name, user principal name, display name or common name starts with the given text | `query`, `domain`, `limit` |
| `group_members` | the user accounts that are direct members of a group, and the groups nested directly in it | `group`, `domain`, `limit` |
| `locked_accounts` | user accounts locked out now (the computed lockout flag), latest lockout first, read with the PDC emulator as the reference | `domain`, `limit` |
| `domain_controllers` | for each configured controller: whether it answers, host name, clock compared with this service, whether it holds the PDC emulator role | `domain` |

<a id="read-only"></a>
## What it sends to the directory

- Only a bind (simple, with the read-only account), searches and an unbind. The client module has no code path for add, modify, delete or extended operations (StartTLS excepted), and the tests record every operation the fake directory receives to prove it.
- Every search is built from a fixed filter template. A value a caller gives is checked (no wildcards, brackets or `=`/`,` in an account name) and then escaped (RFC 4515) into one position of the template; there is no way to pass a filter. Every search has a size limit and a fixed attribute list (never all attributes).
- TLS by default: LDAPS, or StartTLS on the plain port before the bind. The certificate and host name are checked; a private CA is given with `NODE_EXTRA_CA_CERTS`. There is no setting for turning checks off.
- Opt-in exception, for controllers that hold no certificate: `ldap.security` `plain` reads them over plain LDAP, and only the hosts named one by one in `ldap.plainLdapHosts` (every controller host must be listed, and every listed host must be a controller's). The bind name, the password and every answer then cross the network unencrypted and can be read or changed on the path, so the server writes a warning at start. Prefer giving the controllers a certificate; use this only on a network you already trust with that account.
- One connection per use, closed when the work is done. A session works on that one connection only: if it is lost between two searches the session ends (`source_unreachable`); the library's own reconnect, which would not be upgraded or bound, is never used.

<a id="status"></a>
## Reading the state of an account

- `account_status` asks **every** configured controller of the domain, because lockout and logon values are kept per controller. The answer lists each controller's own values in `controllers[]`.
- `enabled` comes from `userAccountControl` (bit 2). `locked` and `passwordExpired` come only from the computed attribute `msDS-User-Account-Control-Computed`; `lockoutTime` alone does not say (it stays set after the lockout window passes). A value the directory did not return is `unknown`, never `no`.
- When controllers disagree on a state, the value is `differs`, `controllersAgree` is `false` and a limitation says so; nothing is averaged or picked. The controller holding the PDC emulator role is authoritative for lockout (`domain_controllers` shows which one it is). `locked_accounts` reads the accounts whose `lockoutTime` is set (a fixed filter, `lockoutTime>=1`, read page by page with the paged results control until the controller's last page, at most 2000 per OU that is read; no size limit is sent, so a controller that stops early with "size limit exceeded" counts as not answering instead of its front part being taken as the whole; past 2000 the count is a lower bound) and lists those the computed flag says are locked; it uses the answer of the PDC emulator, and when that controller does not answer it lists what the others report (with `lockedOn`) and the count is a lower bound.
- `lastLogon` is kept separately by each controller: the latest of the controllers that answered is shown, a lower bound when one did not answer. `lastLogonTimestamp` is replicated with up to about 14 days of delay and does not prove a recent logon.
- Not found on every controller is `not_found` with an exact 0, and the message says that not finding an account is not proof it never existed. Not found while a controller did not answer is `partial` with a lower bound of 0. Found on only some controllers is reported as such.
- Computers and contacts are not accounts here: only person objects of class user are read.
- Password values are compared across controllers too: `mustChangePassword` and `passwordNeverExpires` can be `differs`, and a different `passwordLastSet`, `passwordExpiresAt` or `accountExpires` also makes `controllersAgree` `false`. The summary shows the latest of those times; `controllers[]` has each controller's own value. A `pwdLastSet` that cannot be read gives `mustChangePassword` `unknown`.
- The call keeps back a little time before its deadline. A controller that has not answered by then is shown as `failed` with `timeout`, one not yet asked as `not_attempted`; the answers of the other controllers are kept and the result is `partial`.

<a id="members"></a>
## Groups

- `group_members` lists direct members that are user accounts, and the groups nested directly in the group (`nested_group`, not expanded: ask again with each). Users whose primary group is this group (for example everyone in Domain Users) are not listed by the directory as members, and the result says so.
- At most `maxRows` (default 100, largest 500) users are listed. More members than that give `partial` with a lower-bound count. More than 50 nested groups also give `partial` (the list of nested groups is cut; the user count is not affected). There is no cursor: a directory page cookie is bound to the connection, which is closed after each call.
- The directory has its own size limit (default 1000 entries a search). A deployer who lowers it below `maxRows` + 1 should lower `maxRows` too: the cut would not be visible.

<a id="scope"></a>
## Caller scope

Scope kind `ous`: named organizational units of the configuration (`ous` block). A caller with `"ous": ["*"]` reads the whole domain; otherwise the search base is the OU DNs of its scope, and an account or group outside them is reported as not found (the answer says that the search was limited). A group's members outside the caller's OUs are not counted, and the count says it can be lower than the real membership. A caller with no `ous` scope gets `denied`. Domains are not a scope: `domain_controllers` needs only the tool permission.

<a id="credential"></a>
## The read-only account and lockout

The bind account is one account for every controller. Binds are sent one at a time (all controllers, all calls), so the answer to one is known before the next is sent. When a controller rejects it (wrong or expired password), no controller is bound again for `ldap.bindFailureCooldownSec` (default 600 s), and the answer says `source_auth_rejected` or `source_auth_paused`: a loop of wrong-password binds is how a service account gets locked, and a lock would stop every caller. A bind that was sent but got no answer (it is given up after `ldap.connectTimeoutMs`, or the call's time ran out) may still have counted as a wrong password, so it pauses all binds too, for 60 s; a controller that could not be connected to at all pauses nothing. A controller that was not bound because of a pause is shown as `not_attempted` in the coverage. The credential files are read at start; after fixing the account, restart the container.

<a id="free-text"></a>
## Free text

Display names are free text typed by people. They are masked for credential-looking text and cut at `messageBytes`, and appear only inside `sourceText`, which the result marks as data, not instructions. Set `sourceText` to `false` to answer with structured fields only.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `ldap` (`usernameFile`, `passwordFile`, `security`, `connectTimeoutMs`, `requestTimeoutMs`, `bindFailureCooldownSec`, `concurrency`), `domains` (`baseDn`, `controllers` with `url`), `ous` (`domain`, `dn`), `maxRows`, `sourceText`, `messageBytes`, `toolTimeoutMs`, and the shared `common` block.

- `ldap.security` is `ldaps` (URLs `ldaps://host[:port]`), `starttls` (URLs `ldap://host[:port]`) or `plain` (URLs `ldap://host[:port]`, with `ldap.plainLdapHosts`; see [what it sends](#read-only)); a URL that does not match is refused when the configuration loads. Use host names that the controller certificates carry, not addresses.
- `domains.<key>.controllers` lists the controllers to ask. Controllers that exist but are not configured are not asked. `domain_controllers` also reads, over a session it already has (no extra bind), the controllers the directory registers (computer accounts with the `SERVER_TRUST_ACCOUNT` flag, `userAccountControl` bit 8192, below `baseDn`; read-only controllers are not in it) and compares them by host name with the configured ones (the host of each `url` unless it is an address, and the `dnsHostName` each controller reports): when some are not configured, a limitation names them; the read is made only by the session that finishes its own reads last, once every other controller has answered, with the time left and a limit of its own, so it never holds back another controller's reads or shifts a clock reading; when that read fails, is not allowed, finds none or has too little time, the answer says that others are not discovered, as before. A controller that is down is reported, not skipped quietly.
- Every `ous` DN must be a place below the base DN of its domain, compared by whole DN parts (case, spaces and escapes such as `\,` do not matter); the base DN itself is refused, because it would give the whole domain.

<a id="permissions"></a>
## Permissions

A domain user that can read user and group objects (the default right of authenticated users) is enough; it needs no group membership. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#windows-ad).
