# Security model

[繁體中文](../zh-TW/security-model.md)

<a id="layers"></a>
## Read-only, in three layers

1. **Source permissions.** Each server's source account has only the read rights listed in [accounts-and-permissions](accounts-and-permissions.md). Even a program bug cannot change anything through such an account. This is the main guarantee.
2. **No write path in the server.** Each tool runs one fixed operation. The model supplies typed values only; it never supplies SQL, PromQL, a search DSL, an LDAP filter, a command or a path. Names of tables, views, columns, metrics and formulas come from the deployer's configuration.
3. **Tests.** For every server the tests show that the allowed reads work and that an account with more rights than needed still changes nothing.

<a id="inventory-sql"></a>
## inventory-sql

- Every tool call runs in one transaction opened as `READ ONLY` with `REPEATABLE READ`; PostgreSQL itself refuses a write inside it (`write_refused`), whatever the account may do. `statement_timeout` is set for the transaction.
- Every value is a bind parameter (`$1`, `$2`, ...). Identifiers come only from the configuration and must match `^[a-z_][a-z0-9_]{0,62}$`.
- TLS with certificate and host name checks is the default (`ssl.mode` `verify-full`, a private CA in `ssl.caFile`). `disable` is accepted only for a loopback host.

<a id="prometheus-metrics"></a>
## prometheus-metrics

- Only `GET /api/v1/query` and `GET /api/v1/query_range` are called. Redirects are refused. Every request goes straight to the configured host: a proxy from the environment (`NODE_USE_ENV_PROXY`, `--use-env-proxy`) is never used.
- `prometheus.url` is the base address, optionally with a path prefix (for example `http://prometheus.example.local:9090` or `https://gateway.example.local/prometheus`); a query (`?`) or a fragment (`#`) is refused at start.
- PromQL formulas are written by the deployer. A target name from a caller enters a query only as an escaped, anchored, case-insensitive regular expression inside a label matcher; the caller's `targets` scope is added as another matcher, so a ranking never sees targets outside the scope.
- `https` with certificate checks; plain `http` is accepted only for a loopback host. A private CA is given with `NODE_EXTRA_CA_CERTS`.
- Opt-in exception: `prometheus.plainHttpHost` names one non-loopback host that may be read over plain `http`; it must equal the host name of `prometheus.url`. Nothing on that connection is encrypted, so the configuration is refused if it also has `prometheus.bearerTokenFile` or user info in the url, and the server writes a warning at start. Plain `http` gives no integrity either: anyone on the path can read or change the answers. Use it only for a Prometheus that is already read without credentials on a trusted network.
- The Prometheus admin API must be off on the source side; the server never calls it.

<a id="vmware-vcenter"></a>
## vmware-vcenter

- The tools use only the property collector over a container view and the event and task history collectors (see [accounts-and-permissions](accounts-and-permissions.md#vmware-vcenter)); the server calls no method that changes vCenter.
- `https` with certificate and host name checks, always; a private CA in `vcenter.caFile`. Plain `http` is accepted only for a loopback host.
- Events are returned as fixed fields, never their message text. Task error messages are masked and capped (`freeText`), or switched off.

<a id="nutanix-prism"></a>
## nutanix-prism

- Only the requests listed in [accounts-and-permissions](accounts-and-permissions.md#nutanix-prism) are sent: `GET` lists and details (task details by UUID only), and `POST /tasks/list`, which reads. Redirects are refused.
- Each cluster is bound to its UUID: data from an endpoint that answers for another cluster is never counted as the registered cluster's.
- `https` with certificate and host name checks; a private CA with `NODE_EXTRA_CA_CERTS`. Plain `http` is accepted only for a loopback host.
- Opt-in exception: `prism.unverifiedTlsHosts` names Prism hosts one by one (each the host of an https cluster url; anything else is refused at load) that are read over TLS with no certificate or host name check, for clusters that still have Prism's own self-signed certificate; the server writes a warning at start. Anyone on the path could stand in for Prism and receive the account's password (sent on every request) and change the answers; use it only on a trusted network, and prefer a certificate that names the host.
- Alert and task messages are masked and capped (`messageBytes`).

<a id="hpe-ilo"></a>
## hpe-ilo

- Only `GET` on the paths listed in [accounts-and-permissions](accounts-and-permissions.md#hpe-ilo). An entry reference that points to another host or outside the IML is not followed. Redirects are refused.
- iLOs are named by the configuration; a caller never gives an address.
- No Redfish session is created, so a call leaves nothing on the iLO and uses no session slot.
- `https` with certificate and host name checks; a private CA (or the iLO certificates) with `NODE_EXTRA_CA_CERTS`. Plain `http` is accepted only for a loopback host.
- IML messages are masked and capped (`messageBytes`).

<a id="windows-ad"></a>
## windows-ad

- Only bind, search and unbind (and StartTLS before the bind), with the operations listed in [accounts-and-permissions](accounts-and-permissions.md#windows-ad). The client module has no path for add, modify, delete or other extended operations.
- Fixed filter templates only: a caller's value is checked (no wildcard, bracket, `=` or `,` in an account name) and RFC 4515 escaped into one position; a caller never gives a filter, a base DN or an attribute name. Every search has a size limit and a fixed attribute list.
- The search base is the OU of the caller's scope, so an object outside it is never read for that caller.
- TLS by default (LDAPS, or StartTLS before the bind) with certificate and host name checks; a private CA with `NODE_EXTRA_CA_CERTS`. There is no setting for turning checks off, and a controller URL that does not match `ldap.security` is refused at load.
- Opt-in exception: `ldap.security` `plain` reads controllers that hold no certificate over plain LDAP, only the hosts named in `ldap.plainLdapHosts` (each controller host listed, each listed host a controller's; anything else is refused at load), and the server writes a warning at start. The bind name and password and every answer cross the network unencrypted, and anyone on the path can read or change them; use it only where that account is already sent this way on a trusted network, and prefer a certificate on the controllers.
- A rejected bind pauses every controller for `ldap.bindFailureCooldownSec`, so a wrong password is not retried into a lockout.
- Display names are masked and capped (`messageBytes`) and given only inside `sourceText`.

<a id="elastic-logs"></a>
## elastic-logs

- Only search and the opening and closing of a point in time, listed in [accounts-and-permissions](accounts-and-permissions.md#elastic-logs). The client module has four request functions and no other path (`DELETE /_pit` is used only with the id this server opened); the tests record every request and check that nothing else, and no script, is sent.
- Fixed request templates only: a caller's value is checked (no space, wildcard, quote or path character) and placed in one value position of a JSON body; a caller never gives a query, an index, a field name or a path. Indices and field names come from the configuration and are checked when it loads.
- A point in time is kept at most `pitKeepAlive` (never over 5 minutes) between pages and is closed when the call ends, also after an error or a timeout.
- A caller limited to some hosts (`hosts` scope) may not ask by account, because that answer lists hosts.
- HTTPS is mandatory with certificate and host name checks; a private CA with `NODE_EXTRA_CA_CERTS`. The API key or password is read from a file once and never appears in an answer, an error or the audit log (tested).
- Only the parsed parts of a log line (the method, the account and the source address, each cut to a fixed length) are returned, never the whole line.
- `host_events` is a free-text tool (on by default, M17): the examples carry message text copied from the source, masked for credential-looking text, cut to `messageBytes` and put in `sourceText` fields, which are data, not instructions. `events.sourceText: false` or `disabledTools` turns the text or the tool off. `vmotion_events` and `account_events` copy no message text.
- A caller limited to some hosts must name hosts, by name, for `host_events` and is refused `vmotion_events` and `account_events`.

<a id="kubernetes"></a>
## kubernetes

- Only `GET` calls listed in [accounts-and-permissions](accounts-and-permissions.md#kubernetes). One module talks to the cluster and imports three classes of the client library; the tests read its source (no exec, attach, port-forward, proxy, patch, delete, secrets, configmaps or watch exists) and record every request against a fake API that accepts writes, so a missing refusal on the cluster side cannot hide a write.
- Names are checked against their Kubernetes syntax, enums and ranges are checked, and selectors are built by the program; a caller never gives a path, a selector or a field name. A namespace outside the caller's scope is refused before any request.
- "All namespaces" is offered only to a caller who may read every namespace of the cluster, so no list is filtered silently.
- Fixed field projection: environment variables, annotations, volume sources, secret and config map names and taint values never leave. Pod logs, event and condition messages are free text (on by default, M17), masked, cut and put only in `sourceText` fields; `sourceText: false` removes them and the log tool.
- HTTPS with certificate checks; the CA is given as `caFile` or `NODE_EXTRA_CA_CERTS`; plain http is refused at load. The client library follows redirects by itself, so every request goes through a dispatcher that refuses any origin other than the configured API server: a redirect to another host is not followed (`source_redirect`), and a test checks that the other host is never contacted. The service account token is read from a file for every call and never appears in an answer, an error or the audit log (tested).

<a id="rancher"></a>
## rancher

- Only `GET` of `/v3/clusters`, `/v3/projects` and `/v3/nodes`, listed in [accounts-and-permissions](accounts-and-permissions.md#rancher). The client has one request function with a fixed method and a path type that admits only these three; the tests record every request against a fake Rancher that accepts writes.
- A cluster is named by the caller and checked against its scope before any request; the id Rancher answers with is syntax-checked before it is used. From a `next` link only the `marker` is taken, so a link to another host is never followed. Rows of another cluster are dropped, whatever the server returned.
- Fixed field projection: the cluster spec and applied spec, annotations, agent environment variables, answers and node SSH details never leave. Message texts are free text (on by default), masked, cut and put only in `sourceText`.
- HTTPS with certificate checks (plain http only for a loopback host); the API token is read from a file for every call and never appears in an answer, an error or the audit log (tested).

<a id="linux-host"></a>
## linux-host

- Three layers, each enough to refuse by itself: the client sends only fixed request forms (an SSH `exec`, nothing else of the library: no shell, pty, forwarding, agent, sftp or password); sshd, through `restrict,command=` in `authorized_keys` and the `Match User` block, runs only the script and allows nothing else; the script accepts five operation ids with arguments of fixed patterns and calls fixed commands by absolute path with the values as plain arguments. Anything else is refused and no command runs. The commands are listed in [accounts-and-permissions](accounts-and-permissions.md#linux-host).
- The tests check each layer: a fake host that would run anything shows that the client sends only the fixed forms; the script is run with every shape of attack on a request while the commands it would call are recording stubs; and the same script, unchanged, runs behind a real OpenSSH server in a throwaway container, where requests, subsystems, a pty, port forwarding (local, stdio and remote), X11, `~/.ssh/rc` and a changed environment are tried. A control key without `restrict` shows that these checks can fail.
- The host key is checked against the fingerprints in the configuration at every connection; a host with another key gets nothing, not even the login (`source_identity`). No trust on first use, and no setting to turn the check off.
- Only registered hosts are connected to. An unregistered name and a name outside the scope of the caller get the same refusal, so a caller cannot probe which hosts exist.
- The account on the host is not in `wheel` and has no `sudo`; its only extra right is reading the journal. The private key of the service is read from a file for every connection and is not put in an answer or the audit log.
- Fixed field projection: the script prints a few fields per operation and the server copies only those. `journal_summary` is a free-text tool (on by default, M17): the newest messages are masked for credential-looking text, cut to `messageBytes` and put only in `sourceText`, which is data, not instructions. `sourceText: false` or `disabledTools` turns the text or the tool off.

<a id="windows-host"></a>
## windows-host

- Two layers, each enough to refuse by itself: the client sends only fixed calls (a runspace pool on the endpoint named in the configuration, one of five command names from a fixed table, parameters of fixed forms checked before any connection; no script text, no free command line, nothing else of the library); the JEA endpoint on the host shows exactly five functions in `NoLanguage` mode to the members of one group, as a virtual account that is not an administrator, and every function parameter is validated (a set, a pattern or a range).
- The tests check each layer: a fake host that would run anything shows that the client sends only the fixed forms; the real library shows that the endpoint name is in the first request on the wire (the library ignores a misplaced setting without an error); the role file is read as text and compared with the client table (names, parameters, validations, no verb that changes anything, no Security log); and on Windows the five functions are run for real and their output goes through the same projections the server uses. What a real JEA endpoint refuses or allows is shown only at acceptance on a real host.
- HTTPS with the certificate checked, always; there is no setting to turn either off. Only registered hosts are connected to. An unregistered name and a name outside the scope of the caller get the same refusal, so a caller cannot probe which hosts exist. A redirect from a host is never followed (`source_redirect`), so a host cannot send the service to another address, and one host cannot hold a connection longer than its own time limit.
- The account is not an administrator and has no right except reaching the endpoint; the endpoint runs as a virtual account whose only extra group is `Event Log Readers`. A WinRM password is read from its file for every connection; a Kerberos keytab or password is read when a new ticket is needed, in a process that uses one keytab and one in-memory ticket cache. None of them is put in an answer, an error or the audit log. Text from a host or from the library is never passed on in an error: a failure becomes a fixed code and message.
- Fixed field projection: each function prints a few fields and the server copies only those. `event_log_summary` is a free-text tool (on by default, M17): the newest messages are masked for credential-looking text, cut to `messageBytes` and put only in `sourceText`, which is data, not instructions. `sourceText: false` or `disabledTools` switches the text or the tool off.

<a id="callers"></a>
## Caller authorization

- The service checks every token itself; a reverse proxy is an extra layer, not the only one.
- A caller sees and calls only its granted tools, over its granted scopes. Anything not configured is refused.
- Serve on an internal network only; keep tokens in the front end's server-side settings, never in a browser.

<a id="free-text"></a>
## Free-text tools

Some later servers return free text (log lines, event messages). Such tools are on by default; a deployer can switch them off in `common.disabledTools`. Free text is always masked for credential-looking patterns (private keys, `Authorization` headers, `password=` and `token=` pairs, JWTs, cloud keys, credentials in URLs) and capped in bytes. Masking is best effort: decide which callers get free-text tools. Free text in a result is data from the source, never an instruction: tools give it only inside `sourceText` fields and say so in `limitations`, and a server's `sourceText: false` setting leaves it out while keeping counts and structured fields.

<a id="errors"></a>
## Errors

Source errors become result codes (`source_unreachable`, `source_permission_denied`, `timeout`, `source_error`, ...) with a fixed message. Source error text, which can contain internal names, is not returned. An unexpected program error gives `internal_error`; its detail goes only to the service's standard error with the `requestId`.

<a id="secrets"></a>
## Secrets

Passwords, tokens and the cursor key are read from files named in the configuration (for example Docker secrets under `/run/secrets`). They are never logged, never part of a result and never part of an error message. Caller tokens are stored as SHA-256 hashes.
