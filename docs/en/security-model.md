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

- Only `GET /api/v1/query` and `GET /api/v1/query_range` are called. Redirects are refused.
- PromQL formulas are written by the deployer. A target name from a caller enters a query only as an escaped, anchored, case-insensitive regular expression inside a label matcher; the caller's `targets` scope is added as another matcher, so a ranking never sees targets outside the scope.
- `https` with certificate checks; plain `http` is accepted only for a loopback host. A private CA is given with `NODE_EXTRA_CA_CERTS`.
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
- TLS is mandatory (LDAPS, or StartTLS before the bind) with certificate and host name checks; a private CA with `NODE_EXTRA_CA_CERTS`. There is no setting for plain LDAP or for turning checks off, and a controller URL that does not match `ldap.security` is refused at load.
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
