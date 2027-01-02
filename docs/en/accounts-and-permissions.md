# Accounts and permissions

[繁體中文](../zh-TW/accounts-and-permissions.md)

Give each server an account with only the rights below. If a real account has more rights than listed, the server still has no write path, but the account should be reduced; a tool whose account does not meet this table should stay switched off (`common.disabledTools`).

<a id="inventory-sql"></a>
## inventory-sql

<a id="inventory-sql-role"></a>
### Database role

```sql
CREATE ROLE ops_mcp_ro LOGIN;
ALTER ROLE ops_mcp_ro SET default_transaction_read_only = on;
ALTER ROLE ops_mcp_ro SET statement_timeout = '10s';
GRANT CONNECT ON DATABASE inventory TO ops_mcp_ro;
GRANT USAGE ON SCHEMA inv TO ops_mcp_ro;
GRANT SELECT ON inv.v_vms, inv.v_hosts, inv.sync_status, inv.host_bmc, inv.vm_host_history TO ops_mcp_ro;
```

Set the password separately and put it in the file named by `database.passwordFile`. Grant `SELECT` only on the objects named in the configuration (`views.*.object`, `views.*.sync.object`, `relations.*.object`, `history.object`); no tables behind the views, no functions, no other schema.

<a id="inventory-sql-tools"></a>
### Per tool

| tool | operation | objects read | caller scope (`views`) |
|---|---|---|---|
| `resolve_asset` | one `SELECT` over the granted views that have `nameFields` or `ipFields` | `views.*.object` | each view id |
| `list_assets` | `SELECT` with filters, order and paging; then the sync status | `views.<id>.object`, `views.<id>.sync.object` | the view id |
| `count_assets` | `SELECT count(*)`, optionally grouped; then the sync status | `views.<id>.object`, `views.<id>.sync.object` | the view id |
| `asset_relations` | `SELECT` by subject name or IP | `relations.<id>.object` | the relation id |
| `location_history` | `SELECT` of the segments that overlap the window | `history.object` | `history` |
| `host_vm_history` | `SELECT` of the segments that overlap the window | `history.object` | `history` |

Every call runs in one `READ ONLY` transaction. Not given and never needed: `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, DDL, `EXECUTE` on functions, access to other schemas.

<a id="prometheus-metrics"></a>
## prometheus-metrics

<a id="prometheus-access"></a>
### Prometheus access

- Endpoints used: `GET /api/v1/query`, `GET /api/v1/query_range`. Nothing else.
- Prometheus has no write API for queries; keep the admin API off (do not start Prometheus with `--web.enable-admin-api`).
- If Prometheus sits behind an authenticating proxy, give the server a token for read access to those two endpoints and name its file in `prometheus.bearerTokenFile`.

<a id="prometheus-metrics-tools"></a>
### Per tool

| tool | operation | queries | caller scope (`targets`) |
|---|---|---|---|
| `metric_stats` | one range query of the metric formula for one target; when it has no series, one instant query of the layer's presence formula | `query_range`, `query` | the target name |
| `metric_rank` | instant queries: population count, presence count, top or bottom N (or threshold count and list), point counts of the listed targets (without a layer, for a metric of several layers: these queries once per layer of the metric) | `query` | added to every query as a label matcher |
| `target_list` | one instant query of the layer's presence formula, grouped by the target label (without a layer: one such query per layer) | `query` | added to the query as a label matcher |

<a id="vmware-vcenter"></a>
## vmware-vcenter

<a id="vmware-vcenter-account"></a>
### vCenter account

- A vCenter user (local or from a directory) with the built-in **Read-only** role, assigned on the vCenter root object with propagation to children. Read-only holds only `System.Anonymous`, `System.View` and `System.Read`; the server needs nothing more.
- To keep part of the inventory away from the server, assign **No access** to the account on that part: the server then never sees it, whatever the caller scopes say.
- Put the user name and the password each in its own file, named by `vcenter.userFile` and `vcenter.passwordFile`.

<a id="vmware-vcenter-tools"></a>
### Per tool

Every call uses one session (`RetrieveServiceContent`, `Login`; `Logout` after `vcenter.idleLogoutSeconds` without calls or at shutdown). The inventory pass is `CreateContainerView`, `RetrievePropertiesEx` / `ContinueRetrievePropertiesEx` (or `CancelRetrievePropertiesEx` at the deadline) and `DestroyView`; it always reads clusters and hosts.

| tool | operation | objects read | caller scope (`clusters`) |
|---|---|---|---|
| `resolve_vm` | inventory pass | clusters, hosts, VMs | the cluster of the VM's host |
| `vm_state` | inventory pass | clusters, hosts, VMs | the cluster of the VM's host |
| `vm_location` | inventory pass | clusters, hosts, VMs, datastores | the cluster of the VM's host; only datastores mounted on a host of the caller's clusters are named |
| `host_state` | inventory pass | clusters, hosts, VMs | the cluster of the host |
| `host_vms` | inventory pass | clusters, hosts, VMs | the cluster of the host |
| `cluster_summary` | inventory pass | clusters, hosts, VMs | the cluster |
| `datastore_usage` | inventory pass | clusters, hosts, datastores | the clusters of the hosts that mount the datastore |
| `recent_vm_moves` | inventory pass; `CreateCollectorForEvents`, `RewindCollector`, `ReadNextEvents`, `DestroyCollector` | clusters, hosts (and VMs when `vm` is given); events of the move types | the cluster in the event, or the cluster the VM left |
| `recent_tasks` | inventory pass; `CreateCollectorForTasks`, `RewindCollector`, `ReadNextTasks`, `DestroyCollector` | clusters, hosts (and VMs when `vm` is given); tasks | the cluster of the task's VM, host or cluster |

Not given and never needed: any privilege beyond Read-only (power, migration, configuration, datastore browsing, console, guest operations, sessions of other users).

<a id="nutanix-prism"></a>
## nutanix-prism

<a id="nutanix-prism-account"></a>
### Prism account

- A Prism Element user (local or from a directory) with the **Viewer** role on every cluster of the configuration. Viewer reads and changes nothing.
- Put the user name and the password each in its own file, named by `prism.usernameFile` and `prism.passwordFile`. The same account is used for every cluster.

<a id="nutanix-prism-tools"></a>
### Per tool

Every request carries HTTP Basic credentials; no session is created. Paths are under `/PrismGateway/services/rest/v2.0`.

| tool | requests | caller scope (`clusters`) |
|---|---|---|
| `cluster_summary` | `GET /cluster`, `GET /hosts`, `GET /vms` | the cluster |
| `host_state` | `GET /cluster`, `GET /hosts` | the cluster |
| `vm_state` | `GET /cluster`, `GET /hosts`, `GET /vms` | the cluster |
| `alerts` | `GET /cluster`, `GET /alerts` | the cluster |
| `recent_tasks` | `GET /cluster`, `POST /tasks/list` (a read: Prism lists tasks with POST); `GET /tasks/{uuid}` for the subtasks of listed load-balancer (ADS) tasks (UUIDs only, at most `prism.maxSubtaskReads` per answer); `GET /vms` when `vm` is a name | the cluster |

Every tool reads `GET /cluster` first to check that the endpoint answers for the registered cluster.

Not given and never needed: any role above Viewer (Cluster Admin, User Admin), and any request other than these.

<a id="hpe-ilo"></a>
## hpe-ilo

<a id="hpe-ilo-account"></a>
### iLO account

- A local iLO user (or a directory group mapped to an iLO role) with only the **Login** privilege. Login is enough to read the system, the chassis and the IML.
- Do not give Remote Console, Virtual Media, Virtual Power and Reset, Host BIOS, Host NIC, Host Storage, Recovery Set, Configure iLO Settings or Administer User Accounts.
- Put the user name and the password each in its own file, named by `ilo.usernameFile` and `ilo.passwordFile`. The same account is used for every iLO.

<a id="hpe-ilo-tools"></a>
### Per tool

Every request is a `GET` with HTTP Basic credentials; no Redfish session is created.

| tool | requests | caller scope (`targets`) |
|---|---|---|
| `iml_events`, `roster_events` | `GET /redfish/v1/Systems/1/LogServices/IML/Entries/` (with `$expand`, `$top`, `$skip`, or the iLO's own next-page link to the same collection), and each entry of that log when the iLO gives references only | the iLO name |
| `server_health`, `power_state` | `GET /redfish/v1/Systems/1` | the iLO name |
| `hardware_inventory` | `GET /redfish/v1/Systems/1`, `GET /redfish/v1/Chassis/1` | the iLO name |

<a id="windows-ad"></a>
## windows-ad

<a id="windows-ad-account"></a>
### Directory account

- A domain user (for example a service account in its own OU) with **no group membership and no delegated right**. The default right of authenticated users to read user and group objects is enough.
- Expected to be readable by that default right (to be confirmed against the real directory at acceptance; a tool reports `unknown` for a value the directory did not return): `sAMAccountName`, `userPrincipalName`, `displayName`, `userAccountControl`, `msDS-User-Account-Control-Computed`, `msDS-UserPasswordExpiryTimeComputed`, `lockoutTime`, `badPwdCount`, `badPasswordTime`, `lastLogon`, `lastLogonTimestamp`, `pwdLastSet`, `accountExpires`, `whenCreated`, `whenChanged`, `member`, `memberOf`, and on the controllers `dnsHostName`, `dsServiceName`, `currentTime`, `isSynchronized`, `domainControllerFunctionality`, and `fSMORoleOwner` of the domain object.
- Do not give Domain Admins, Account Operators or any other group, any write or reset right, or the right to read confidential attributes. Password hashes are not readable and are never requested.
- Put the bind name (a DN or a user principal name) and the password each in its own file, named by `ldap.usernameFile` and `ldap.passwordFile`. The same account is used for every controller. Reaching the controllers needs only the LDAPS port (636) or, with StartTLS (or the opt-in plain LDAP of `ldap.security` `plain`), the LDAP port (389).

<a id="windows-ad-tools"></a>
### Per tool

Every call binds with the read-only account, runs the searches below and unbinds. Nothing else is sent. Every search has a size limit and a fixed attribute list.

| tool | operations | caller scope (`ous`) |
|---|---|---|
| `account_status` | on every configured controller of the domain: bind, one subtree search per permitted base with `(&(objectCategory=person)(objectClass=user)(sAMAccountName=<value>))` or `(userPrincipalName=<value>)`, at most 3 entries | the search base is each permitted OU (the domain base for `*`) |
| `account_search` | on the first controller that answers: bind, one subtree search per permitted base with `(&(objectCategory=person)(objectClass=user)(\|(sAMAccountName=<value>*)(userPrincipalName=<value>*)(displayName=<value>*)(cn=<value>*)))`, at most `maxRows` + 1 entries | as above |
| `group_members` | on the first controller that answers: bind; per permitted base a subtree search for the group `(&(objectCategory=group)(\|(sAMAccountName=<value>)(cn=<value>)))`, then `(&(objectCategory=person)(objectClass=user)(memberOf=<group DN>))` (at most `maxRows` + 1) and `(&(objectCategory=group)(memberOf=<group DN>))` (at most 50) | as above; the group and its members must be inside the caller's OUs |
| `domain_controllers` | on every configured controller: bind, a base search of the root entry (`dnsHostName`, `dsServiceName`, `currentTime`, `isSynchronized`, `domainControllerFunctionality`) and a base search of the domain object (`fSMORoleOwner`) | none (the tool permission only) |

Every value in `<value>` is a caller's text after checks and RFC 4515 escaping; a caller never gives a filter. The bind account is rejected by the directory when its password is wrong: the server then stops binding for `ldap.bindFailureCooldownSec` so that the account is not locked.

Not given and never needed: any group membership, any write, reset or unlock right, and any request other than bind, search and unbind (and StartTLS before the bind).

<a id="elastic-logs"></a>
## elastic-logs

<a id="elastic-logs-account"></a>
### Elasticsearch account

- An API key (the file holds the base64 value of `id:key`, named by `elastic.apiKeyFile`) or a user (`elastic.usernameFile` and `elastic.passwordFile`) with a role that has **only** index privileges on the configured indices: `read` and `view_index_metadata`. No cluster privilege, and no `write`, `delete`, `manage` or `create_index` privilege.
- Example role body (adjust the patterns to every configured index: `logon.*.index`, `events.*.index`, `accountEvents.index`):

```json
{ "indices": [ { "names": ["winlogbeat-*", "filebeat-*", "syslog-*", "esxi-syslog-*"], "privileges": ["read", "view_index_metadata"] } ] }
```

- Reaching the cluster needs only its HTTPS port (by default 9200).

<a id="elastic-logs-tools"></a>
### Per tool

| tool | requests | caller scope |
|---|---|---|
| `logons_by_account`, `logons_by_host` | Windows: `POST /<index>/_search` twice (an aggregation over the successful-logon event, then a count of what the source holds in the window). Linux: `POST /<index>/_pit?keep_alive=<pitKeepAlive>`, then `POST /_search` with that point in time page after page (`search_after`), then `DELETE /_pit`; by host also one `POST /<index>/_search` count | `logsources` (`windows`, `linux`) and `hosts` (host name patterns; `logons_by_account` needs `*`) |
| `host_events` | `POST /<index>/_search`: one aggregation per source over the errors and warnings of the asked hosts (counts by level, host and group, the newest examples), and, as needed, a count of the hosts that sent any record and the oldest record of the index (`size` 1) | `logsources` (`windows`, `linux`, `esxi`) and `hosts` (a caller limited to some hosts must name them, by name) |
| `vmotion_events` | `POST /<index>/_search`: the migration lines of the window (at most `vmotion.maxLines`, oldest first) and the oldest record of the index | `logsources` (`esxi`); `hosts` must be `*` |
| `account_events` | `POST /<index>/_search`: one aggregation over the Security events of the account (a count, examples, reasons and origins per kind) and a count of the hosts that sent any Security record | `logsources` (`windows`); `hosts` must be `*` |

Search is a read. A point in time is the only state these requests create on the cluster: it is kept at most `pitKeepAlive` between pages, closed when the call ends and expires by itself otherwise. Not given and never needed: any cluster privilege and any privilege that writes, deletes or manages an index.

<a id="kubernetes"></a>
## kubernetes

<a id="kubernetes-account"></a>
### Service account

- A service account with **only** `get` and `list` on: `pods`, `pods/log`, `events` and `nodes` (core API), `deployments` (`apps`), and `pods` and `nodes` of `metrics.k8s.io`. The example `servers/kubernetes/rbac/read-only.yaml` is exactly this, and a test of this repository fails if it names anything else.
- Do not grant `secrets`, `configmaps`, any write verb, `pods/exec`, `pods/attach`, `pods/portforward`, any `proxy` subresource or a wildcard. The server has no code that calls them, but the account should not be able to.
- Put the service account token in a file named by `clusters.<name>.tokenFile`. The server reads the file again for every call, so a rotated token is used without a restart. Reaching the API server needs only its HTTPS port (usually 6443).
- A deployer who binds the namespace role per namespace must still bind the node role for the cluster: `node_status` and `resource_usage` of nodes answer `source_permission_denied` without it. Grant the same namespaces to the callers in the server configuration.

<a id="kubernetes-tools"></a>
### Per tool

Every request is a `GET` with the service account token; no watch, no write. Names and selectors are built by the program from checked values.

| tool | requests | caller scope |
|---|---|---|
| `list_pods` | `GET /api/v1/namespaces/<namespace>/pods` (or `GET /api/v1/pods` for a caller who may read every namespace) with `limit`, `continue`, and optionally `fieldSelector=status.phase=<phase>` and `labelSelector=<key>=<value>` | `namespaces` |
| `pod_detail` | `GET /api/v1/namespaces/<namespace>/pods/<pod>` | `namespaces` |
| `pod_logs_tail` | `GET /api/v1/namespaces/<namespace>/pods/<pod>` (to check the containers), then `GET /api/v1/namespaces/<namespace>/pods/<pod>/log` with `container`, `tailLines`, `limitBytes`, `previous` | `namespaces` |
| `deployments` | `GET /apis/apps/v1/namespaces/<namespace>/deployments` (or `GET /apis/apps/v1/deployments`) with `limit`, `continue`, optionally `labelSelector` | `namespaces` |
| `events` | `GET /api/v1/namespaces/<namespace>/events` (or `GET /api/v1/events`) with `limit`, `continue`, optionally `fieldSelector` on `type` and `involvedObject.name` | `namespaces` |
| `node_status` | `GET /api/v1/nodes` with `limit`, `continue`, optionally `fieldSelector=metadata.name=<node>` | `clusters` |
| `resource_usage` | for nodes: `GET /apis/metrics.k8s.io/v1beta1/nodes` and `GET /api/v1/nodes` (allocatable); for pods: `GET /apis/metrics.k8s.io/v1beta1/namespaces/<namespace>/pods` (or `GET /apis/metrics.k8s.io/v1beta1/pods`) | `clusters` for nodes, `namespaces` for pods |

Not given and never needed: any write, any `exec`, `attach`, `portforward` or `proxy`, `secrets`, `configmaps`, and any request other than the `GET`s above.

<a id="rancher"></a>
## rancher

<a id="rancher-account"></a>
### Rancher user and token

- A Rancher user that can only view: no administrator role, and no owner or member role on any cluster. The rights needed are reading cluster, project and node objects of the clusters to be shown. The names of the built-in roles differ between Rancher versions: at acceptance, check that the account can list clusters, projects and nodes and can do nothing else.
- Create an API token for that user and put it in a file named by `rancher.tokenFile`. The server reads the file again for every call. Reaching Rancher needs only its HTTPS port.

<a id="rancher-tools"></a>
### Per tool

Every request is a `GET` with the API token as a Bearer header; the client has one request function with a fixed method and three collections.

| tool | requests | caller scope (`clusters`) |
|---|---|---|
| `clusters` | `GET /v3/clusters` with `limit` and `marker`, page by page | the cluster name; clusters outside the scope are left out |
| `projects` | `GET /v3/clusters` with `name`, then `GET /v3/projects` with `clusterId`, `limit` and `marker` | the cluster name |
| `nodes` | `GET /v3/clusters` with `name`, then `GET /v3/nodes` with `clusterId`, `limit` and `marker` | the cluster name |
| `cluster_health` | `GET /v3/clusters` with `name`, then `GET /v3/nodes` with `clusterId`, `limit` and `marker` | the cluster name |

Not given and never needed: any write, any token or credential object, and any path other than the three collections.

<a id="linux-host"></a>
## linux-host

<a id="linux-host-account"></a>
### Account on each host

- A dedicated local account (the examples call it `opsmcp`): not in `wheel`, no `sudo` rule, no password login, its home and `~/.ssh` owned by root and not writable by the account, no `.bashrc` or other login script. Nothing else runs as it.
- One line in its `authorized_keys`, see `servers/linux-host/remote/authorized_keys.example`: `restrict,command="/usr/local/libexec/ops-mcp-ro"` plus `from=` with the address of this service. `restrict` turns off pty, forwarding, agent, X11 and `~/.ssh/rc`; `command=` makes sshd run the script and nothing else, with the request of the client available only as `SSH_ORIGINAL_COMMAND`. The `Match User` block of `servers/linux-host/remote/sshd_config.example` sets the same limits once more on the server side; it turns off TCP forwarding and forwarding to Unix sockets separately (two switches in OpenSSH, the second from OpenSSH 6.7). Check the effective settings of the account with `sshd -T -C user=opsmcp,host=localhost,addr=192.0.2.1`: `allowtcpforwarding` and `allowstreamlocalforwarding` must both be `no`.
- The script `servers/linux-host/remote/ops-mcp-ro` is copied to `/usr/local/libexec/ops-mcp-ro` (owned by root, mode `0755`). Record its `sha256sum` when you deploy it and compare after every change. A test of this repository runs this same file, unchanged, against a real sshd.
- For `journal_summary` the account needs to read the system journal: put it in the group `systemd-journal` (or `adm`). That is the only group it gets. Without it the tool answers `partial` and says `journalGroupMissing`.
- The private key of the service (a file named by `ssh.keyFile`, ed25519 recommended) belongs to this service only; give each host the public part only. Take the host key fingerprints (`hostKeys`) from the host itself, for example with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.
- Reaching a host needs only its SSH port, from the address of this service.

<a id="linux-host-tools"></a>
### Per tool

Every request is one SSH `exec` of a fixed request form. The script on the host then runs only the commands below, by absolute path, with a time limit, and writes nothing.

| tool | what the script runs on the host | access needed |
|---|---|---|
| `uptime` | reads `/proc/uptime`, `/proc/loadavg`, `/proc/stat`, `/proc/cpuinfo` and `/etc/os-release`; `uname -r` and `date +%s` | none beyond a normal account |
| `services` | `systemctl list-units --type=service --all` and `systemctl list-unit-files --type=service`, both read only | none |
| `disk_usage` | `df -P -T -l -B1` and `df -P -i -l`, pseudo file systems left out | none |
| `package_versions` | `rpm -q` with a fixed output format, once for each name | none |
| `journal_summary` | `journalctl --no-pager -o json -p <priority>` with `--since`, `--until`, `-n <lines>`, optionally `-u <unit>`; the output goes through `awk`, which passes whole lines only, up to 3 MB | the group `systemd-journal` or `adm` |

Caller scope: `hosts`, the host name. Not given and never needed: `sudo`, any group other than the journal group, any write, a shell, and any command other than the ones above.

<a id="windows-host"></a>
## windows-host

<a id="windows-host-account"></a>
### Endpoint, group and account on each host

- A WinRM listener over HTTPS (port 5986 by default) with a certificate whose name is the address this service connects to, issued by a CA that the container trusts (`winrm.caFile`). Plain HTTP (5985) is not used. Reaching a host needs only that port, from this service.
- A dedicated group (the examples call it `EXAMPLE\ops-mcp-readers`) and a dedicated account that is a member of it, and of nothing else: not an administrator, not in a remote management group. A domain account works with NTLM or Kerberos; a local account works with NTLM over HTTPS. The password file or keytab belongs to this service only.
- The endpoint is registered once per host by a local administrator: `servers/windows-host/remote/Register-OpsMcpEndpoint.ps1 -ReaderGroup 'EXAMPLE\ops-mcp-readers'`. It checks that the group exists, copies the role file `OpsMcpRead.psrc` into a module, writes a session file (`RestrictedRemoteServer`, `NoLanguage`, execution policy `Restricted`, the group mapped to the role `OpsMcpRead`, run as a virtual account in the group `Event Log Readers` and not an administrator, see `remote/OpsMcpEndpoint.pssc.example`), checks it with `Test-PSSessionConfigurationFile` and registers it. It asks before each change (`-WhatIf` shows them), prints the SHA-256 checksum of the role file (record it, compare after every change), and restarts the WinRM service unless `-NoServiceRestart` is given: existing remote sessions are dropped for a moment, so choose the time. `-Unregister` removes the endpoint.
- The role file shows exactly five functions: `Get-OpsMcpUptime`, `Get-OpsMcpServices`, `Get-OpsMcpDisk`, `Get-OpsMcpUpdates`, `Get-OpsMcpEvents`. No other cmdlet, command, provider or external program is visible to the account. A JEA function body is not itself restricted by the session language mode, which is why the bodies are short, read-only and take only validated parameters (a test of this repository checks that no body uses a verb that changes anything).
- A tool that fails acceptance on a real host is switched off and marked as not verified (decision M14), not left half working.
- Names of the Windows built-in groups and the rights a virtual account needs to read the services, volumes and event logs can differ between Windows versions; at acceptance, check on one real host that every tool answers and that the account is not an administrator. A read the account may not do is answered `source_permission_denied`, never an empty result.

<a id="windows-host-tools"></a>
### Per tool

Every request is one PowerShell remoting call of one fixed function with parameters of fixed forms. Each function reads, writes nothing and returns one JSON line.

| tool | function and what it reads on the host | access needed |
|---|---|---|
| `uptime` | `Get-OpsMcpUptime`: `Win32_ComputerSystem`, `Win32_OperatingSystem` and `Win32_Processor`, and the restart-pending markers in the registry (read) | none beyond a normal account |
| `services` | `Get-OpsMcpServices` (parameters `State`, `Name`): `Win32_Service` | the virtual account |
| `disk_usage` | `Get-OpsMcpDisk`: `Win32_Volume` of fixed local disks | the virtual account |
| `installed_updates` | `Get-OpsMcpUpdates`: `Win32_QuickFixEngineering` | none beyond a normal account |
| `event_log_summary` | `Get-OpsMcpEvents` (parameters `Log`, `Level`, `StartUtc`, `EndUtc`, `Provider`, `Max`, `Samples`, `MessageChars`, `FromMs`, `ToMs`): `Get-WinEvent` with a filter on the System or Application log; the Security log cannot be asked for | the group `Event Log Readers` (the virtual account is in it) |

Caller scope: `hosts`, the host name. Not given and never needed: administrator rights, the Security log, any write, any script text, and any command other than the five functions.
