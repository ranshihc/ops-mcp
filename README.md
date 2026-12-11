# ops-mcp

English | [繁體中文](README.zh-TW.md)

Read-only [MCP](https://modelcontextprotocol.io) servers for infrastructure operations. Each server answers questions about one kind of source (an asset inventory, metrics, virtualization, directory, logs, hosts) through a small set of fixed, read-only tools. A model picks a tool and gives typed values; it never writes a query, a command or a path.

<a id="status"></a>
## Status

Work in progress. Available so far: the shared libraries (TypeScript and Python) and eleven servers:

| server | source | tools |
|---|---|---|
| `inventory-sql` | PostgreSQL views of an asset inventory | `resolve_asset`, `list_assets`, `count_assets`, `asset_relations`, `location_history`, `host_vm_history` |
| `prometheus-metrics` | Prometheus HTTP API | `metric_stats`, `metric_rank`, `target_list` |
| `vmware-vcenter` | VMware vCenter (vSphere API) | `resolve_vm`, `vm_state`, `vm_location`, `host_state`, `host_vms`, `cluster_summary`, `datastore_usage`, `recent_vm_moves`, `recent_tasks` |
| `nutanix-prism` | Nutanix Prism Element (v2 REST API) | `cluster_summary`, `host_state`, `vm_state`, `alerts`, `recent_tasks` |
| `hpe-ilo` | HPE iLO (Redfish) | `iml_events`, `roster_events`, `server_health`, `power_state`, `hardware_inventory` |
| `windows-ad` | Active Directory (LDAP over TLS) | `account_status`, `account_search`, `group_members`, `domain_controllers` |
| `elastic-logs` | Elasticsearch (Windows logon, Security, System and Application events; Linux system logs and sshd lines; ESXi syslog) | `logons_by_account`, `logons_by_host`, `host_events`, `vmotion_events`, `account_events` |
| `kubernetes` | Kubernetes API | `list_pods`, `pod_detail`, `pod_logs_tail`, `deployments`, `events`, `node_status`, `resource_usage` |
| `rancher` | Rancher (v3 API) | `clusters`, `projects`, `nodes`, `cluster_health` |
| `linux-host` | Linux hosts over SSH (RHEL 7, 8, 9) | `uptime`, `services`, `disk_usage`, `package_versions`, `journal_summary` |
| `windows-host` | Windows hosts over WinRM, through a JEA endpoint | `uptime`, `services`, `disk_usage`, `installed_updates`, `event_log_summary` |

No release has been published yet.

<a id="how-it-works"></a>
## How it works

- Each server is one container that speaks MCP Streamable HTTP (stateless) on `/mcp` and reports liveness on `/healthz`.
- Every request carries a bearer token. The server checks the token itself and gives each caller only the tools and data scopes its configuration grants; anything not granted is refused.
- Every tool returns the same result shape (`schema/result.schema.json`): status, facts, a count with its precision, coverage, the time it describes, limitations and the source. An answer is never more certain than the source allows.
- Every call writes one audit line (caller name, tool, argument summary, status, count, duration), never the response content.
- Limits per call: a deadline, a row or series cap and a response byte cap. Hitting one gives a `partial` result that names the limit.

See [docs/en/concepts.md](docs/en/concepts.md) and [docs/en/architecture.md](docs/en/architecture.md).

<a id="read-only"></a>
## Read only

1. The source account has only read rights (see [docs/en/accounts-and-permissions.md](docs/en/accounts-and-permissions.md)). This is the main guarantee.
2. The server has no write path: each tool runs a fixed operation built by the program from validated values.
3. Tests prove both: allowed reads work, and an over-privileged test account still changes nothing.

Details: [docs/en/security-model.md](docs/en/security-model.md).

<a id="quick-start"></a>
## Quick start

The steps below start `prometheus-metrics` on one host. Every path in them is relative to the repository root.

1. Build the image:

```sh
docker build -f servers/prometheus-metrics/Dockerfile -t ops-mcp-prometheus-metrics .
```

2. Make the configuration and the cursor key, and a token for the first caller (the last line prints the token's hash):

```sh
mkdir -p ops-mcp/config ops-mcp/secrets && chmod 700 ops-mcp/secrets
cp servers/prometheus-metrics/config.example.json ops-mcp/config/config.json
openssl rand -base64 48 > ops-mcp/secrets/cursor-key && chmod 644 ops-mcp/secrets/cursor-key
token=$(openssl rand -base64 32); printf '%s' "$token" | sha256sum
```

   The files are readable by the service user `node` (uid 1000) inside the container; the `secrets` directory stays closed to other host users.

3. In `ops-mcp/config/config.json`, set `prometheus.url` to an https address of your Prometheus that the container can reach; its certificate must verify (a private CA: [deploy-docker](docs/en/deploy-docker.md#run)). Plain http is accepted only for a loopback address, and loopback is the container's own network: `127.0.0.1` in the container is the container, not the host. For a Prometheus container on the same host over http, see [Prometheus over http on the same host](docs/en/deploy-docker.md#same-host-http). Put the printed hash in `callers[0].tokenSha256`. Remove the callers you do not need. The example writes audit lines to standard error (`"auditFile": "-"`), so the container needs no writable path.

4. Start the container:

```sh
docker run -d --name ops-mcp-prometheus-metrics --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/ops-mcp/config:/config:ro" \
  -v "$PWD/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro" \
  ops-mcp-prometheus-metrics
```

5. Check it: health, then one tool call with the token (it answers from your Prometheus, or says why it could not, for example `source_unreachable`), then the audit line of that call in the container log:

```sh
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/mcp -H "authorization: Bearer $token" -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"target_list","arguments":{"layer":"host"}}}'
docker logs ops-mcp-prometheus-metrics
```

Next: [docs/en/deploy-docker.md](docs/en/deploy-docker.md) (inventory-sql, an audit file, a private CA) and `examples/docker-compose.yml`.

<a id="documentation"></a>
## Documentation

| document | contents |
|---|---|
| [concepts](docs/en/concepts.md) | tools, MCP servers and containers |
| [architecture](docs/en/architecture.md) | HTTP service, authentication, audit, limits |
| [security-model](docs/en/security-model.md) | read-only guarantee, caller authorization, free-text tools |
| [result-format](docs/en/result-format.md) | the result contract |
| [deploy-docker](docs/en/deploy-docker.md) | images, configuration, compose |
| [deploy-offline](docs/en/deploy-offline.md) | moving images into an offline network |
| [accounts-and-permissions](docs/en/accounts-and-permissions.md) | least privilege per tool |
| [connect-clients](docs/en/connect-clients.md) | connecting MCP clients |
| [model-guidance](docs/en/model-guidance.md) | advice for local models |
| [testing](docs/en/testing.md) | tests and synthetic data |

<a id="terms"></a>
## Terms of use

This repository and its images are public for viewing only. The author reserves all rights and grants no one permission to copy, modify, distribute or use the code or the images, and they may not be used for commercial purposes. The deployment examples in the documentation are for the author and for those the author has authorized. To ask for permission, contact the author through the GitHub account `ranshihc`.

There is no license file on purpose. Contributions (issues with code, pull requests) are not accepted. To report a security problem, see [SECURITY.md](SECURITY.md).
