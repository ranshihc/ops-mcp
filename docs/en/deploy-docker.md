# Deploy with Docker

[繁體中文](../zh-TW/deploy-docker.md)

<a id="images"></a>
## Images

One image per server, `linux/amd64`, running as a non-root user with uid 1000 (`node` in the Node images, `app` in the Python images). Images will be published as `ghcr.io/ranshihc/ops-mcp-<server>`; until the first release, build them yourself:

```sh
docker build -f servers/inventory-sql/Dockerfile --build-arg VERSION=0.1.0 -t ops-mcp-inventory-sql .
```

When pulling a published image, pin it by digest (`image@sha256:...`) and compare the digest with the release notes.

<a id="configuration"></a>
## Configuration

- The container reads the JSON file named by `OPS_MCP_CONFIG` (default `/config/config.json`). Start from `servers/<server>/config.example.json`.
- The `common` block is the same for every server: `listen`, `cursorKeyFile`, `cursorTtlSeconds`, `auditFile`, `maxResponseBytes`, `disabledTools`, `callers`.
- An invalid configuration stops the server at start, printing the field paths that are wrong (not their values).
- Take `config.example.json` from the same release as the image. A newer example can hold settings an older image rejects at start: the view `guide` of `inventory-sql` needs v0.1.0-rc.3 or later. Before you run or go back to an older image, go back to a configuration that release accepts (for v0.1.0-rc.2, remove `guide` from every view).

<a id="secrets"></a>
## Secrets

Put each secret in its own file and mount the files read-only, for example as Docker secrets:

| file | content | named by |
|---|---|---|
| cursor key | 32 or more random bytes, any text encoding | `common.cursorKeyFile` |
| database password | the password of the read-only role | `database.passwordFile` |
| Prometheus token | optional, for an authenticating proxy | `prometheus.bearerTokenFile` |
| vCenter user name | the user of the read-only vCenter account | `vcenter.userFile` |
| vCenter password | its password | `vcenter.passwordFile` |
| Prism user name | the user of the Prism Viewer account | `prism.usernameFile` |
| Prism password | its password | `prism.passwordFile` |
| iLO user name | the user of the iLO account with the Login privilege | `ilo.usernameFile` |
| iLO password | its password | `ilo.passwordFile` |

Create a caller token and its hash:

```sh
token=$(openssl rand -base64 32); printf '%s' "$token" | sha256sum
```

Give the token to the caller's front end and put only the hash in `callers[].tokenSha256`.

<a id="run"></a>
## Run

Every file the configuration names must exist in the container before the server starts: the configuration itself, `common.cursorKeyFile`, `database.passwordFile` and `database.ssl.caFile` (inventory-sql), `prometheus.bearerTokenFile` when set. A missing file stops the server at start with the name of the setting. The quick start in the README runs `prometheus-metrics`; `inventory-sql` adds the database password (the cursor key is made the same way):

```sh
mkdir -p /srv/ops-mcp/inventory-sql/config /srv/ops-mcp/secrets && chmod 700 /srv/ops-mcp/secrets
cp servers/inventory-sql/config.example.json /srv/ops-mcp/inventory-sql/config/config.json
printf '%s' '<password of the read-only role>' > /srv/ops-mcp/secrets/inventory-db-password
chmod 644 /srv/ops-mcp/secrets/inventory-db-password
docker run -d --name ops-mcp-inventory-sql --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8081:8080 \
  -v /srv/ops-mcp/inventory-sql/config:/config:ro \
  -v /srv/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro \
  -v /srv/ops-mcp/secrets/inventory-db-password:/run/secrets/ops-mcp-inventory-db-password:ro \
  ops-mcp-inventory-sql
```

- The service runs as `node` (uid 1000). Mounted files must be readable by it; mounting single files keeps the host directory closed to other users.
- `database.ssl.caFile` in the example points into `/config`: put the CA of the database certificate there, or remove the setting when the certificate is from a public CA.
- With `"auditFile": "-"` (the examples) audit lines go to the container log and no writable path is needed. To write an audit file instead, set `common.auditFile` (for example `/audit/inventory-sql.jsonl`) and mount a directory the service user may write:

```sh
mkdir -p /srv/ops-mcp/audit && sudo chown 1000:1000 /srv/ops-mcp/audit && chmod 700 /srv/ops-mcp/audit
```

  and add `-v /srv/ops-mcp/audit:/audit` to the run command.
- For a private CA (Prometheus over https), mount the PEM file and set `NODE_EXTRA_CA_CERTS` to its path. For PostgreSQL, use `database.ssl.caFile`.
- `examples/docker-compose.yml` runs both stage-1 servers with the same files.
- `vmware-vcenter` is started the same way, with the vCenter user name and password files:

```sh
docker run -d --name ops-mcp-vmware-vcenter --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8082:8080 \
  -v /srv/ops-mcp/vmware-vcenter/config:/config:ro \
  -v /srv/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro \
  -v /srv/ops-mcp/secrets/vcenter-user:/run/secrets/ops-mcp-vcenter-user:ro \
  -v /srv/ops-mcp/secrets/vcenter-password:/run/secrets/ops-mcp-vcenter-password:ro \
  ops-mcp-vmware-vcenter
```

  When the vCenter certificate is signed by a private CA, put the CA's PEM file in the configuration directory and set `vcenter.caFile` (for example `/config/vcenter-ca.pem`).
- `nutanix-prism` and `hpe-ilo` are started the same way, with their user name and password files (`/run/secrets/ops-mcp-prism-user` and `/run/secrets/ops-mcp-prism-password`, or `/run/secrets/ops-mcp-ilo-user` and `/run/secrets/ops-mcp-ilo-password`, as in their `config.example.json`). A private CA is given with `NODE_EXTRA_CA_CERTS`:

```sh
docker run -d --name ops-mcp-hpe-ilo --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8084:8080 \
  -e NODE_EXTRA_CA_CERTS=/config/ilo-ca.pem \
  -v /srv/ops-mcp/hpe-ilo/config:/config:ro \
  -v /srv/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro \
  -v /srv/ops-mcp/secrets/ilo-user:/run/secrets/ops-mcp-ilo-user:ro \
  -v /srv/ops-mcp/secrets/ilo-password:/run/secrets/ops-mcp-ilo-password:ro \
  ops-mcp-hpe-ilo
```

  iLOs often come with self-signed certificates. Replace them with certificates from your CA, or put each iLO's certificate in the PEM file; the server never turns certificate checks off.

- `windows-ad` is started the same way, with the bind name and password files (`/run/secrets/ops-mcp-ad-bind-name` and `/run/secrets/ops-mcp-ad-bind-password`, as in its `config.example.json`). It reaches the controllers over TLS: LDAPS (port 636), or StartTLS on port 389 with `ldap.security` set to `starttls`. The controller certificates must carry the host names used in the URLs; a private CA is given with `NODE_EXTRA_CA_CERTS`. Controllers without a certificate can be read over plain LDAP on port 389 only by naming them in `ldap.plainLdapHosts` with `ldap.security` `plain` (see [security-model](security-model.md#windows-ad)); the password then crosses the network unencrypted. After the bind account's password is fixed on the directory, restart the container: the credential files are read at start, and a rejected bind pauses all controllers for `ldap.bindFailureCooldownSec`.

- `elastic-logs` is started the same way, with the API key file (`/run/secrets/ops-mcp-elastic-api-key`, as in its `config.example.json`) or a user name and password file pair. It reaches the cluster only over HTTPS; the cluster certificate must carry the host name used in `elastic.url`, and a private CA is given with `NODE_EXTRA_CA_CERTS`. Map the fields of `logon.windows` and `logon.linux` to your own indices before the first start: the defaults are the Elastic Common Schema and Winlogbeat names.

- `kubernetes` is started the same way, with the service account token file (`/run/secrets/ops-mcp-k8s-prod-token`) and the CA file of the API server (`/run/secrets/ops-mcp-k8s-prod-ca`), as in its `config.example.json`. Create the account and its rights first from `servers/kubernetes/rbac/read-only.yaml` (adjust it and apply it with a cluster administrator account). It reaches the API server only over HTTPS; the certificate must carry the name used in `clusters.<name>.server`, or set `tlsServerName`. A long-lived token Secret and a short-lived token that is refreshed in the file both work, because the file is read for every call.

- `rancher` is started the same way, with the API token file (`/run/secrets/ops-mcp-rancher-token`, as in its `config.example.json`). It reaches Rancher only over HTTPS; a private CA is given with `NODE_EXTRA_CA_CERTS`.

- `linux-host` is started the same way, with the SSH private key file (`/run/secrets/ops-mcp-ssh-key`, as in its `config.example.json`; add `passphraseFile` if the key has a passphrase). It needs a network path to the SSH port of each host and nothing else. Prepare each host first as described in [accounts-and-permissions](accounts-and-permissions.md#linux-host): the account, the script, the `authorized_keys` line with `from=` set to the address of this container's host (the address the hosts see), and the host key fingerprints in the configuration. The files for the host are in `servers/linux-host/remote/` and are not part of the image.

- `windows-host` is started the same way, with the password file (`/run/secrets/ops-mcp-winrm-password`, as in its `config.example.json`) and the CA file of the hosts' certificates (`/run/secrets/ops-mcp-winrm-ca.pem`). It needs a network path to the WinRM HTTPS port of each host (5986 by default) and nothing else. Prepare each host first as described in [accounts-and-permissions](accounts-and-permissions.md#windows-host): the HTTPS listener, the group and account, and the endpoint registered with `servers/windows-host/remote/Register-OpsMcpEndpoint.ps1`; those files are not part of the image. For Kerberos (`winrm.auth` `kerberos`) give DNS names as host addresses, mount the `krb5.conf` of the realm at `/etc/krb5.conf` (read only) and, instead of a password, the keytab file named by `winrm.keytabFile`; the image holds the Kerberos libraries and nothing of your realm. The service uses an in-memory credential cache, so nothing is written to the container.

<a id="same-host-http"></a>
## Prometheus over http on the same host

Plain http is accepted only for a loopback address, and inside a container loopback is the container itself. A Prometheus that runs in a container on the same host and serves plain http can still be used: run the MCP server in the network of the Prometheus container (`--network container:<name>`). The two containers then share one network, and `http://127.0.0.1:9090` from the MCP server is that Prometheus. A container that joins another's network cannot publish ports, so the MCP port is published on the Prometheus container:

```sh
# the Prometheus container, with the MCP port published next to its own (keep its other options as they are)
docker run -d --name prometheus -p 127.0.0.1:9090:9090 -p 127.0.0.1:8080:8080 prom/prometheus
# the MCP server in its network; prometheus.url is http://127.0.0.1:9090
docker run -d --name ops-mcp-prometheus-metrics --network container:prometheus \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/ops-mcp/config:/config:ro" \
  -v "$PWD/ops-mcp/secrets/cursor-key:/run/secrets/ops-mcp-cursor-key:ro" \
  ops-mcp-prometheus-metrics
```

- Nothing else in the Prometheus container may listen on the MCP port (`common.listen.port`, 8080).
- When the Prometheus container is recreated, recreate the MCP container too: it keeps the network of the old one.
- Checked with Docker Engine 29 on Linux and Prometheus 3.16.0: `metric_stats` answered from the Prometheus container over `http://127.0.0.1:9090`.
- A Prometheus that runs on the host itself, outside a container, is not covered: give it https with a certificate the MCP server can verify.
- A Prometheus on another host that serves only plain http and is read without credentials can be allowed by name with `prometheus.plainHttpHost` (see [security-model](security-model.md#prometheus-metrics)); prefer https whenever the source can offer it.

<a id="python-updates"></a>
## Keeping Python dependencies current

Dependabot's `uv` updates for `uv.lock` do not run while its `uv` version is older than the one the repository pins, so no pull request is opened for the Python packages (`pypsrp`, `uvicorn` and others). Until that changes, run `uv lock --upgrade` in a clean checkout now and then, run the Python tests, and review the diff of `uv.lock` before merging it. The npm, GitHub Actions and Docker updates are not affected.

<a id="health"></a>
## Health and logs

- `GET /healthz` answers without a token.
- Audit lines go to `common.auditFile` (or standard error with `-`); program errors go to standard error with the `requestId`.
