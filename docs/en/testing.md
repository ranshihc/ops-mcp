# Testing

[繁體中文](../zh-TW/testing.md)

<a id="run"></a>
## Run the tests

Node 22.18 or later runs the TypeScript sources directly.

```sh
npm ci
npm run check
```

`npm run check` runs the type check, the tests, the document-pair check and the generic publishing scan.

The Python part (`shared-py`, `vmware-vcenter`, `windows-host`) uses Python 3.15 and uv 0.13.13, with every version locked in `uv.lock`:

```sh
uv sync --frozen --all-packages
uv run --frozen --no-sync pytest
```

<a id="postgresql"></a>
## PostgreSQL integration test

`servers/inventory-sql/tests/pg.test.ts` runs only when `PGTEST_HOST` is set. `servers/inventory-sql/tests/run-pg-sandbox.sh` starts a throw-away PostgreSQL 16 inside a container without network and runs it:

```sh
docker run --rm --network none -v "$PWD":/src:ro <image-with-postgresql-16-and-node-22> bash /src/servers/inventory-sql/tests/run-pg-sandbox.sh
```

It loads `servers/inventory-sql/tests/fixture.sql` (synthetic data), creates a read-only role and an over-privileged role, and checks that no tool call changes any data, even through the over-privileged role.

<a id="fake-prometheus"></a>
## Fake and real Prometheus

`servers/prometheus-metrics/tests/fake-prometheus.ts` answers the few query shapes the tools send, over synthetic targets, and can simulate errors, timeouts, redirects, oversized and malformed answers.

`servers/prometheus-metrics/tests/real-prometheus.test.ts` asks a real Prometheus the same questions and expects the same answers. `servers/prometheus-metrics/tests/make-openmetrics.ts` writes the fake's samples as OpenMetrics text; `promtool tsdb create-blocks-from openmetrics` loads them, and Prometheus runs with `--query.lookback-delta=30s` so a missing minute stays missing. CI does this in the `prometheus` job; offline, with the `prometheus` and `promtool` binaries of the pinned image:

```sh
docker run --rm --network none -v "$PWD":/src:ro -v <directory with prometheus and promtool>:/p:ro <node-26-image> sh /src/servers/prometheus-metrics/tests/run-real-prometheus.sh
```

<a id="vcsim"></a>
## vCenter simulator

`servers/vmware-vcenter/tests/test_vcsim.py` runs only when `OPS_MCP_VCSIM_URL` is set. It uses vcsim, the vCenter simulator of govmomi, and govc to make a history (power cycle, migration, removal), asks every tool, and checks that a call of every tool through vcsim's all-powerful account changes neither the inventory nor the events nor the tasks. CI does this in the `python` job, with vcsim listening on the loopback of the test container:

```sh
vcsim -l 127.0.0.1:8989 -tls=false -username u -password p -cluster 2 -host 2 -standalone-host 1 -vm 2 -ds 1 -api-version 7.0 &
OPS_MCP_VCSIM_URL=http://127.0.0.1:8989 OPS_MCP_GOVC=govc uv run --frozen --no-sync pytest
```

vcsim is not vCenter, so the tests do not assert where the two differ: vcsim's event type filter leaves out power-on events raised through govc, its `VmMigratedEvent.host` is the source host (vCenter gives the destination), and its destroy task names an object pyVmomi cannot read (the tool answers `source_shape`). The rest of the behaviour is tested against a synthetic source (`fake_source.py`).

<a id="fake-prism-ilo"></a>
## Fake Prism and iLO

`servers/nutanix-prism/tests/fake-prism.ts` pages hosts, VMs, alerts and tasks like Prism Element v2 (including the inclusive end of its alert range) over synthetic clusters. `servers/hpe-ilo/tests/fake-ilo.ts` serves the IML in the three shapes iLOs use (expanded `Members`, `Items`, bare references), a system and a chassis. Both record every request, so the tests check that only read requests on the documented paths reach the source; both can fail a page, answer with an error, redirect or hang. Among the cases: a wrong cluster UUID and rows of another cluster (Prism Element and Prism Central kept apart); for the iLO, paging interrupted, invalid times (`0000-…`, years before 2005, February 30), some iLOs failing, the per-call limit and the deadline.

<a id="fake-ldap"></a>
## Fake directory

`servers/windows-ad/tests/fake-ldap.ts` is a small LDAP server (LDAPS, StartTLS or plain LDAP, simple bind, the usual search filters) over synthetic domains, accounts and groups. Its certificate is made fresh for each run, so no key or certificate is stored in the repository. It reads requests with its own BER reader, not with the client library, so the tests see what the client really put on the wire, and it records every operation: the tests check that only bind, search, unbind (and StartTLS before the bind) arrive, that every search has a size limit and a fixed attribute list, that filters are the fixed templates with the caller's text in one literal position (including hostile input), and that no credentials are sent over a connection whose certificate is not trusted. Plain LDAP (`ldap.security` `plain`) is checked the same way: no StartTLS, only bind, search and unbind, the configuration refused unless every controller host is named in `ldap.plainLdapHosts`, and a bind without an answer pausing binds as over TLS. Among the cases: controllers that disagree on a lock, a controller that is down (a lower-bound "not found"), a rejected bind (no retry on another controller, a cooldown), a scope that limits the search base, nested groups, a missing computed attribute (`unknown`, not "not locked"), a slow or dropped connection.

<a id="fake-es"></a>
## Fake Elasticsearch

`servers/elastic-logs/tests/fake-es.ts` is a small Elasticsearch over synthetic Windows logon events and sshd lines. It evaluates the query and aggregation shapes the program sends (it is not a general search), sorts and pages with `search_after`, and keeps point-in-time snapshots, so a test sees what the program really selects and reads: a record that arrives between two pages is not counted, a point in time that changes its id is followed, and every point in time that was opened is closed. It records every request: the tests check that only search and the opening and closing of a point in time are sent, in fixed shapes and without a script. It can time out, fail shards, give a lower-bound total, refuse a point in time, fail a page or answer with an error status. For the event tools it also holds System, Application, Security and ESXi syslog records, Linux system log lines and vMotion migration lines, evaluates `match`, `match_all` and `top_hits`, and folds ASCII letters only in `case_insensitive` queries, as Elasticsearch does. Tests can also change an answer before it is sent (to drop a count or a list) to check that a missing number is never read as zero.

<a id="fake-k8s-rancher"></a>
## Fake Kubernetes API and fake Rancher

`servers/kubernetes/tests/fake-k8s.ts` is a small Kubernetes API server over synthetic pods, deployments, events, nodes and metrics (TLS with a certificate made for each run, as for the fake directory). It checks the bearer token, pages lists with `limit` and `continue` like the real API, can answer 403 for a namespace, 404 for the metrics API, 410 for an old continue token and a redirect to another address, can send more than asked, serves repeated (series) events and standard PodMetrics (usage per container only), stops pod logs at the byte limit like the kubelet does (the tail is chosen first, so the newest lines are lost), and **accepts every write method on purpose** (an over-privileged account): the tests record every request and check that only the documented `GET` paths ever arrive, so the proof does not rest on the fake refusing anything. The pods carry credential-looking environment values, annotations, volume sources and taint values, and the tests check that none of them comes back. A separate test reads the client module's source and checks which library methods it names. The RBAC example is read line by line and checked against the list of allowed resources and verbs.

`servers/rancher/tests/fake-rancher.ts` is the same for the Rancher v3 API: it filters by `name` and `clusterId`, pages with `limit` and `marker`, and can repeat a page, answer something that is not a collection, leave out the marker or fail the second page. Its objects carry credential-bearing fields (applied spec, annotations, agent environment, node SSH details) that must never come back.

<a id="fake-host"></a>
## Fake host and a real sshd

`servers/linux-host/tests/fake-host.ts` is a small SSH server (the same library, in server mode) that models a host with a forced command: public key only, an `exec` answered by the test, and a refusal of shell, pty, subsystem, X11, agent and every forwarding request. It records every connection attempt, login and request, so the tests check that only the fixed request forms arrive, that a wrong host key stops everything before the login, and that a host which refuses the key, is down or stalls costs only its own row. Batches, the concurrency limit, cursors and the time kept back for the answer are tested here.

`servers/linux-host/tests/remote.test.ts` runs the host script itself, with the commands it would call replaced by recording stubs. It tries every shape of attack on a request (chained and substituted commands, options in place of values, long and odd characters) and checks that no command ran, that the arguments of the allowed ones are exactly the fixed ones, that globbing is off, and that no file is written. It needs GNU bash.

`servers/linux-host/tests/sshd.test.ts` is the acceptance test on a real OpenSSH server. It runs only when `OPS_MCP_SSHD_TEST=1` is set, as root on Linux with `sshd`, `ssh` and `useradd` present, so use a throwaway container (the acceptance run of this repository does it that way, offline). It creates the account, installs the script unchanged at its real path, starts two sshd instances (one with the `restrict,command=` line under a generous global configuration, one with the `Match User` block alone) and tries from outside: refused requests, sftp and scp, pty, `-W`, `-R`, forwarding to and from Unix sockets (a small server on the host side says "hello", so a working forward is told apart from a broken one), X11, `~/.ssh/rc`, agent and environment variables, wheel and `sudo`; it also reads the effective settings of the account with `sshd -T` and checks that both kinds of forwarding are off. A control line without `restrict` must get forwarding and `~/.ssh/rc`, so the same checks are shown to be able to fail. Then it runs the five tools through the real sshd, including a wrong host key fingerprint.

<a id="fake-winrm"></a>
## Fake Windows hosts, the real client library and the Windows run

`servers/windows-host/tests/fake_host.py` is a fake of the one function the server uses to reach a host (it can answer, fail, or be slow per host), over synthetic services, volumes, updates and events. `test_client.py` replaces only the network part of the real PowerShell remoting library with recorders: it checks the keyword names against the real signature (the library accepts and ignores a misspelled one), that the endpoint name goes to the runspace pool, that the pipeline is one fixed command with its parameters, how every library error becomes a fixed code, and that no text from a host or the password reaches an error. One test lets the real library build its first request and captures it before it is sent: the endpoint name must be in it, nothing leaves the machine.

`servers/windows-host/tests/test_remote.py` reads the role file, the session file example and the registration script as text and compares them with the client table: five functions and nothing else, validated parameters, no verb that changes anything, no Security log, the same session settings in the example and in the script. On Windows (skipped elsewhere) it also parses the files with the PowerShell parser, runs `Test-PSSessionConfigurationFile` on the example, runs the five functions for real in a normal PowerShell process and passes their output through the server's projections, and checks that every malformed form is refused. Nothing is registered and no remoting session is opened by any test; the real JEA endpoint is part of the acceptance on a real host.

The Kerberos libraries are built from source in the image and in the CI job (a compiler and the Kerberos headers); a Kerberos login itself needs a realm and is part of the acceptance too.

<a id="data"></a>
## Test data

All test data is synthetic: documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), `example.local` names and made-up values. Real source responses never enter this repository.
