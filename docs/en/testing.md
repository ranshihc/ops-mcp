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

The Python part (`shared-py`, `vmware-vcenter`) uses Python 3.15 and uv 0.13.13, with every version locked in `uv.lock`:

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

<a id="data"></a>
## Test data

All test data is synthetic: documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), `example.local` names and made-up values. Real source responses never enter this repository.
