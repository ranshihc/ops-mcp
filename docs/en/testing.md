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

<a id="data"></a>
## Test data

All test data is synthetic: documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), `example.local` names and made-up values. Real source responses never enter this repository.
