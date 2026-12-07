#!/bin/sh
# Run real-prometheus.test.ts against a throw-away Prometheus in a container without network. The container needs
# Node >= 22.18; the repository (with node_modules) is mounted read-only at /src, the prometheus and promtool binaries
# (from the image pinned in .github/workflows/ci.yml) at /p. Nothing leaves the container.
#   docker run --rm --network none -v "$PWD":/src:ro -v <dir with prometheus and promtool>:/p:ro <node image> \
#     sh /src/servers/prometheus-metrics/tests/run-real-prometheus.sh
set -eu
rm -rf /tmp/work && mkdir -p /tmp/work && cp -a /src/. /tmp/work/
cd /tmp/work
echo "node $(node --version); $(/p/prometheus --version 2>&1 | head -1)"
node servers/prometheus-metrics/tests/make-openmetrics.ts /tmp/data.om
/p/promtool tsdb create-blocks-from openmetrics /tmp/data.om /tmp/tsdb >/tmp/backfill.log 2>&1 || { cat /tmp/backfill.log; exit 1; }
printf 'global: {}\n' > /tmp/prometheus.yml
/p/prometheus --config.file=/tmp/prometheus.yml --storage.tsdb.path=/tmp/tsdb --storage.tsdb.retention.time=100y \
  --query.lookback-delta=30s --web.listen-address=127.0.0.1:9090 >/tmp/prometheus.log 2>&1 &
i=0
until node -e "fetch('http://127.0.0.1:9090/-/ready').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"; do
  i=$((i + 1)); if [ "$i" -gt 60 ]; then tail -20 /tmp/prometheus.log; exit 1; fi; sleep 1
done
PROMTEST_URL=http://127.0.0.1:9090 node --test servers/prometheus-metrics/tests/real-prometheus.test.ts
