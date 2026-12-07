# 測試

[English](../en/testing.md)

<a id="run"></a>
## 執行測試

Node 22.18 以上可以直接執行 TypeScript 原始碼。

```sh
npm ci
npm run check
```

`npm run check` 會跑型別檢查、測試、文件成對檢查與通用的公開前掃描。

<a id="postgresql"></a>
## PostgreSQL 整合測試

`servers/inventory-sql/tests/pg.test.ts` 只在設定了 `PGTEST_HOST` 時執行。`servers/inventory-sql/tests/run-pg-sandbox.sh` 在沒有網路的容器裡啟動一個用完即丟的 PostgreSQL 16 並執行它：

```sh
docker run --rm --network none -v "$PWD":/src:ro <image-with-postgresql-16-and-node-22> bash /src/servers/inventory-sql/tests/run-pg-sandbox.sh
```

它載入 `servers/inventory-sql/tests/fixture.sql`（合成資料），建立一個唯讀角色與一個權限過大的角色，並確認任何 tool 呼叫都不會改到資料，即使透過權限過大的角色。

<a id="fake-prometheus"></a>
## 假的與真的 Prometheus

`servers/prometheus-metrics/tests/fake-prometheus.ts` 以合成目標回應 tool 會送出的幾種查詢，並可以模擬錯誤、逾時、重導向、過大與格式錯誤的回應。

`servers/prometheus-metrics/tests/real-prometheus.test.ts` 對真的 Prometheus 問同樣的問題，並預期同樣的答案。`servers/prometheus-metrics/tests/make-openmetrics.ts` 把假 Prometheus 的樣本寫成 OpenMetrics 文字，由 `promtool tsdb create-blocks-from openmetrics` 載入；Prometheus 以 `--query.lookback-delta=30s` 執行，缺的那一分鐘才會維持缺值。CI 的 `prometheus` job 會這樣跑；離線時，用釘版映像裡的 `prometheus` 與 `promtool` 執行檔：

```sh
docker run --rm --network none -v "$PWD":/src:ro -v <directory with prometheus and promtool>:/p:ro <node-26-image> sh /src/servers/prometheus-metrics/tests/run-real-prometheus.sh
```

<a id="data"></a>
## 測試資料

測試資料全部是合成的：文件專用位址段（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）、`example.local` 名稱與虛構的值。真實來源的回應不會進這個 repo。
