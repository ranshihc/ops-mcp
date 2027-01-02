# prometheus-metrics

English | [繁體中文](README.zh-TW.md)

Read-only MCP server over the Prometheus HTTP API. The deployer writes the PromQL: one formula per metric and layer, and one presence formula per layer. Callers and models pick a metric, a layer, a target and a window, never a query.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `metric_stats` | average, maximum with its time, minimum and last value of one metric for one target | `target`, `metric`, `layer`, `window` |
| `metric_rank` | top or bottom targets by average, maximum or minimum, or every target past a threshold | `metric`, `layer`, `window`, `stat`, `order`, `top_n`, `threshold` |
| `target_list` | the targets currently present in a layer, or in every layer when `layer` is left out | `layer`, `contains` |

Without `layer`, `target_list` reads every layer (one presence query each, sent together, inside the caller's scope) and gives each name with its `layer`; a name present in two layers is listed once per layer, and a limitation says how many such names there are. `count` and `maxSeries` apply to the combined list, sorted by name and then layer. When some layers cannot be read, the others are listed, the result is `partial`, its reason names the layers that failed, and `count` is a `lower_bound`; when no layer can be read, the result is `failed`, as with one layer. With `layer`, the rows carry only `target`, as before.

<a id="grid"></a>
## One grid for every number

A window `[start, end)` is evaluated at the multiples of a step inside it (the step depends on the window length, see `steps`). Statistics, point counts and rankings use the same points, so `validSteps` against `expectedSteps` tells how much of the window had data. `last` is the value at the last step, or `null` when that step had none.

<a id="ranking"></a>
## Rankings count targets

`metric_rank` ranks targets, never raw series: at each step the series of one target (for example one per disk) are combined with the metric's `perTarget` (`max` by default, or `min`, `avg`, `sum`), then the statistic is taken over the window. Every count is in targets. The coverage covers every target with data, listed or not: when any of them misses steps, the result is `partial`. The targets known in the layer (its presence formula) and the targets with data are compared by the target label, not by their totals: a known target without data, and a target with data that the layer does not know, each make the result `partial`, with their numbers in the reason. `metric_stats` still lists each series of one target with its labels. Without `layer`, `metric_stats` asks every layer of the metric whether it knows the target in the window (one small presence query each, inside the caller's scope): when exactly one does it is used and a limitation says so; when none does the answer is `not_found` / `unknown_target`; when several do it is `invalid_param` / `layer_required`, naming only those layers. Without `layer`, `metric_rank` ranks a metric of several layers in every one of its layers and merges the rows by value, each row naming its layer; counts are summed over the layers, and the coverage reason names each layer's gaps. A layer that cannot be read leaves the others ranked: the result is `partial` and the count a lower bound. With `layer`, or for a metric of one layer, the rows have no layer field, as before.

A layer of `metric_rank` is read with three queries sent together (rc.20): the layer's formula over the window twice, once for the steps with data of every target and once for the statistic of every target, and the presence formula once. The counts, the two set comparisons, the threshold and the ranking are worked out from those, with the same result as the earlier seven queries (ties are ordered by name). Each layer also has its own deadline, 1.5 s before the tool's: a layer that Prometheus cannot answer in time fails alone (`timeout`), the other layers are still ranked, the result is `partial` and the count a lower bound.

<a id="configuration"></a>
## Configuration

See `config.example.json`. In a formula, `{{sel}}` is replaced by the label matchers the program builds (the target and the caller's scope); `{{,sel}}` is the same with a leading comma. Main blocks: `prometheus`, `layers`, `metrics`, `steps`, `maxWindowDays`, `maxTopN`, `maxSeries`, `toolTimeoutMs`, and the shared `common` block. Caller scope kind: `targets` (target name patterns).

<a id="permissions"></a>
## Permissions

Only `GET /api/v1/query` and `GET /api/v1/query_range`. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md).
