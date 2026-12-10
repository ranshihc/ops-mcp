# kubernetes

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for Kubernetes clusters, over the Kubernetes API. It answers what the cluster reports now about pods, deployments, events, nodes and current resource use. Callers and models name a cluster by the key of the configuration, never by address.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `list_pods` | pods of a namespace: phase, ready containers, restarts, node, start time, owner, waiting or terminated reasons (for example `CrashLoopBackOff`, `OOMKilled`) | `cluster`, `namespace`, `phase`, `label`, `limit`, `cursor` |
| `pod_detail` | one pod: containers (image, state, last state, requests and limits), init containers, conditions, volume kinds, labels | `cluster`, `namespace`, `pod` |
| `pod_logs_tail` | the last lines of one container's log, masked and cut (a free-text tool, on by default) | `cluster`, `namespace`, `pod`, `container`, `lines`, `previous` |
| `deployments` | desired, ready, available, updated and unavailable replicas, rollout state, conditions, images | `cluster`, `namespace`, `label`, `limit`, `cursor` |
| `events` | events newest first within a window (default 1 hour), by type or object | `cluster`, `namespace`, `type`, `object`, `window`, `limit` |
| `node_status` | node readiness, pressure conditions that are not normal, roles, kubelet version, capacity and allocatable, taints | `cluster`, `node`, `limit`, `cursor` |
| `resource_usage` | top pods or nodes by current CPU or memory use from the metrics API | `cluster`, `kind`, `namespace`, `sort`, `limit` |

<a id="read-only"></a>
## What it sends to the cluster

- Only `GET`: list and read of pods, `pods/log`, deployments, events and nodes, and the metrics API (`metrics.k8s.io`) for pods and nodes. The client module (`src/client.ts`) is the only code that talks to the API; it imports the library's `CoreV1Api`, `AppsV1Api` and `Metrics` and calls eleven read methods. Nothing for exec, attach, port-forward, proxy, patch, delete, secrets, configmaps or watch exists in the program, and a test reads the source to prove it.
- The tests also run against a fake API that accepts every write (an over-privileged account) and record every request: only the listed `GET` paths ever arrive.
- Selectors are built by the program: a phase becomes `status.phase=<phase>`, a label becomes `<key>=<value>` after a syntax check; a caller never gives a selector, a path or a field name. Cluster, namespace, pod and container names are checked against their Kubernetes syntax before anything is sent.
- The API server certificate is always checked: give the CA with `caFile` (or `NODE_EXTRA_CA_CERTS`); there is no setting to turn checks off, and plain http is refused when the configuration loads.
- The service account token is read from its file for every call, so a rotated token is picked up without a restart.

<a id="projection"></a>
## What leaves, and what does not

Only fixed fields of an object are copied. Never returned: environment variables (values or references), annotations (a `last-applied-configuration` annotation carries environment values), volume sources and contents (the volume name and kind only, not the name of a secret or config map), owner references beyond kind and name, node taint values. Image references are masked for credentials in the registry part.

Text that the cluster composes (pod logs, condition and container-state messages, event messages) is free text. It is masked for credential-looking values, cut to `messageBytes` (logs: `logMaxBytes`) and placed only in `sourceText`, which the result marks as data, not instructions. Masking is best effort, not a guarantee: the deployer decides which callers get these tools. `sourceText: false` removes every such text and the `pod_logs_tail` tool; `disabledTools` turns single tools off.

<a id="completeness"></a>
## Reading the answers

- Lists (`list_pods`, `deployments`, `node_status`) are read in Kubernetes pages (`limit` and `continue`). A page that has more behind it carries `nextCursor` and a lower-bound count; the count covers the page, not the whole list. The cursor holds the continue token sealed together with the caller, the query and the page size (`limit`), so it cannot be used for another query, caller or page size (`cursor_mismatch`: keep the same `limit`). A continue token older than the API server keeps it (minutes) gives `cursor_expired`: start the list again.
- A page the byte limit cut resumes at the next object; none is skipped.
- Pods or deployments in "all namespaces" are offered only to a caller who may read every namespace of the cluster, so a list is never silently filtered.
- `events` reads at most `eventsMaxScan` events of the selection (each page asks only for what is left of that allowance) and sorts them by the time of the last occurrence (for a repeated event the last observation, not the first); more than that gives a lower-bound count and `partial`. The cluster keeps events only for a short time (about an hour by default): an empty answer for an older window says nothing about what happened then.
- `resource_usage` shows short-window averages from metrics-server (about the last minute), not peaks or history; a cluster without metrics-server answers `source_error`. A node reports one usage; the use of a pod is the sum over its containers, and a pod with a value the metrics API did not give shows `null` (never 0) and is sorted last.
- `deployments` gives `rolloutState`: `complete` only when every replica is an updated one and available (the Kubernetes completion rule); `in_progress` while old replicas remain or updated ones are not yet available (this includes a deployment whose pods are unhealthy); `generation_not_observed` while the controller has not yet seen the latest change. `paused` is shown separately.
- `pod_logs_tail` shows the newest lines only; older lines exist and are not part of the answer. A cut by size keeps the newest lines and says so. The cluster picks the last lines first and then stops at its byte limit, which would drop the newest ones: when the text reaches that limit the server asks again for fewer lines (a few tries, each only while enough of the tool deadline is left; a retry that runs out of time is dropped and the fragment already received is returned as `partial`, described as the last part of what the cluster sent, not as the newest lines). An answer with fewer lines than asked is `partial` and says how many lines were read; if even the shortest try cannot be read whole, the answer is `partial`, makes no "last N lines" claim and says the newest lines may be missing.

<a id="scope"></a>
## Caller scope

Two kinds. `namespaces`: glob patterns on `<cluster>/<namespace>` (for example `prod/web-*`), for every tool that reads a namespace. `clusters`: glob patterns on the cluster key, for `node_status` and `resource_usage` with `kind` `nodes`. A caller with no matching grant gets `denied`, before any request is sent.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `clusters` (`description`, `server`, `caFile`, `tlsServerName`, `tokenFile`), `timeoutMs`, `maxRows`, `logMaxLines`, `logMaxBytes`, `eventsMaxScan`, `eventsMaxDays`, `sourceText`, `messageBytes`, `toolTimeoutMs`, and the shared `common` block.

<a id="permissions"></a>
## Permissions

A service account with read rights on exactly the resources above. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#kubernetes) and the example in `rbac/read-only.yaml`.
