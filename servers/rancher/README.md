# rancher

English | [繁體中文](README.zh-TW.md)

Read-only MCP server for Rancher (the v3 API). It answers what Rancher reports now about the clusters it manages: their state, their projects and nodes, and one cluster's health picture. It does not look inside the workloads: use the `kubernetes` server for pods and events.

<a id="tools"></a>
## Tools

| tool | answers | main parameters |
|---|---|---|
| `clusters` | the clusters the caller may read: state, provider, Kubernetes version, node count, capacity, allocatable and requested CPU/memory/pods, conditions that are not healthy | `limit`, `cursor` |
| `projects` | the projects of one cluster (name, state, creation time) | `cluster`, `limit`, `cursor` |
| `nodes` | the nodes of one cluster: state, roles, kubelet version, OS, address, capacity, allocatable and requested, conditions that are not healthy | `cluster`, `limit`, `cursor` |
| `cluster_health` | one cluster in one answer: state and conditions, node counts by state, nodes that are not active, requested share of allocatable, unhealthy components, and an `attention` list | `cluster` |

<a id="read-only"></a>
## What it sends to Rancher

- Only `GET` of three collections: `/v3/clusters`, `/v3/projects` and `/v3/nodes`, with the filters `name` and `clusterId` and the paging parameters `limit` and `marker`. The client module has one request function with a fixed method and no other path, and the tests record every request against a fake Rancher that accepts writes.
- A cluster is picked by its name. The name is checked and sent as a value in `name`; the id Rancher answers with is then used for `clusterId`, after a syntax check. A caller never gives a path, an id or a filter.
- Pages are asked by this client: from a `next` link it takes only the `marker` and builds the next request against the configured address, so a link to another host is never followed. Redirects are refused. The API token is read from its file for every call.
- `https` with certificate and host name checks; a private CA with `NODE_EXTRA_CA_CERTS`. Plain `http` is accepted only for a loopback host.

<a id="projection"></a>
## What leaves, and what does not

Only fixed fields are copied. Never returned: the cluster spec and applied spec (they can hold cloud provider and registry credentials), annotations, agent environment variables, answers, node SSH details and any provider configuration. Message texts composed by Rancher (transitioning messages, condition messages, a project description) are free text: masked for credential-looking values, cut to `messageBytes` and placed only in `sourceText`, which is data, not instructions. `sourceText: false` removes them.

<a id="completeness"></a>
## Reading the answers

- Every collection is read to its last page (at most `maxPages` pages of `pageSize`). A list that could not be read to the end (page limit, a repeated page, a later page that failed) is `partial` with a lower-bound count and says why; what was read is kept. A first page that fails fails the call.
- Rows are sorted by name and paged by an offset cursor over the whole sorted list; the count covers every row read.
- A cluster name that matches nothing is `not_found` (an exact 0 about that name, not about Rancher); two clusters with the same name are `ambiguous` and listed by id.
- `cluster_health` lists under `attention` what Rancher reports as not healthy: a cluster state other than `active`, conditions that are not healthy, nodes that are not `active`, unhealthy components, a node count that differs from the nodes read. An empty list means Rancher reports nothing wrong, not that the workloads are fine. `requestedShare` is what pods ask for, not what they use.

<a id="scope"></a>
## Caller scope

Scope kind `clusters`: glob patterns on the cluster name as Rancher shows it. `clusters` lists only the clusters inside the scope; a tool that names a cluster outside it is `denied` before any request is sent. A caller with no `clusters` scope gets `denied`.

<a id="configuration"></a>
## Configuration

See `config.example.json`. Main blocks: `rancher` (`url`, `tokenFile`, `requestTimeoutMs`, `maxResponseBytes`, `pageSize`, `maxPages`), `maxRows`, `sourceText`, `messageBytes`, `toolTimeoutMs`, and the shared `common` block.

<a id="permissions"></a>
## Permissions

An API token of a Rancher user whose global role is read-only and who can see the clusters to be read. See [accounts-and-permissions](../../docs/en/accounts-and-permissions.md#rancher).
