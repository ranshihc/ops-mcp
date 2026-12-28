// rancher tools (read only): clusters, projects, nodes and the health picture of one cluster, read from the Rancher v3 API.
// A caller's scope is the set of cluster names it may read (scope kind "clusters"); the model only picks a cluster by name.
import { z } from 'zod';
import { CURSOR_HELP } from '../../../shared/src/cursor.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import { intInRange, plainText } from '../../../shared/src/params.ts';
import {
  baseResult, errorResult, exactCount, fitPage, lowerBoundCount, noTruncation, settleStatus, type ToolResult,
} from '../../../shared/src/result.ts';
import type { ToolContext, ToolDef } from '../../../shared/src/server.ts';
import { API, type Collection, type RancherApi, type Row } from './client.ts';
import type { RancherConfig } from './config.ts';
import { clusterRow, code, id, nodeRow, problems, projectRow, share, type Texts } from './project.ts';

const SYSTEM = 'rancher';
const SCOPE = 'clusters';
const snapshot = () => ({ kind: 'snapshot' as const, observedAt: new Date().toISOString() });

export function rancherTools(cfg: RancherConfig, api: RancherApi): ToolDef[] {
  const common = { system: SYSTEM, timeoutMs: cfg.toolTimeoutMs };
  const texts: Texts = { enabled: cfg.sourceText, maxBytes: cfg.messageBytes };
  const init = (ctx: ToolContext, a: string) => ({ requestId: ctx.requestId, system: SYSTEM, api: `${API} ${a}` });
  const limitParam = z.number().int().min(1).max(cfg.maxRows).optional().describe(`most rows per page (default ${cfg.maxRows})`);
  const cursorParam = z.string().max(4096).optional().describe(CURSOR_HELP);
  const clusterParam = z.string().max(253).describe('cluster name as listed by clusters');

  function anyCluster(ctx: ToolContext): void {
    const p = ctx.caller.scopePatterns(SCOPE);
    if (p !== null && p.length === 0) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read any cluster');
  }

  /** The one cluster a caller named, inside its scope; not found and ambiguous are results, not errors. */
  async function oneCluster(ctx: ToolContext, arg: unknown, apiName: string): Promise<{ cluster: Row; miss?: never } | { miss: ToolResult; cluster?: never }> {
    const nm = plainText(arg, 'cluster', 253);
    if (!ctx.caller.allowsScope(SCOPE, nm)) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read this cluster');
    const got = await api.list('clusters', { name: nm }, ctx.signal);
    // A target is a cluster id. A page that Rancher sent twice is still the same cluster, and a row without a usable id proves nothing
    // (it may be an incomplete answer, not another cluster): only two different usable ids make an ambiguity.
    const named = got.rows.filter((r) => r.name === nm);
    const byId = new Map<string, Row>();
    for (const r of named) {
      const i = id(r.id);
      if (i !== null && !byId.has(i)) byId.set(i, r);
    }
    const noId = named.filter((r) => id(r.id) === null).length;
    const rows = [...byId.values()];
    if (rows.length > 1) {
      const r = errorResult(init(ctx, apiName), 'ambiguous', 'multiple_targets', `several clusters are named "${nm}"; ask which one is meant`, { time: snapshot() });
      r.facts = rows.slice(0, 20).map((c) => ({ id: id(c.id), name: nm, state: code(c.state) }));
      return { miss: r };
    }
    // "none" and "exactly one" are certain only from a list read to the end
    if (!got.complete) {
      throw new ToolError('failed', 'source_page_unreliable', `Rancher's list of clusters could not be read to the end (${got.stopped ?? 'it stopped early'}), so it is not certain that a cluster named "${nm}" ${rows.length === 0 ? 'exists' : 'is the only one with that name'}; try again later`);
    }
    if (noId > 0) throw new ToolError('failed', 'source_shape', 'Rancher answered a cluster of this name without a usable id, so it is not certain which cluster is meant');
    if (rows.length === 0) {
      return { miss: errorResult(init(ctx, apiName), 'not_found', 'unknown_target', `Rancher has no cluster named "${nm}" (or this account may not see it)`, { time: snapshot(), coverage: { source: 'full', truncated: noTruncation() } }) };
    }
    return { cluster: rows[0] as Row };
  }

  /** A fully read collection shown a page at a time (sorted by name; the cursor is the row offset into the sorted list). */
  function pageOf(ctx: ToolContext, tool: string, fp: Record<string, unknown>, cursor: unknown, limit: number, got: Collection, facts: Array<Record<string, unknown>>, unit: string, apiName: string, population: string): ToolResult {
    const offset = cursor !== undefined ? ctx.cursors.decode(cursor, ctx.caller.name, tool, fp) : 0;
    const rows = facts.slice(offset, offset + limit);
    const r = baseResult(init(ctx, apiName));
    r.facts = rows;
    r.time = snapshot();
    r.coverage = { source: got.complete ? 'full' : 'partial', reason: got.complete ? 'every page of the collection was read' : `the collection is incomplete: ${got.stopped}`, truncated: { ...noTruncation(), byPages: !got.complete } };
    if (!got.complete) r.limitations.push(`the list is incomplete (${got.stopped}); the count is a lower bound`);
    r.limitations.push('sorted by name; rows are read from Rancher at the time of each call, so a list read in several pages can change between pages');
    const out = fitPage(r, ctx.maxResponseBytes, (kept) => (offset + kept < facts.length ? ctx.cursors.encode(ctx.caller.name, tool, fp, offset + kept) : null));
    out.count = (got.complete ? exactCount : lowerBoundCount)(facts.length, unit, population);
    return settleStatus(out);
  }

  const byName = (a: Record<string, unknown>, b: Record<string, unknown>) => String(a.name).localeCompare(String(b.name));

  return [
    {
      ...common,
      name: 'clusters',
      title: 'Clusters known to Rancher',
      description: 'The clusters this caller may read: state, provider, Kubernetes version, node count, capacity, allocatable and requested CPU/memory/pods, and conditions that are not healthy. '
        + 'Names are the ones to give to the other Rancher tools.',
      inputSchema: { limit: limitParam, cursor: cursorParam },
      async handler(args, ctx) {
        anyCluster(ctx);
        const limit = args.limit === undefined ? cfg.maxRows : intInRange(args.limit, 1, cfg.maxRows, 'limit');
        const got = await api.list('clusters', {}, ctx.signal);
        const facts = got.rows.filter((c) => typeof c.name === 'string' && ctx.caller.allowsScope(SCOPE, c.name)).map((c) => clusterRow(c, texts)).sort(byName);
        return pageOf(ctx, 'clusters', {}, args.cursor, limit, got, facts, 'clusters', 'GET clusters', 'clusters this caller may read');
      },
    },
    {
      ...common,
      name: 'projects',
      title: 'Projects of one cluster',
      description: 'The Rancher projects of one cluster (name, state, creation time). A project groups namespaces for access control; it does not list the namespaces.',
      inputSchema: { cluster: clusterParam, limit: limitParam, cursor: cursorParam },
      async handler(args, ctx) {
        const limit = args.limit === undefined ? cfg.maxRows : intInRange(args.limit, 1, cfg.maxRows, 'limit');
        const one = await oneCluster(ctx, args.cluster, 'GET projects');
        if (one.miss) return one.miss;
        const clusterId = id(one.cluster.id) as string;
        const got = await api.list('projects', { clusterId }, ctx.signal);
        // projects of another cluster are never shown, whatever the server returned
        const facts = got.rows.filter((p) => p.clusterId === clusterId).map((p) => ({ cluster: one.cluster.name, ...projectRow(p, texts) })).sort(byName);
        return pageOf(ctx, 'projects', { cluster: one.cluster.name }, args.cursor, limit, got, facts, 'projects', 'GET projects', `projects of cluster ${String(one.cluster.name)}`);
      },
    },
    {
      ...common,
      name: 'nodes',
      title: 'Nodes of one cluster',
      description: 'The nodes of one cluster as Rancher sees them: state, roles (controlplane, etcd, worker), kubelet version, OS, address, unschedulable flag, capacity, allocatable and requested CPU/memory/pods, and conditions that are not healthy.',
      inputSchema: { cluster: clusterParam, limit: limitParam, cursor: cursorParam },
      async handler(args, ctx) {
        const limit = args.limit === undefined ? cfg.maxRows : intInRange(args.limit, 1, cfg.maxRows, 'limit');
        const one = await oneCluster(ctx, args.cluster, 'GET nodes');
        if (one.miss) return one.miss;
        const clusterId = id(one.cluster.id) as string;
        const got = await api.list('nodes', { clusterId }, ctx.signal);
        const facts = got.rows.filter((n) => n.clusterId === clusterId).map((n) => ({ cluster: one.cluster.name, ...nodeRow(n, texts) })).sort(byName);
        return pageOf(ctx, 'nodes', { cluster: one.cluster.name }, args.cursor, limit, got, facts, 'nodes', 'GET nodes', `nodes of cluster ${String(one.cluster.name)}`);
      },
    },
    {
      ...common,
      name: 'cluster_health',
      title: 'Health picture of one cluster',
      description: 'One cluster in one answer: its state and conditions that are not healthy, how many nodes are in each state, which nodes are not active, how much of the allocatable CPU, memory and pods is requested, and unhealthy components if Rancher reports them. '
        + 'It lists what Rancher reports as not healthy under "attention"; an empty list means Rancher reports nothing wrong, not that the workloads are fine.',
      inputSchema: { cluster: clusterParam },
      async handler(args, ctx) {
        const one = await oneCluster(ctx, args.cluster, 'GET cluster health');
        if (one.miss) return one.miss;
        const c = one.cluster;
        const clusterId = id(c.id) as string;
        const nodes = await api.list('nodes', { clusterId }, ctx.signal);
        const mine = nodes.rows.filter((n) => n.clusterId === clusterId);
        const row = clusterRow(c, texts) as Record<string, any>;
        const states: Record<string, number> = {};
        for (const n of mine) { const s = code(n.state) ?? 'unknown'; states[s] = (states[s] ?? 0) + 1; }
        const notActive = mine.filter((n) => n.state !== 'active').map((n) => nodeRow(n, texts));
        const comps = (Array.isArray(c.componentStatuses) ? (c.componentStatuses as Row[]) : []).flatMap((s) => {
          const p = problems(s.conditions, texts);
          return p.list.length ? [{ component: code(s.name), problems: p.list }] : [];
        });
        const attention: string[] = [];
        if (c.state !== 'active') attention.push(`cluster_state:${code(c.state) ?? 'unknown'}`);
        for (const x of row.conditionsNotHealthy as Array<{ type: string | null; status: string | null }>) attention.push(`condition:${x.type}=${x.status}`);
        if (notActive.length) attention.push(`nodes_not_active:${notActive.length}`);
        for (const x of comps) attention.push(`component:${x.component}`);
        if (Number.isInteger(c.nodeCount) && nodes.complete && c.nodeCount !== mine.length) attention.push(`node_count_differs:${String(c.nodeCount)}_vs_${mine.length}`);
        const alloc = row.allocatable as { cpuCores: number | null; memoryBytes: number | null; pods: number | null };
        const req = row.requested as { cpuCores: number | null; memoryBytes: number | null; pods: number | null };
        const r = baseResult(init(ctx, 'GET cluster health'));
        r.facts = [{
          ...row,
          nodes: { total: mine.length, byState: states, complete: nodes.complete },
          nodesNotActive: notActive.slice(0, 20).map((n) => ({ name: n.name, state: n.state, roles: n.roles, conditionsNotHealthy: n.conditionsNotHealthy })),
          requestedShare: { cpuPercent: share(req.cpuCores, alloc.cpuCores), memoryPercent: share(req.memoryBytes, alloc.memoryBytes), podsPercent: share(req.pods, alloc.pods) },
          componentsNotHealthy: comps,
          attention,
        }];
        r.count = exactCount(1, 'cluster');
        r.time = snapshot();
        r.coverage = { source: nodes.complete ? 'full' : 'partial', reason: nodes.complete ? 'the cluster and all its nodes were read' : `the node list is incomplete: ${nodes.stopped}`, truncated: { ...noTruncation(), byPages: !nodes.complete } };
        r.limitations.push(
          'this is what Rancher reports about the cluster and its nodes; it does not look inside the workloads (use the kubernetes tools for pods and events)',
          '"requested" is what pods ask for, not what they use; use is shown by the kubernetes resource_usage tool',
        );
        if (!nodes.complete) r.limitations.push(`the node counts are a lower bound (${nodes.stopped})`);
        if (notActive.length > 20) r.limitations.push(`${notActive.length - 20} more nodes are not active and are not listed`);
        return settleStatus(r);
      },
    },
  ];
}
