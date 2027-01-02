// prometheus-metrics tools: statistics, rankings and target lists over deployer-defined metric formulas (read only).
// Every query is evaluated on one grid (multiples of the step inside the half-open window), so a statistic, its point
// count and a ranking all describe the same samples.
import { z } from 'zod';
import { ToolError } from '../../../shared/src/errors.ts';
import { intInRange, oneOf, plainText, timeWindow, type ParsedWindow } from '../../../shared/src/params.ts';
import { baseResult, errorResult, exactCount, lowerBoundCount, noTruncation, notApplicableCount, type ToolResult } from '../../../shared/src/result.ts';
import type { ToolContext, ToolDef } from '../../../shared/src/server.ts';
import type { PromClient, Sample } from './client.ts';
import type { PromConfig } from './config.ts';
import { dur, fill, finite, globsSelector, grid, ieq, round, seriesStats, stepFor, type Grid } from './promql.ts';

const SYSTEM = 'prometheus';
const SCOPE = 'targets';
const STATS = ['avg', 'max', 'min'] as const;
type Stat = typeof STATS[number];

const windowInput = z.object({
  last: z.string().max(8).optional().describe('e.g. "1h", "24h", "7d"; or give start and end'),
  start: z.string().max(40).optional().describe('ISO 8601 with zone'),
  end: z.string().max(40).optional().describe('ISO 8601 with zone'),
}).strict();

interface Picked { metric: string; layer: string; label: string; formula: string; unit: string; perTarget: 'max' | 'min' | 'avg' | 'sum' }

function pick(cfg: PromConfig, metricArg: unknown, layerArg: unknown): Picked {
  const metric = oneOf(metricArg, Object.keys(cfg.metrics), 'metric');
  const def = cfg.metrics[metric]!;
  const layers = Object.keys(def.formulas);
  let layer: string;
  if (layerArg === undefined) {
    if (layers.length !== 1) throw new ToolError('invalid_param', 'layer_required', `metric ${metric} exists for several layers; give layer: ${layers.join(', ')}`);
    layer = layers[0]!;
  } else {
    layer = oneOf(layerArg, Object.keys(cfg.layers), 'layer');
    if (!layers.includes(layer)) throw new ToolError('unsupported', 'metric_not_in_layer', `metric ${metric} is not defined for layer ${layer}; it is defined for: ${layers.join(', ')}`);
  }
  return { metric, layer, label: cfg.layers[layer]!.label, formula: def.formulas[layer]!, unit: def.unit, perTarget: def.perTarget };
}

/** Matchers that keep a query inside the caller's target scope (always non-empty, so "{{sel}}" never yields "{}"). */
function scopeMatchers(ctx: ToolContext, label: string): string[] {
  const p = ctx.caller.scopePatterns(SCOPE);
  if (p === null) return [`${label}=~".+"`];
  if (!p.length) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read any target');
  return [globsSelector(label, p)];
}

function windowGrid(cfg: PromConfig, input: unknown): { w: ParsedWindow; g: Grid } {
  const w = timeWindow(input, cfg.maxWindowDays);
  const g = grid(w.startMs, w.endMs, stepFor(cfg.steps, cfg.overStepMs, w.endMs - w.startMs));
  if (g.n === 0) throw new ToolError('invalid_param', 'window_too_short', `the window holds no evaluation step of ${g.stepMs / 1000}s; use a longer window`);
  return { w, g };
}

function windowTime(w: ParsedWindow, g: Grid, first: string | null, last: string | null): ToolResult['time'] {
  return { kind: 'window', window: { requested: w.requested, effective: w.effective, timezone: 'UTC' }, dataRange: { first, last } };
}

function stepNote(g: Grid): string {
  return `values were evaluated every ${g.stepMs / 1000}s (${g.n} steps); a spike shorter than a step may not show`;
}

/** subquery range covering exactly the grid points g0..gL when evaluated at gL */
function sub(expr: string, g: Grid): string {
  return `(${expr})[${dur(g.n * g.stepMs)}:${dur(g.stepMs)}]`;
}

function value(s: Sample): number {
  return Number(s.value?.[1]);
}

export function promTools(cfg: PromConfig, client: PromClient): ToolDef[] {
  const common = { system: SYSTEM, timeoutMs: cfg.toolTimeoutMs };
  const init = (ctx: ToolContext, api: string) => ({ requestId: ctx.requestId, system: SYSTEM, api });
  const metricList = Object.entries(cfg.metrics).map(([k, m]) => `${k} (${m.description}; ${m.unit}; layers ${Object.keys(m.formulas).join('/')})`).join('; ');
  const layerList = Object.entries(cfg.layers).map(([k, l]) => `${k} (${l.description})`).join('; ');
  const presence = (layer: string, matchers: string[]) => fill(cfg.layers[layer]!.presence, matchers.join(','));
  const at = (g: Grid) => g.gL / 1000;

  const tools: ToolDef[] = [
    {
      ...common,
      name: 'metric_stats',
      title: 'Statistics of one metric for one target over a window',
      description: `Average, maximum (with its time), minimum and last value of one metric for one target. Metrics: ${metricList}. `
        + `Layers: ${layerList}. The target is the exact name the layer uses (case-insensitive); use target_list to find it. `
        + 'coverage tells how many evaluation steps had data.',
      inputSchema: {
        target: z.string().max(256).describe('target name as listed by target_list'),
        metric: z.string().max(41),
        layer: z.string().max(41).optional().describe('optional; leave out and the server picks the layer that has this target'),
        window: windowInput,
      },
      async handler(args, ctx) {
        // rc.14: a metric of several layers without a layer: the layer is the one that knows this target in the window
        const metric = oneOf(args.metric, Object.keys(cfg.metrics), 'metric');
        const layers = Object.keys(cfg.metrics[metric]!.formulas);
        const auto = args.layer === undefined && layers.length > 1;
        if (!auto) pick(cfg, args.metric, args.layer);
        const target = plainText(args.target, 'target', 256);
        if (!ctx.caller.allowsScope(SCOPE, target)) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read this target');
        const { w, g } = windowGrid(cfg, args.window);
        let layerArg: unknown = args.layer;
        let chosenNote: string | null = null;
        if (auto) {
          const knows = await Promise.all(layers.map(async (layer) => {
            const label = cfg.layers[layer]!.label;
            const k = await client.instant(`count(max_over_time(${sub(presence(layer, [...scopeMatchers(ctx, label), ieq(label, target)]), g)}))`, at(g), ctx.signal);
            return k.length > 0 && value(k[0]!) > 0 ? layer : null;
          }));
          const known = knows.filter((x): x is string => x !== null);
          if (!known.length) {
            return errorResult(init(ctx, 'query'), 'not_found', 'unknown_target', `no layer of metric ${metric} (${layers.join(', ')}) has target "${target}" in the window (or it is outside this caller's scope)`,
              { time: windowTime(w, g, null, null), coverage: { source: 'full', reason: 'searched the whole window in every layer of the metric', truncated: noTruncation() } });
          }
          if (known.length > 1) throw new ToolError('invalid_param', 'layer_required', `target "${target}" is known to several layers of metric ${metric}; give layer: ${known.join(', ')}`);
          layerArg = known[0];
          chosenNote = `layer ${known[0]} was used because it is the only layer of metric ${metric} that knows target "${target}" in the window`;
        }
        const p = pick(cfg, args.metric, layerArg);
        const matchers = [...scopeMatchers(ctx, p.label), ieq(p.label, target)];
        const series = await client.range(finite(fill(p.formula, matchers.join(','))), g.g0 / 1000, g.gL / 1000, g.stepMs / 1000, ctx.signal);
        const time = windowTime(w, g, null, null);
        if (!series.length) {
          const known = await client.instant(`count(max_over_time(${sub(presence(p.layer, matchers), g)}))`, at(g), ctx.signal);
          const isKnown = known.length > 0 && value(known[0]!) > 0;
          return errorResult(init(ctx, 'query_range'), 'not_found', isKnown ? 'no_data' : 'unknown_target',
            isKnown ? `target "${target}" is present in layer ${p.layer}, but metric ${p.metric} has no data in the window`
              : `layer ${p.layer} has no target "${target}" in the window (or it is outside this caller's scope)`,
            { time, coverage: { source: 'full', reason: 'searched the whole window', truncated: noTruncation() } });
        }
        const names = [...new Set(series.map((s) => String(s.metric?.[p.label] ?? '')))];
        if (names.length > 1) {
          const r = errorResult(init(ctx, 'query_range'), 'ambiguous', 'multiple_targets', `several targets match "${target}"; ask which one is meant`, { time });
          r.facts = names.slice(0, 20).map((n) => ({ target: n }));
          return r;
        }
        const r = baseResult(init(ctx, 'query_range'));
        const stats = series.map((s) => ({ s, st: seriesStats(s.values, g) }));
        r.facts = stats.map(({ s, st }) => {
          const extra = Object.fromEntries(Object.entries(s.metric ?? {}).filter(([k]) => k !== '__name__' && k !== p.label));
          return {
            target: names[0], metric: p.metric, layer: p.layer, unit: p.unit,
            avg: round(st.avg), max: round(st.max), maxTime: st.peakTime ?? null, min: round(st.min), last: round(st.last ?? null),
            validSteps: st.valid, expectedSteps: st.expected,
            ...(Object.keys(extra).length ? { labels: extra } : {}),
          };
        });
        r.count = notApplicableCount();
        const valid = Math.min(...stats.map((x) => x.st.valid));
        const firsts = stats.map((x) => x.st.firstTime).filter((x): x is string => !!x).sort();
        const lasts = stats.map((x) => x.st.lastTime).filter((x): x is string => !!x).sort();
        r.time = windowTime(w, g, firsts[0] ?? null, lasts[lasts.length - 1] ?? null);
        r.coverage = valid < g.n
          ? { source: 'partial', reason: `data at ${valid} of ${g.n} evaluation steps; statistics use only those`, truncated: noTruncation() }
          : { source: 'full', reason: `data at every one of ${g.n} evaluation steps`, truncated: noTruncation() };
        if (chosenNote) r.limitations.push(chosenNote);
        r.limitations.push(stepNote(g));
        if (stats.some((x) => x.st.last === null)) r.limitations.push('no value at the last step; "last" is null rather than an older value');
        if (series.length > 1) r.limitations.push(`the formula returns ${series.length} series for this target; each is listed with its labels`);
        const off = stats.reduce((n, x) => n + x.st.offGrid + x.st.invalid, 0);
        if (off) r.limitations.push(`${off} points off the evaluation grid or not finite were ignored`);
        if (w.clipped) r.limitations.push('the window was cut at the current time');
        return r;
      },
    },
    {
      ...common,
      name: 'metric_rank',
      title: 'Rank targets by a metric over a window',
      description: `Top or bottom targets by the average, maximum or minimum of one metric over a window, or every target whose value is above (desc) or below (asc) a threshold. Metrics: ${metricList}. `
        + 'Only targets with data in the window are ranked; the result says how many known targets had none. '
        + 'Without layer, a metric of several layers is ranked across all of its layers and each row names its layer.',
      inputSchema: {
        metric: z.string().max(41),
        layer: z.string().max(41).optional().describe('optional; leave out to rank every layer that has this metric'),
        window: windowInput,
        stat: z.enum(STATS).optional().describe('default avg'),
        order: z.enum(['desc', 'asc']).optional().describe('desc = highest first (default); with threshold: desc = above, asc = below'),
        top_n: z.number().int().optional().describe(`default 10, at most ${cfg.maxTopN}`),
        threshold: z.number().optional().describe('list every target past this value instead of a top N'),
      },
      async handler(args, ctx) {
        // rc.19: a metric of several layers without a layer is ranked in every layer of the metric and the rows are merged,
        // each naming its layer. It used to be refused (layer_required): a model asked "why is it slow" sent the ranking
        // once per layer, or three rankings at once that were all refused. With a layer (or a metric of one layer) the
        // result is the same as before
        const metric = oneOf(args.metric, Object.keys(cfg.metrics), 'metric');
        const ofMetric = Object.keys(cfg.metrics[metric]!.formulas);
        const every = args.layer === undefined && ofMetric.length > 1;
        const ps = every ? ofMetric.map((l) => pick(cfg, metric, l)) : [pick(cfg, args.metric, args.layer)];
        const { w, g } = windowGrid(cfg, args.window);
        const stat: Stat = args.stat === undefined ? 'avg' : oneOf(args.stat, STATS, 'stat');
        const order = args.order === undefined ? 'desc' : oneOf(args.order, ['desc', 'asc'] as const, 'order');
        const topN = args.top_n === undefined ? 10 : intInRange(args.top_n, 1, cfg.maxTopN, 'top_n');
        const thr = args.threshold;
        if (thr !== undefined && (typeof thr !== 'number' || !Number.isFinite(thr))) throw new ToolError('invalid_param', 'invalid_threshold', 'threshold must be a finite number');
        // the caller's scope is checked in every layer before any query, so a caller with no scope is refused as before
        const scoped = ps.map((p) => ({ p, scope: scopeMatchers(ctx, p.label) }));
        const t = at(g);
        // rc.20 (R20-2): a layer is read with three queries at once instead of up to seven one after the other. The costly
        // part is the subquery of the layer's formula over the window (for 7 days 2016 steps, for cpu one rate per core);
        // it used to be evaluated five times (population, targets with data at fewer steps, the two set differences and the
        // ranking). Now it is evaluated twice, each returning one value per target: the steps with data and the statistic.
        // The counts, the set differences and the ranking are worked out here from those, with the same result.
        // Each layer also has its own deadline, a little before the tool's: a slow layer fails alone (the others are still
        // listed and the result is partial) instead of the tool deadline failing every layer.
        const layerDeadline = () => AbortSignal.any([ctx.signal, AbortSignal.timeout(Math.max(1000, ctx.remainingMs() - 1500))]);
        const rankLayer = async ({ p, scope }: { p: Picked; scope: string[] }) => {
          const signal = layerDeadline();
          // one series per target: the target's series are combined at each step (perTarget), so every count, rank
          // and threshold below is in targets, never in raw series
          const expr = () => `${p.perTarget} by (${p.label}) (${finite(fill(p.formula, scope.join(',')))})`;
          // the population is the targets with data; the roster is the targets the layer's presence formula knows. The
          // two formulas are independent, so they are compared as sets of the target label, never as totals
          const [withData, statRows, roster] = await Promise.all([
            client.instant(`count_over_time(${sub(expr(), g)})`, t, signal),
            client.instant(`${stat}_over_time(${sub(expr(), g)})`, t, signal),
            client.instant(`count by (${p.label}) (max_over_time(${sub(presence(p.layer, scope), g)}))`, t, signal),
          ]).catch((e: unknown) => {
            if (e instanceof ToolError && e.code === 'timeout' && signal.aborted && !ctx.signal.aborted) {
              throw new ToolError('failed', 'timeout', `layer ${p.layer} was not read before its deadline (Prometheus was too slow for this window)`);
            }
            throw e;
          });
          const nameOf = (s: Sample) => String(s.metric?.[p.label] ?? '');
          const steps = new Map<string, number>(withData.map((s) => [nameOf(s), value(s)]));
          const known = new Set(roster.map(nameOf));
          if (steps.size < withData.length || known.size < roster.length) throw new ToolError('failed', 'source_shape', 'Prometheus returned one target twice');
          const nPop = withData.length;
          const nKnown = known.size;
          const nShort = withData.filter((s) => value(s) < g.n).length;
          const nNoData = [...known].filter((k) => !steps.has(k)).length;
          const nUnknown = [...steps.keys()].filter((k) => !known.has(k)).length;
          // a target with no finite statistic is not ranked (as topk/bottomk of a comparison would not list it)
          let pool = statRows.filter((s) => Number.isFinite(value(s)));
          let matching = nPop;
          if (thr !== undefined) {
            pool = pool.filter((s) => (order === 'desc' ? value(s) > thr : value(s) < thr));
            matching = pool.length;
          }
          // by value, ties by name so the same data always gives the same order
          pool.sort((a, b) => (order === 'desc' ? value(b) - value(a) : value(a) - value(b)) || (nameOf(a) < nameOf(b) ? -1 : nameOf(a) > nameOf(b) ? 1 : 0));
          const picked = pool.slice(0, thr !== undefined ? cfg.maxSeries : topN);
          const names = picked.map(nameOf);
          if (![nPop, matching, nKnown, nShort, nNoData, nUnknown].every(Number.isSafeInteger)) throw new ToolError('failed', 'source_shape', 'Prometheus returned an unexpected count');
          if (new Set(names).size < names.length) throw new ToolError('failed', 'source_shape', 'Prometheus returned one target twice in a ranking');
          const rows = picked.map((s, i) => ({ target: names[i]!, layer: p.layer, v: value(s), validSteps: steps.get(names[i]!) ?? null }));
          return { p, rows, nPop, matching, nKnown, nShort, nNoData, nUnknown };
        };
        // rc.19: like target_list without a layer, a layer that could not be read leaves the others listed, the result
        // partial and the count a lower bound; no layer read (or the one asked for failed): the first layer's error
        const read = await Promise.allSettled(scoped.map(rankLayer));
        const failed: Array<{ layer: string; error: ToolError }> = [];
        read.forEach((x, i) => {
          if (x.status === 'fulfilled') return;
          if (!(x.reason instanceof ToolError)) throw x.reason;
          failed.push({ layer: ps[i]!.layer, error: x.reason });
        });
        if (failed.length === ps.length) throw failed[0]!.error;
        const got = read.flatMap((x) => (x.status === 'fulfilled' ? [x.value] : []));
        const sum = (k: 'nPop' | 'matching') => got.reduce((a, x) => a + x[k], 0);
        // merged in layer order and then by value (a stable sort), so one layer gives exactly the order it gave before
        const merged = got.flatMap((x) => x.rows).sort((a, b) => (order === 'desc' ? b.v - a.v : a.v - b.v));
        const listed = merged.slice(0, thr !== undefined ? cfg.maxSeries : topN);
        const matching = sum('matching');
        const r = baseResult(init(ctx, 'query'));
        r.facts = listed.map((x, i) => ({
          rank: i + 1, target: x.target, ...(every ? { layer: x.layer } : {}), [stat]: round(x.v), unit: ps[0]!.unit,
          validSteps: x.validSteps, expectedSteps: g.n,
        }));
        r.time = windowTime(w, g, null, null);
        const layersText = every ? `any of its layers (${got.map((x) => x.p.layer).join(', ')})` : null;
        const counted = (n: number, population: string) => (failed.length ? lowerBoundCount(n, 'targets', population) : exactCount(n, 'targets', population));
        r.count = thr !== undefined
          ? counted(matching, `targets whose ${stat} is ${order === 'desc' ? 'above' : 'below'} ${thr} ${ps[0]!.unit}${layersText ? ` in ${layersText}` : ''}`)
          : counted(sum('nPop'), `targets with ${metric} data in the window${layersText ? ` in ${layersText}` : ''}`);
        const reasons: string[] = failed.map((x) => `layer ${x.layer} could not be read (${x.error.message}); its targets are not ranked or counted`);
        for (const { p, nPop, nKnown, nShort, nNoData, nUnknown } of got) {
          if (nNoData) reasons.push(`${nNoData} of ${nKnown} targets known in layer ${p.layer} had no ${p.metric} data in the window and are not ranked`);
          if (nUnknown) reasons.push(`${nUnknown} of ${nPop} targets with ${p.metric} data are not known in layer ${p.layer} (its presence formula does not list them); they are ranked, but metric_stats and target_list do not know them`);
          if (nShort) reasons.push(`${every ? `in layer ${p.layer}, ` : ''}${nShort} of ${nPop} targets with data have it at fewer than ${g.n} steps; their values use only those steps`);
        }
        r.coverage = {
          source: reasons.length ? 'partial' : 'full',
          reason: reasons.length ? reasons.join('; ') : `every target known in ${every ? `layers ${got.map((x) => x.p.layer).join(', ')}` : `layer ${ps[0]!.layer}`} had data at every step`,
          truncated: { ...noTruncation(), byRows: thr !== undefined && listed.length < matching },
        };
        if (thr !== undefined && listed.length < matching) r.limitations.push(`only the ${listed.length} most extreme of ${matching} matching targets are listed`);
        r.limitations.push(`one value per target and step: a target with several series (e.g. one per device) is combined with ${ps[0]!.perTarget}`);
        if (every) {
          r.limitations.push(`ranked across layers ${got.map((x) => x.p.layer).join(', ')}, each with its own formula; give layer to rank one layer`);
          const seen = new Map<string, number>(); for (const x of listed) seen.set(x.target, (seen.get(x.target) ?? 0) + 1);
          const twice = [...seen.values()].filter((n) => n > 1).length;
          if (twice) r.limitations.push(`${twice} of the names listed ${twice === 1 ? 'is' : 'are'} ranked in more than one layer; each layer's value is its own row`);
        }
        r.limitations.push(stepNote(g));
        if (w.clipped) r.limitations.push('the window was cut at the current time');
        return r;
      },
    },
    {
      ...common,
      name: 'target_list',
      title: 'List the targets of a layer',
      description: `Names of the targets currently present in a layer (as the metrics name them). Layers: ${layerList}. `
        + 'Without layer, every layer is searched and each name comes with its layer. Use the names with metric_stats. '
        + 'metric_stats finds the layer by itself when layer is left out, so a known name can go straight to metric_stats.',
      inputSchema: {
        layer: z.string().max(41).optional(),
        contains: z.string().max(100).optional().describe('only names containing this text (case-insensitive)'),
      },
      async handler(args, ctx) {
        // rc.17: layer is optional. A model that does not know which layer holds a name used to try the layers one call at
        // a time and could spend its whole call budget before asking for the metric it needed
        const one = args.layer === undefined ? null : oneOf(args.layer, Object.keys(cfg.layers), 'layer');
        const layers = one === null ? Object.keys(cfg.layers) : [one];
        const contains = args.contains === undefined ? null : plainText(args.contains, 'contains', 100).toLowerCase();
        // the caller's scope is checked before any query, so a caller with no scope is refused as before
        const scoped = layers.map((layer) => ({ layer, label: cfg.layers[layer]!.label, matchers: scopeMatchers(ctx, cfg.layers[layer]!.label) }));
        const now = Date.now();
        const read = await Promise.allSettled(scoped.map(async ({ layer, label, matchers }) => {
          const rows = await client.instant(`count by(${label})(${presence(layer, matchers)})`, now / 1000, ctx.signal);
          return [...new Set(rows.map((s) => String(s.metric?.[label] ?? '')).filter(Boolean))]
            .filter((n) => contains === null || n.toLowerCase().includes(contains));
        }));
        // rc.17: a layer that could not be read must not make the list look complete. Some layers read: their targets are
        // listed, the result is partial and names the missing layers, and the count is a lower bound. No layer read (or the
        // one asked for failed): the error of the first layer, as before, since a list with no layer in it says nothing
        const failed: Array<{ layer: string; error: ToolError }> = [];
        read.forEach((x, i) => {
          if (x.status === 'fulfilled') return;
          if (!(x.reason instanceof ToolError)) throw x.reason;
          failed.push({ layer: layers[i]!, error: x.reason });
        });
        if (failed.length === layers.length) throw failed[0]!.error;
        const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
        // a name present in two layers is two rows (one per layer): the layers are different views, each with its metrics
        const all = read.flatMap((x, i) => (x.status === 'fulfilled' ? x.value.map((target) => ({ target, layer: layers[i]! })) : []))
          .sort((a, b) => cmp(a.target, b.target) || cmp(a.layer, b.layer));
        const r = baseResult(init(ctx, 'query'));
        // with a layer the rows stay { target } as before; without one each row says its layer
        r.facts = all.slice(0, cfg.maxSeries).map((x) => (one === null ? { target: x.target, layer: x.layer } : { target: x.target }));
        const population = `targets present in ${one === null ? 'any layer' : `layer ${one}`}${contains ? ` whose name contains "${contains}"` : ''}`;
        r.count = failed.length ? lowerBoundCount(all.length, 'targets', population) : exactCount(all.length, 'targets', population);
        r.time = { kind: 'snapshot', observedAt: new Date(now).toISOString() };
        const current = 'targets with a current sample; a target that stopped reporting more than a few minutes ago is not listed';
        r.coverage = {
          source: failed.length ? 'partial' : 'full',
          reason: failed.length
            ? `${failed.map((x) => `layer ${x.layer} could not be read (${x.error.message})`).join('; ')}; ${failed.length === 1 ? 'its' : 'their'} targets are not listed or counted. Other layers: ${current}`
            : current,
          truncated: { ...noTruncation(), byRows: all.length > cfg.maxSeries },
        };
        if (all.length > cfg.maxSeries) r.limitations.push(`only the first ${cfg.maxSeries} names are listed; narrow with contains`);
        // rc.17: said only when it happens, so a count of rows is not read as a count of distinct names
        const twice = new Set(all.filter((x, i) => i > 0 && all[i - 1]!.target === x.target).map((x) => x.target)).size;
        if (twice) r.limitations.push(`${twice} ${twice === 1 ? 'name is' : 'names are'} present in more than one layer; each is listed and counted once per layer`);
        return r;
      },
    },
  ];
  return tools;
}
