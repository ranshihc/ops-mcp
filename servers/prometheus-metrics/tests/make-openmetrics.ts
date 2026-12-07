// Write the fake Prometheus data set (fake-prometheus.ts) as OpenMetrics text, so a real Prometheus can be loaded with
// the same synthetic samples (promtool tsdb create-blocks-from openmetrics) and answer the same questions.
//   node servers/prometheus-metrics/tests/make-openmetrics.ts <output file>
// One raw sample per minute; the real Prometheus runs with --query.lookback-delta=30s so a missing minute stays missing.
import { writeFileSync } from 'node:fs';
import { LAYERS, METRIC_ONLY, samples, T0 } from './fake-prometheus.ts';

const MIN = 60_000;
const FROM = T0 - 10 * MIN, TO = T0 + 70 * MIN;

function esc(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

export function openMetrics(): string {
  const lines: string[] = [];
  const family = (name: string, series: Array<{ labels: Record<string, string>; at: (t: number) => number | null }>) => {
    lines.push(`# TYPE ${name} gauge`);
    for (const s of series) {
      const l = Object.entries(s.labels).map(([k, v]) => `${k}="${esc(v)}"`).join(',');
      for (let t = FROM; t <= TO; t += MIN) {
        const v = s.at(t);
        if (v !== null) lines.push(`${name}{${l}} ${v} ${t / 1000}`);
      }
    }
  };
  const host = LAYERS.host;
  family('up', host.targets.map((target) => ({ labels: { job: 'node', instance: target }, at: () => 1 })));
  family('vm_up', LAYERS.vm.targets.map((target) => ({ labels: { vm: target }, at: () => 1 })));
  for (const metric of ['cpu_idle', 'mem_used', 'disk_used']) {
    const series: Array<{ labels: Record<string, string>; at: (t: number) => number | null }> = [];
    const vms: readonly string[] = [...LAYERS.vm.targets, ...METRIC_ONLY.vm];
    const targets = metric === 'cpu_idle' ? [...host.targets, ...vms] : host.targets;
    for (const target of targets) {
      const label = vms.includes(target) ? LAYERS.vm.label : host.label;
      const devices = new Set<string>();
      for (let t = FROM; t <= TO; t += MIN) for (const x of samples(metric, target, t)) devices.add(x.device ?? '');
      for (const device of devices) {
        series.push({
          labels: { [label]: target, ...(device ? { device } : {}) },
          at: (t) => samples(metric, target, t).find((x) => (x.device ?? '') === device)?.v ?? null,
        });
      }
    }
    family(metric, series);
  }
  lines.push('# EOF');
  return lines.join('\n') + '\n';
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop()!)) {
  const out = process.argv[2];
  if (!out) throw new Error('usage: make-openmetrics.ts <output file>');
  writeFileSync(out, openMetrics());
}
