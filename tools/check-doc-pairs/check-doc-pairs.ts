// Check that every English document has a Traditional Chinese twin that says the same technical things:
//   docs/en/X.md <-> docs/zh-TW/X.md, README.md <-> README.zh-TW.md (repository root and every server folder).
// For each pair: both files exist; every heading carries an explicit anchor (<a id="..."></a> on the line before it);
// the anchors are the same, in the same order; the inline code spans and fenced code blocks are the same sets.
// Exit code 0 = all pairs match, 1 = problems.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export interface DocFacts { anchors: string[]; unanchored: number[]; code: string[] }

export function docFacts(text: string): DocFacts {
  const lines = text.split(/\r?\n/);
  const anchors: string[] = [], unanchored: number[] = [], code: string[] = [];
  let fence: string[] | null = null;
  lines.forEach((line, i) => {
    if (/^\s*```/.test(line)) {
      if (fence) { code.push('```' + fence.join('\n')); fence = null; } else fence = [];
      return;
    }
    if (fence) { fence.push(line); return; }
    for (const m of line.matchAll(/<a id="([a-z0-9-]+)"><\/a>/g)) anchors.push(m[1]!);
    if (/^#{1,6}\s/.test(line) && i > 0 && !/<a id="[a-z0-9-]+"><\/a>\s*$/.test(lines[i - 1]!)) {
      // the document title (first line) needs no anchor
      unanchored.push(i + 1);
    }
    for (const m of line.matchAll(/`([^`\n]+)`/g)) code.push(m[1]!);
  });
  return { anchors, unanchored, code: [...new Set(code)].sort() };
}

export function comparePair(en: string, zh: string): string[] {
  const a = docFacts(en), b = docFacts(zh), out: string[] = [];
  if (a.unanchored.length) out.push(`en: headings without an anchor at lines ${a.unanchored.join(', ')}`);
  if (b.unanchored.length) out.push(`zh-TW: headings without an anchor at lines ${b.unanchored.join(', ')}`);
  if (a.anchors.join('|') !== b.anchors.join('|')) out.push(`anchors differ: en [${a.anchors.join(', ')}] vs zh-TW [${b.anchors.join(', ')}]`);
  const onlyEn = a.code.filter((c) => !b.code.includes(c)), onlyZh = b.code.filter((c) => !a.code.includes(c));
  if (onlyEn.length) out.push(`code only in en: ${onlyEn.map((c) => JSON.stringify(c.slice(0, 80))).join(', ')}`);
  if (onlyZh.length) out.push(`code only in zh-TW: ${onlyZh.map((c) => JSON.stringify(c.slice(0, 80))).join(', ')}`);
  return out;
}

export function pairsOf(root: string): Array<[string, string]> {
  const pairs: Array<[string, string]> = [['README.md', 'README.zh-TW.md']];
  const en = join(root, 'docs', 'en'), zh = join(root, 'docs', 'zh-TW');
  const names = new Set([...(existsSync(en) ? readdirSync(en) : []), ...(existsSync(zh) ? readdirSync(zh) : [])].filter((n) => n.endsWith('.md')));
  for (const n of [...names].sort()) pairs.push([`docs/en/${n}`, `docs/zh-TW/${n}`]);
  const servers = join(root, 'servers');
  if (existsSync(servers)) {
    for (const s of readdirSync(servers).sort()) pairs.push([`servers/${s}/README.md`, `servers/${s}/README.zh-TW.md`]);
  }
  return pairs;
}

function main(): number {
  const root = process.cwd();
  let bad = 0;
  for (const [en, zh] of pairsOf(root)) {
    const ea = existsSync(join(root, en)), za = existsSync(join(root, zh));
    if (!ea || !za) { process.stdout.write(`${en} / ${zh}: missing ${!ea ? en : zh}\n`); bad++; continue; }
    const problems = comparePair(readFileSync(join(root, en), 'utf8'), readFileSync(join(root, zh), 'utf8'));
    for (const p of problems) process.stdout.write(`${en} / ${zh}: ${p}\n`);
    if (problems.length) bad++;
  }
  process.stdout.write(bad ? `${bad} document pair(s) differ\n` : 'all document pairs match\n');
  return bad ? 1 : 0;
}

if (/check-doc-pairs\.ts$/.test(process.argv[1] ?? '')) process.exitCode = main();
