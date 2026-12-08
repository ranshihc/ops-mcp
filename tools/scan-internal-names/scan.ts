// Scan text for things that must not be published: private addresses, e-mail addresses, credential formats, non-placeholder
// hosts in examples, and (with --list) the names in a deployer-supplied list. Findings are printed as file:line and rule
// only, never the matched text, because CI logs are public.
//
//   node tools/scan-internal-names/scan.ts --generic                 scan the working tree (files git would publish)
//   node tools/scan-internal-names/scan.ts --list <names.txt> [paths] add the deployer's list (one term per line, # comments)
//   git log --format=%B base..head | node tools/scan-internal-names/scan.ts --stdin --list <names.txt>
//
// Exit code 0 = nothing found, 1 = findings, 2 = usage error.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

export interface Rule { id: string; re: RegExp; only?: (path: string) => boolean; allow?: (match: string) => boolean }
export interface Finding { path: string; line: number; rule: string }

const ROOT = process.cwd();
const SKIP_DIRS = new Set(['.git', 'node_modules', 'coverage']);
const SKIP_FILES = new Set(['package-lock.json']);
const TEXT = /\.(ts|js|mjs|json|md|yml|yaml|sh|ps1|psrc|pssc|py|toml|txt|sql|example)$|^(Dockerfile|\.dockerignore|\.gitignore|\.gitattributes)$/;

const isExample = (p: string) => p.startsWith('examples/') || /\/config\.example\.json$/.test(p) || p.startsWith('docs/') || /README/.test(p);
const PLACEHOLDER_HOST = /(^|\.)(example\.(com|org|net|local)|example|invalid|test|localhost)$|^<[^>]+>$/i;
const PUBLIC_HOSTS = new Set(['github.com', 'ghcr.io', 'docs.github.com', 'registry.npmjs.org', 'modelcontextprotocol.io', 'prometheus.io', 'www.postgresql.org', 'docs.docker.com', 'json-schema.org', 'nodejs.org']);

export const GENERIC_RULES: Rule[] = [
  // RFC 1918 and link-local addresses; documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) and loopback are fine
  { id: 'private-ipv4', re: /\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|169\.254)\.\d{1,3}\.\d{1,3}\b/g },
  { id: 'email', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, allow: (m) => /^noreply@github\.com$/i.test(m) || /^Members@odata\.(count|nextLink)$/.test(m) || /@(users\.noreply\.github\.com|anthropic\.com|([a-z0-9-]+\.)*example\.(com|org|net|local))$/i.test(m) },
  { id: 'private-key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { id: 'aws-key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/g },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { id: 'url-credentials', re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/gi },
  // examples and docs: every URL host must be a placeholder or a well-known public site
  {
    id: 'example-host', re: /\bhttps?:\/\/([A-Za-z0-9.-]+|<[^>]+>)/g, only: isExample,
    allow: (m) => { const h = m.replace(/^https?:\/\//i, '').toLowerCase(); return PLACEHOLDER_HOST.test(h) || PUBLIC_HOSTS.has(h) || h === '127.0.0.1'; },
  },
];

export function listRules(text: string): Rule[] {
  return text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
    .map((term, i) => ({ id: `list#${i + 1}`, re: new RegExp(term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi') }));
}

export function scanText(path: string, text: string, rules: Rule[]): Finding[] {
  const out: Finding[] = [];
  const lines = text.split(/\r?\n/);
  for (const r of rules) {
    if (r.only && !r.only(path)) continue;
    lines.forEach((line, i) => {
      for (const m of line.matchAll(r.re)) {
        if (r.allow && r.allow(m[0])) continue;
        out.push({ path, line: i + 1, rule: r.id });
        break;
      }
    });
  }
  return out;
}

function walk(dir: string, acc: string[]): string[] {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) { if (!SKIP_DIRS.has(name)) walk(full, acc); continue; }
    if (!SKIP_FILES.has(name) && TEXT.test(name)) acc.push(full);
  }
  return acc;
}

function main(argv: string[]): number {
  let generic = false, stdin = false, list: string | null = null;
  const paths: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--generic') generic = true;
    else if (a === '--stdin') stdin = true;
    else if (a === '--list') { list = argv[++i] ?? null; if (!list) return usage(); }
    else if (a.startsWith('--')) return usage();
    else paths.push(a);
  }
  const rules = [...GENERIC_RULES, ...(list ? listRules(readFileSync(list, 'utf8')) : [])];
  if (!generic && !list) return usage();
  let findings: Finding[] = [];
  if (stdin) {
    findings = scanText('(stdin)', readFileSync(0, 'utf8'), rules);
  } else {
    const files = (paths.length ? paths : [ROOT]).flatMap((p) => (statSync(p).isDirectory() ? walk(p, []) : [p]));
    for (const f of files) findings.push(...scanText(relative(ROOT, f).split(sep).join('/'), readFileSync(f, 'utf8'), rules));
  }
  for (const f of findings) process.stdout.write(`${f.path}:${f.line}: ${f.rule}\n`);
  process.stdout.write(findings.length ? `${findings.length} finding(s)\n` : 'no findings\n');
  return findings.length ? 1 : 0;
}

function usage(): number {
  process.stderr.write('usage: scan.ts --generic | --list <file> [--stdin] [paths...]\n');
  return 2;
}

if (/scan\.ts$/.test(process.argv[1] ?? '')) {
  process.exitCode = main(process.argv.slice(2));
}
