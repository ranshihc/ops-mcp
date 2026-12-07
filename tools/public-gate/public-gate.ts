// Publishing gate run by the author before a commit is handed for review and before every push or tag push.
// Prints only file:line and rule names (never matched text). Exit code 0 = pass, 1 = findings, 2 = usage or tool error.
//
//   Work tree (candidate files = what git would add: tracked plus untracked, not ignored):
//     node tools/public-gate/public-gate.ts --worktree --list <private-names.txt>
//   Commits about to be pushed (base = the last published commit, or "root" before the first push):
//     node tools/public-gate/public-gate.ts --range <base>..<head> --list <private-names.txt> --author <name> --email <address> [--tag <tag>]
//
// The work-tree mode also prints the candidate digest: sha256 over "path<TAB>sha256(content)" lines in path order,
// the value a review hand-off names and the staged content is checked against before commit.
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { relative, resolve, sep } from 'node:path';
import { GENERIC_RULES, listRules, scanText, type Finding, type Rule } from '../scan-internal-names/scan.ts';

const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';

function git(args: string[]): string {
  return execFileSync('git', args, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
}

function gitBytes(args: string[]): Buffer {
  return execFileSync('git', args, { maxBuffer: 256 * 1024 * 1024 });
}

export function candidateFiles(): string[] {
  return git(['ls-files', '-z', '--cached', '--others', '--exclude-standard']).split('\0').filter(Boolean).sort();
}

export function candidateDigest(files: string[], read: (f: string) => Buffer): { digest: string; lines: string[] } {
  const lines = files.map((f) => `${f}\t${createHash('sha256').update(read(f)).digest('hex')}`);
  return { digest: createHash('sha256').update(lines.join('\n') + '\n').digest('hex'), lines };
}

/** Added lines of a unified diff, attributed to the file and its new line number. */
export function addedLines(patch: string): Array<{ path: string; line: number; text: string }> {
  const out: Array<{ path: string; line: number; text: string }> = [];
  let path = '', n = 0;
  for (const l of patch.split('\n')) {
    let m: RegExpExecArray | null;
    if ((m = /^\+\+\+ b\/(.*)$/.exec(l))) { path = m[1]!; continue; }
    if (l.startsWith('+++ ') || l.startsWith('--- ')) continue;
    if ((m = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(l))) { n = Number(m[1]); continue; }
    if (l.startsWith('+')) { out.push({ path, line: n, text: l.slice(1) }); n++; continue; }
    if (!l.startsWith('-') && !l.startsWith('\\')) n++;
  }
  return out;
}

// Author and committer must be the expected name and noreply address. A pull request merged on the GitHub website is
// committed by GitHub itself; that committer is accepted only on a merge commit (two or more parents) whose author is
// still the expected name and address.
export function identityOk(c: { an: string; ae: string; cn: string; ce: string; parents: string }, author: string, email: string): boolean {
  if (c.an !== author || c.ae !== email) return false;
  if (c.cn === author && c.ce === email) return true;
  return c.parents.trim().split(/\s+/).filter(Boolean).length > 1 && c.cn === 'GitHub' && c.ce === 'noreply@github.com';
}

function gitleaks(args: string[]): boolean {
  const r = spawnSync('gitleaks', [...args, '--no-banner', '--redact', '--log-level', 'warn'], { encoding: 'utf8' });
  if (r.error) throw new Error('gitleaks is not installed or not on PATH');
  if (r.status !== 0) process.stdout.write('gitleaks: findings (run gitleaks yourself with --redact -v to see where)\n');
  return r.status === 0;
}

function report(findings: Finding[]): void {
  for (const f of findings) process.stdout.write(`${f.path}:${f.line}: ${f.rule}\n`);
}

function main(argv: string[]): number {
  const opt: Record<string, string> = {};
  const flags = new Set<string>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--worktree') flags.add(a);
    else if (['--range', '--list', '--author', '--email', '--tag'].includes(a)) { const v = argv[++i]; if (!v) return 2; opt[a] = v; }
    else return usage();
  }
  if (!opt['--list']) return usage();
  const rules: Rule[] = [...GENERIC_RULES, ...listRules(readFileSync(opt['--list'], 'utf8'))];
  let ok = true;

  if (flags.has('--worktree')) {
    const files = candidateFiles();
    const findings: Finding[] = [];
    // the list file itself is not scanned with its own terms (the example list lives in the repository)
    const listPath = relative(process.cwd(), resolve(opt['--list'])).split(sep).join('/');
    for (const f of files) if (f !== listPath) findings.push(...scanText(f, readFileSync(f, 'utf8'), rules));
    report(findings);
    if (findings.length) ok = false;
    if (!gitleaks(['dir', '.'])) ok = false;
    const { digest } = candidateDigest(files, (f) => readFileSync(f));
    process.stdout.write(`candidate files: ${files.length}\ncandidate digest: ${digest}\n`);
  } else if (opt['--range']) {
    if (!opt['--author'] || !opt['--email']) return usage();
    const [base, head] = opt['--range'].split('..') as [string, string];
    if (!base || !head) return usage();
    const commits = git(base === 'root' ? ['rev-list', head] : ['rev-list', `${base}..${head}`]).split('\n').filter(Boolean);
    process.stdout.write(`commits: ${commits.length}\n`);
    for (const c of commits) {
      const [an = '', ae = '', cn = '', ce = '', parents = ''] = git(['log', '-1', '--format=%an%x00%ae%x00%cn%x00%ce%x00%P', c]).trim().split('\0');
      if (!identityOk({ an, ae, cn, ce, parents }, opt['--author'], opt['--email'])) {
        process.stdout.write(`${c.slice(0, 12)}: author or committer is not the expected name and noreply address\n`);
        ok = false;
      }
      const findings = scanText(`${c.slice(0, 12)}:message`, git(['log', '-1', '--format=%B', c]), rules);
      const parent = git(['rev-list', '--parents', '-n', '1', c]).trim().split(' ')[1] ?? EMPTY_TREE;
      for (const a of addedLines(gitBytes(['diff', '--no-color', '--no-ext-diff', '-U0', parent, c]).toString('utf8'))) {
        for (const f of scanText(a.path, a.text, rules)) findings.push({ path: `${c.slice(0, 12)}:${a.path}`, line: a.line, rule: f.rule });
      }
      report(findings);
      if (findings.length) ok = false;
    }
    const branch = git(['rev-parse', '--abbrev-ref', 'HEAD']).trim();
    const bf = scanText('(branch name)', branch, rules);
    report(bf);
    if (bf.length) ok = false;
    if (!gitleaks(['git', '--log-opts', base === 'root' ? head : `${base}..${head}`, '.'])) ok = false;
    if (opt['--tag']) {
      const t = opt['--tag'];
      const [tn, te] = git(['for-each-ref', `refs/tags/${t}`, '--format=%(taggername)%00%(taggeremail)']).trim().split('\0');
      if (tn !== opt['--author'] || te !== `<${opt['--email']}>`) { process.stdout.write(`tag ${t}: tagger is not the expected name and noreply address\n`); ok = false; }
      const tf = scanText(`tag ${t}`, git(['for-each-ref', `refs/tags/${t}`, '--format=%(contents)']) + '\n' + t, rules);
      report(tf);
      if (tf.length) ok = false;
    }
  } else {
    return usage();
  }
  process.stdout.write(ok ? 'public gate: pass\n' : 'public gate: FAIL\n');
  return ok ? 0 : 1;
}

function usage(): number {
  process.stderr.write('usage: public-gate.ts --list <file> (--worktree | --range <base|root>..<head> --author <name> --email <address> [--tag <tag>])\n');
  return 2;
}

if (/public-gate\.ts$/.test(process.argv[1] ?? '')) {
  try { process.exitCode = main(process.argv.slice(2)); } catch (e) { process.stderr.write(String((e as Error).message) + '\n'); process.exitCode = 2; }
}
