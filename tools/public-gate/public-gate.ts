// Publishing gate run by the author before a commit is handed for review and before every push or tag push.
// Prints only file:line and rule names (never matched text; a file name that matches is shown by its position only).
// Contents and file names are both scanned. Exit code 0 = pass, 1 = findings, 2 = usage or tool error.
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
    // a name git had to quote ("b/...") or /dev/null is not attributed to any path ('' = not known)
    if ((m = /^\+\+\+ b\/(.*)$/.exec(l))) { path = m[1]!.replace(/\t$/, ''); continue; }
    if (l.startsWith('+++ ')) { path = ''; continue; }
    if (l.startsWith('--- ')) continue;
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

// A version-update pull request opened by Dependabot (.github/dependabot.yml) is committed under GitHub's bot identity,
// and its message ends with that bot's sign-off. Such a commit is accepted only when it is exactly that public identity,
// committed by GitHub, with one parent, and every change in it is a modification of a dependency file that already
// exists as an ordinary file in the parent and belongs to an ecosystem the parent's .github/dependabot.yml configures:
//   npm (directory /)            package.json, package-lock.json
//   uv (directory /)             pyproject.toml, uv.lock, and the workspace members' servers/<name>/pyproject.toml, shared-py/pyproject.toml
//   github-actions (directory /) .github/workflows/<file>.yml|yaml
//   docker                       <directory>/Dockerfile for each directory the docker entry lists
// A new, deleted, moved or retyped file, any other file, or a parent without a readable configuration is refused.
// Its added lines and file names are scanned like any other commit's, gitleaks still runs over it, and only the bot's
// own sign-off line is left out of the message scan.
// What this does not prove: the commit identity is only text and can be set by anyone locally, and a dependency file can
// hold more than versions (package.json scripts, workflow steps, Dockerfile instructions). The gate checks what is made
// public; that every change is a version update is still for the person who reviews and merges the pull request.
export const DEPENDABOT = { name: 'dependabot[bot]', email: '49699333+dependabot[bot]@users.noreply.github.com' };
// written in two parts so the address is not allowed in every file: only this exact message line is left out
export const DEPENDABOT_SIGNOFF = `Signed-off-by: dependabot[bot] <${['support', 'github.com'].join('@')}>`;

export function dependabotIdentity(c: { an: string; ae: string; cn: string; ce: string; parents: string }): boolean {
  return c.an === DEPENDABOT.name && c.ae === DEPENDABOT.email && c.cn === 'GitHub' && c.ce === 'noreply@github.com'
    && c.parents.trim().split(/\s+/).filter(Boolean).length === 1;
}

export interface DependabotConfig { ecosystems: Set<string>; dockerDirs: Set<string> }

/**
 * The ecosystems and Docker directories of a .github/dependabot.yml, read in the one form this repository writes:
 * "- package-ecosystem: <name>" entries, each with "directory: /" or (docker) "directories: [/a, /b]" on one line.
 * npm, uv and github-actions count only with directory /. Anything not in that form counts as not configured.
 */
export function dependabotConfig(yml: string): DependabotConfig {
  const cfg: DependabotConfig = { ecosystems: new Set(), dockerDirs: new Set() };
  const blocks = yml.split(/\r?\n(?=\s*-\s*package-ecosystem:)/);
  for (const b of blocks) {
    const eco = /^\s*-\s*package-ecosystem:\s*([a-z-]+)\s*$/m.exec(b)?.[1];
    if (!eco) continue;
    const one = /^\s*directory:\s*(\S+)\s*$/m.exec(b)?.[1];
    const many = /^\s*directories:\s*\[([^\]]*)\]\s*$/m.exec(b)?.[1];
    const dirs = [...(one ? [one] : []), ...(many ? many.split(',').map((d) => d.trim().replace(/^['"]|['"]$/g, '')) : [])];
    if (eco === 'docker') {
      for (const d of dirs) if (/^\/servers\/[A-Za-z0-9._-]+$/.test(d)) cfg.dockerDirs.add(d.slice(1));
    } else if (dirs.length === 1 && dirs[0] === '/') cfg.ecosystems.add(eco);
  }
  return cfg;
}

export function dependencyFile(path: string, cfg: DependabotConfig): boolean {
  if (cfg.ecosystems.has('npm') && /^(?:package\.json|package-lock\.json)$/.test(path)) return true;
  if (cfg.ecosystems.has('uv') && /^(?:pyproject\.toml|uv\.lock|(?:servers\/[A-Za-z0-9._-]+|shared-py)\/pyproject\.toml)$/.test(path)) return true;
  if (cfg.ecosystems.has('github-actions') && /^\.github\/workflows\/[^/]+\.ya?ml$/.test(path)) return true;
  const m = /^(servers\/[A-Za-z0-9._-]+)\/Dockerfile$/.exec(path);
  return !!m && cfg.dockerDirs.has(m[1]!);
}

export interface RawChange { oldMode: string; newMode: string; status: string; path: string }

/** Entries of "git diff --raw -z --no-renames": ":<old mode> <new mode> <old id> <new id> <status>" NUL "<path>" NUL. */
export function rawChanges(raw: string): RawChange[] {
  const parts = raw.split('\0');
  const out: RawChange[] = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const head = parts[i]!.replace(/^\n/, '');
    if (!head) break;
    const m = /^:(\d{6}) (\d{6}) [0-9a-f]+ [0-9a-f]+ ([A-Z])\d*$/.exec(head);
    out.push(m ? { oldMode: m[1]!, newMode: m[2]!, status: m[3]!, path: parts[i + 1]! } : { oldMode: '', newMode: '', status: '?', path: parts[i + 1] ?? '' });
  }
  return out;
}

/** The changes of a Dependabot commit that are not a modification of an existing, configured dependency file. */
export function notDependencyChanges(changes: RawChange[], cfg: DependabotConfig): RawChange[] {
  return changes.filter((c) => !(c.status === 'M' && c.oldMode === '100644' && c.newMode === '100644' && dependencyFile(c.path, cfg)));
}

/**
 * How each path is shown in what the gate prints: by its position when its name matches any rule (then every finding
 * of that file, of its name or its content, shows the position only), by its name otherwise.
 */
export function pathLabels(prefix: string, paths: string[], rules: Rule[]): Map<string, string> {
  const labels = new Map<string, string>();
  paths.forEach((p, i) => labels.set(p, scanText('(file name)', p, rules).length ? `${prefix}(file name ${i + 1} of ${paths.length})` : `${prefix}${p}`));
  return labels;
}

/** A path the gate cannot match to the listed names is shown without its name. */
export const UNNAMED = '(a file whose name is not shown)';

/** File names are published too: each is scanned with the same rules, reported by its position only, never by name. */
export function fileNameFindings(label: string, paths: string[], rules: Rule[]): Finding[] {
  const out: Finding[] = [];
  paths.forEach((p, i) => {
    for (const f of scanText('(file name)', p, rules)) out.push({ path: `${label}(file name ${i + 1} of ${paths.length})`, line: 1, rule: f.rule });
  });
  return out;
}

/** The message to scan: a Dependabot commit's own sign-off line (that exact line only) is left out. */
export function messageToScan(message: string, dependabot: boolean): string {
  return dependabot ? message.split('\n').map((l) => (l.trimEnd() === DEPENDABOT_SIGNOFF ? '' : l)).join('\n') : message;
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
    const labels = pathLabels('', files, rules);
    const contents = new Map<string, Buffer>();
    let unreadable = 0;
    for (const f of files) {
      let body: Buffer;
      // a candidate that cannot be read is reported under its label: the error text would carry its name
      try { body = readFileSync(f); } catch { process.stdout.write(`${labels.get(f)}: cannot be read\n`); unreadable++; continue; }
      contents.set(f, body);
      // the real path still decides which rules apply (example files); only the label is printed
      if (f !== listPath) for (const x of scanText(f, body.toString('utf8'), rules)) findings.push({ ...x, path: labels.get(f)! });
    }
    findings.push(...fileNameFindings('', files, rules));
    report(findings);
    if (unreadable) {
      process.stdout.write(`public gate: error (${unreadable} candidate file(s) could not be read)\n`);
      return 2;
    }
    if (findings.length) ok = false;
    if (!gitleaks(['dir', '.'])) ok = false;
    const { digest } = candidateDigest(files, (f) => contents.get(f)!);
    process.stdout.write(`candidate files: ${files.length}\ncandidate digest: ${digest}\n`);
  } else if (opt['--range']) {
    if (!opt['--author'] || !opt['--email']) return usage();
    const [base, head] = opt['--range'].split('..') as [string, string];
    if (!base || !head) return usage();
    const commits = git(base === 'root' ? ['rev-list', head] : ['rev-list', `${base}..${head}`]).split('\n').filter(Boolean);
    process.stdout.write(`commits: ${commits.length}\n`);
    for (const c of commits) {
      const [an = '', ae = '', cn = '', ce = '', parents = ''] = git(['log', '-1', '--format=%an%x00%ae%x00%cn%x00%ce%x00%P', c]).trim().split('\0');
      const parent = git(['rev-list', '--parents', '-n', '1', c]).trim().split(' ')[1] ?? EMPTY_TREE;
      const bot = dependabotIdentity({ an, ae, cn, ce, parents });
      if (bot) {
        let yml = '';
        try { yml = git(['show', `${parent}:.github/dependabot.yml`]); } catch { /* no configuration: nothing is a dependency file */ }
        const other = notDependencyChanges(rawChanges(git(['diff', '--no-renames', '--raw', '-z', parent, c])), dependabotConfig(yml));
        if (other.length) {
          process.stdout.write(`${c.slice(0, 12)}: a Dependabot commit makes ${other.length} change(s) that are not a modification of a configured dependency file\n`);
          ok = false;
        }
      } else if (!identityOk({ an, ae, cn, ce, parents }, opt['--author'], opt['--email'])) {
        process.stdout.write(`${c.slice(0, 12)}: author or committer is not the expected name and noreply address\n`);
        ok = false;
      }
      const findings = scanText(`${c.slice(0, 12)}:message`, messageToScan(git(['log', '-1', '--format=%B', c]), bot), rules);
      const names = git(['diff', '--no-renames', '--name-only', '-z', parent, c]).split('\0').filter(Boolean);
      const labels = pathLabels(`${c.slice(0, 12)}:`, names, rules);
      findings.push(...fileNameFindings(`${c.slice(0, 12)}:`, names, rules));
      // the patch names files without quoting where git allows (core.quotePath=false); a name it still quotes, or one
      // that is not among the listed names, is shown without its name
      for (const a of addedLines(gitBytes(['-c', 'core.quotePath=false', 'diff', '--no-color', '--no-ext-diff', '--no-renames', '-U0', parent, c]).toString('utf8'))) {
        for (const f of scanText(a.path, a.text, rules)) findings.push({ path: labels.get(a.path) ?? `${c.slice(0, 12)}:${UNNAMED}`, line: a.line, rule: f.rule });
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
