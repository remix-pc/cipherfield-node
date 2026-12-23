import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const repo = 'remix-pc/cipherfield-node';
const url = 'https://github.com/' + repo;
const baseline = '0.1.3';
const semver = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const groupsByType = new Map([
  ['feat', 'Novidades'], ['fix', 'Correções'], ['docs', 'Documentação'],
  ['perf', 'Desempenho'], ['ci', 'Automação'],
]);

export function pendingReleases(npm, existing, requested = '') {
  assert.equal(npm.name, 'cripta-node');
  const cutoff = Date.parse(npm.time[baseline]);
  assert(Number.isFinite(cutoff), 'Missing npm baseline');
  const pending = [];
  for (const [version, pkg] of Object.entries(npm.versions)) {
    if (requested && requested !== version) continue;
    if (version === '0.0.0-stage' || existing.has('v' + version)) continue;
    const published = Date.parse(npm.time[version]);
    assert(Number.isFinite(published), 'Missing npm publication time');
    if (published <= cutoff) continue;
    assert(semver.test(version), 'Invalid npm version');
    assert.equal(pkg.name, npm.name);
    assert.equal(pkg.version, version);
    assert.equal(pkg.repository?.url, 'git+' + url + '.git');
    pending.push(version);
  }
  return pending.sort((a, b) => Date.parse(npm.time[a]) - Date.parse(npm.time[b]));
}

function run(command, args, input) {
  return execFileSync(command, args, { encoding: 'utf8', input, maxBuffer: 8 * 1024 * 1024 }).trim();
}

export function releaseNotes(version, previous, commits) {
  const groups = new Map();
  for (const { sha, subject } of commits) {
    if (subject === version || subject === 'v' + version ||
        /^Release cripta-node \d+\.\d+\.\d+/i.test(subject)) continue;
    const match = /^(\w+)(?:\([^)]*\))?(!)?:\s+(.+)$/.exec(subject);
    const group = match?.[2] ? 'Mudanças incompatíveis' : groupsByType.get(match?.[1]) || 'Outras mudanças';
    const title = (match?.[3] ?? subject).slice(0, 240).replace(/[\\`*_[\]<>~]/g, '\\$&').replaceAll('@', '@\u200b');
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push('- ' + title + ' ([' + sha.slice(0, 7) + '](' + url + '/commit/' + sha + '))');
  }
  const sections = [];
  for (const [heading, changes] of groups) {
    sections.push('## ' + heading + '\n\n' + changes.join('\n'));
  }
  if (!sections.length) sections.push('Atualização de versão do pacote cripta-node.');
  sections.push('## Instalação\n\n~~~sh\nnpm install cripta-node@' + version + '\n~~~');
  sections.push('[Pacote no npm](https://www.npmjs.com/package/cripta-node/v/' + version +
    ') · [Comparar v' + previous + ' com v' + version + '](' + url + '/compare/v' + previous + '...v' + version + ')');
  return sections.join('\n\n');
}

export function buildRelease(npm, version, git) {
  const tag = 'v' + version;
  const ref = 'refs/tags/' + tag;
  const manifest = JSON.parse(git('show', ref + ':package.json'));
  assert.equal(manifest.name, 'cripta-node');
  assert.equal(manifest.version, version);
  const prerelease = version.includes('-');
  const ancestors = git('tag', '--merged', ref, '--list', 'v*').split('\n');
  const previous = ancestors.map(t => t.slice(1))
    .filter(v => semver.test(v) && (prerelease || !v.includes('-')) &&
      npm.versions[v] && v !== '0.0.0-stage' && Date.parse(npm.time[v]) < Date.parse(npm.time[version]))
    .sort((a, b) => Date.parse(npm.time[b]) - Date.parse(npm.time[a]))[0];
  assert(previous, 'No earlier published ancestor tag');
  const log = git('log', '--no-merges', '--format=%H %s', '-100', 'refs/tags/v' + previous + '..' + ref);
  const commits = log.split('\n').filter(Boolean).map(line => ({
    sha: line.split(' ')[0], subject: line.slice(line.indexOf(' ') + 1),
  }));
  const args = ['release', 'create', tag, '--repo', repo, '--verify-tag', '--title', 'cripta-node ' + tag,
    '--notes-file', '-', '--latest=' + (!prerelease && npm['dist-tags'].latest === version)];
  if (prerelease) args.push('--prerelease');
  return { args, notes: releaseNotes(version, previous, commits) };
}

async function main() {
  const [, , mode, registryFile, tagFile] = process.argv;
  const { VERSION: version, GITHUB_OUTPUT, VERIFY_ONLY } = process.env;
  if (mode === 'plan') {
    const npm = JSON.parse(readFileSync(registryFile, 'utf8'));
    const existing = new Set(readFileSync(tagFile, 'utf8').split(/\r?\n/));
    const pending = pendingReleases(npm, existing, version);
    console.log('Missing GitHub Releases:', pending.join(', ') || 'none');
    if (VERIFY_ONLY === 'true') assert.equal(pending.length, 0, 'Missing GitHub Release');
    appendFileSync(GITHUB_OUTPUT, 'releases=' + JSON.stringify(pending) + '\n');
    return;
  }
  assert.equal(mode, 'publish');
  assert.equal(process.env.GITHUB_REPOSITORY, repo);
  assert.equal(process.env.GITHUB_REF, 'refs/heads/main');
  assert(version && semver.test(version));
  const response = await fetch('https://registry.npmjs.org/cripta-node', { signal: AbortSignal.timeout(20000) });
  assert(response.ok, 'Cannot confirm publication on npm');
  const npm = await response.json();
  const tags = run('gh', ['api', '--paginate', 'repos/' + repo + '/releases?per_page=100', '--jq', '.[].tag_name']);
  const existing = new Set(tags.split(/\r?\n/));
  if (existing.has('v' + version)) return;
  assert.deepEqual(pendingReleases(npm, existing, version), [version]);
  const { args, notes } = buildRelease(npm, version, (...args) => run('git', args));
  console.log(run('gh', args, notes));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
