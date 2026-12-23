import test from 'node:test';
import assert from 'node:assert/strict';
import { pendingReleases, releaseNotes, buildRelease } from '../scripts/github-releases.mjs';

function registry() {
  const versions = {};
  const time = {};
  for (const [i, version] of ['0.1.0', '0.1.1', '0.1.2', '0.1.3', '0.1.4', '0.2.0-beta.1', '0.2.0'].entries()) {
    versions[version] = {
      name: 'cripta-node', version,
      repository: { url: 'git+https://github.com/remix-pc/cipherfield-node.git' },
    };
    time[version] = new Date(1000 * i).toISOString();
  }
  versions['0.0.0-stage'] = {};
  return { name: 'cripta-node', versions, time, 'dist-tags': { latest: '0.2.0' } };
}

test('release discovery excludes old tags, pending npm versions and existing releases or drafts', () => {
  const npm = registry();
  const existing = new Set(['v0.1.4']);
  assert.deepEqual(pendingReleases(npm, existing), ['0.2.0-beta.1', '0.2.0']);
  assert.deepEqual(pendingReleases(npm, existing, '0.1.3'), []);
  assert.deepEqual(pendingReleases(npm, existing, '0.3.0'), []);
  existing.add('v0.2.0');
  existing.add('v0.2.0-beta.1');
  assert.deepEqual(pendingReleases(npm, existing), []);
});

test('invalid publication metadata cannot trigger releases', () => {
  const npm = registry();
  npm.versions['0.1.4'].repository.url = 'https://example.com';
  assert.throws(() => pendingReleases(npm, new Set()));
  delete npm.time['0.1.3'];
  assert.throws(() => pendingReleases(npm, new Set()));
});

function git(command, ...args) {
  if (command === 'show') {
    const version = args[0].slice('refs/tags/v'.length).split(':')[0];
    return JSON.stringify({ name: 'cripta-node', version });
  }
  if (command === 'tag') return 'v0.1.3\nv0.1.4\nv0.2.0-beta.1\nv0.2.0';
  if (command === 'log') return 'abcdef123 feat: busca por domínio\n123456789 fix: ler Unicode';
  throw new Error(command);
}

test('stable release uses the preceding stable tag, real commit titles and pinned npm install', () => {
  const { args, notes } = buildRelease(registry(), '0.2.0', git);
  assert.ok(args.includes('--verify-tag') && args.includes('--latest=true'));
  assert.ok(!args.includes('--prerelease'));
  assert.match(notes, /compare\/v0.1.4\.\.\.v0.2.0/);
  assert.match(notes, /## Novidades\n\n- busca por domínio/);
  assert.match(notes, /## Correções\n\n- ler Unicode/);
  assert.match(notes, /npm install cripta-node@0.2.0/);
});

test('beta versions and late arrivals do not replace the latest release', () => {
  const beta = buildRelease(registry(), '0.2.0-beta.1', git);
  assert.ok(beta.args.includes('--prerelease') && beta.args.includes('--latest=false'));
  assert.ok(buildRelease(registry(), '0.1.4', git).args.includes('--latest=false'));
});

test('missing or mismatched tags fail closed', () => {
  assert.throws(() => buildRelease(registry(), '0.1.4', () => { throw new Error('missing ref'); }));
  assert.throws(() => buildRelease(registry(), '0.1.4', () => JSON.stringify({name:'cripta-node',version:'0.1.3'})));
});

test('a version-only release remains informative without inventing changes', () => {
  const notes = releaseNotes('0.1.4', '0.1.3', [{ sha:'abcdef123', subject:'Release cripta-node 0.1.4' }]);
  assert.match(notes, /Atualização de versão/);
  assert.doesNotMatch(notes, /abcdef123/);
});
