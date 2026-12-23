import test from 'node:test';
import assert from 'node:assert/strict';
import { planMirror } from '../scripts/mirror-plan.mjs';

function registry() {
  const versions = {};
  const time = {};
  const name = 'cripta-node';
  for (const [index, version] of ['0.0.0-stage', '0.1.0', '0.1.1', '0.1.2', '0.2.0-beta.1', '0.2.0'].entries()) {
    time[version] = new Date(1000 * index).toISOString();
    versions[version] = {
      name, version,
      dist: {
        integrity: 'sha512-' + Buffer.alloc(64).toString('base64'),
        tarball: 'https://registry.npmjs.org/cripta-node/-/cripta-node-' + version + '.tgz',
      },
    };
  }
  return { name, versions, time, 'dist-tags': { latest: '0.2.0' } };
}

test('syncs multiple approvals once, without copying the placeholder or npm-only history', () => {
  const npm = registry();
  const existing = new Set(['0.1.1']);
  const pending = planMirror(npm, existing);
  assert.deepEqual(pending.map(({version, tag}) => [version, tag]), [
    ['0.1.2', 'mirror'], ['0.2.0-beta.1', 'mirror'], ['0.2.0', 'latest'],
  ]);
  for (const { version } of pending) existing.add(version);
  assert.deepEqual(planMirror(npm, existing), []);
  existing.delete('0.1.2');
  assert.deepEqual(planMirror(npm, existing), [pending[0]]);
});

test('manual checks cannot publish staged, unknown or already mirrored versions', () => {
  const npm = registry();
  const existing = new Set(['0.1.1']);
  assert.deepEqual(planMirror(npm, existing, '0.1.1'), []);
  for (const input of ['0.0.0-stage', '0.3.0', 'latest', '../file', '1.0.0;exit']) {
    assert.throws(() => planMirror(npm, existing, input));
  }
});

test('requires the original npm registry, publication timestamps and SHA-512', () => {
  const npm = registry();
  const dist = npm.versions['0.1.2'].dist;
  const original = {...dist};
  dist.tarball = 'https://example.org/foreign.tgz';
  assert.throws(() => planMirror(npm, new Set()));
  dist.tarball = original.tarball;
  dist.integrity = 'invalid';
  assert.throws(() => planMirror(npm, new Set()));
  dist.integrity = original.integrity;
  delete npm.time['0.1.1'];
  assert.throws(() => planMirror(npm, new Set()));
});
