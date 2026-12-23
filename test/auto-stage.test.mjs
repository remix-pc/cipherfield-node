import test from 'node:test';
import assert from 'node:assert/strict';
import { releaseVersion } from '../scripts/release-version.mjs';
import { tagAndStage } from '../scripts/tag-and-stage.mjs';

const manifest = version => ({ name: 'cripta-node', version });
const sha = 'a'.repeat(40);
const version = '0.1.5';
const ref = 'refs/tags/v0.1.5';
const commit = { type: 'commit', sha };

test('only canonical version increases request staging', () => {
  const before = manifest('0.1.4');
  assert.equal(releaseVersion(before, { ...before, description: 'new' }), '');
  for (const v of ['0.1.5', '0.2.0', '1.0.0', '0.1.5-beta.1']) {
    assert.equal(releaseVersion(before, manifest(v)), v);
  }
  for (const v of ['0.1.3', '0.1.4-beta.1', '0.1', 'v0.1.5', '0.1.5+build', '0.1.5\nx=y']) {
    assert.throws(() => releaseVersion(before, manifest(v)));
  }
  assert.throws(() => releaseVersion(before, { name: 'other', version }));
});

function simulate(refs = [], runs = [], published = {}) {
  const writes = [];
  tagAndStage(version, sha, published, (...args) => {
    if (args[1].includes('/matching-refs/')) return JSON.stringify(refs);
    if (args[1].includes('/git/tags/')) return JSON.stringify({ object: commit });
    if (args[1].includes('/actions/')) return JSON.stringify({ workflow_runs: runs });
    writes.push(args);
  });
  return writes;
}

test('create the exact tag at the tested SHA then dispatch staging', () => {
  assert.deepEqual(simulate([{ ref: ref + '0' }]), [
    ['api', '--method', 'POST', 'repos/remix-pc/cipherfield-node/git/refs', '-f', 'ref=' + ref, '-f', 'sha=' + sha],
    ['workflow', 'run', 'release.yml', '--repo', 'remix-pc/cipherfield-node', '--ref', 'v0.1.5', '-f', 'stage=true'],
  ]);
});

test('recover after tag creation, never move a tag or duplicate a release', () => {
  assert.equal(simulate([{ ref, object: commit }])[0][0], 'workflow');
  assert.throws(() => simulate([{ ref, object: { ...commit, sha: 'b'.repeat(40) } }]), /Conflicting/);
  const annotated = { ref, object: { type: 'tag', sha: 'c'.repeat(40) } };
  assert.deepEqual(simulate([annotated], [{ head_branch: 'v0.1.5', head_sha: sha }]), []);
  assert.deepEqual(simulate([], [], { [version]: {} }), []);
});

test('stop before dispatch when tag creation fails', () => {
  const calls = [];
  assert.throws(() => tagAndStage(version, sha, {}, (...args) => {
    calls.push(args[0]);
    if (args[1] === '--method') throw new Error('Denied');
    return '[]';
  }), /Denied/);
  assert.deepEqual(calls, ['api', 'api']);
});
