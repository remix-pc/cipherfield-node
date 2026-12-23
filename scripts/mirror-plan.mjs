import assert from 'node:assert/strict';
import { readFileSync, appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

// 0.1.1 was the first version mirrored. The earlier npm-only release stays on npm.
const baseline = '0.1.1';
const versionPattern = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

export function planMirror(registry, existing, requested = '') {
  assert.equal(registry.name, 'cripta-node');
  const since = Date.parse(registry.time[baseline]);
  assert(Number.isFinite(since), 'Missing npm baseline timestamp');
  const latest = registry['dist-tags'].latest;
  const candidates = requested ? [requested] : Object.keys(registry.versions);
  const pending = [];
  for (const version of candidates) {
    if (version === '0.0.0-stage' && !requested) continue;
    assert(versionPattern.test(version) && version !== '0.0.0-stage', 'Invalid release version');
    assert(Object.hasOwn(registry.versions, version), 'Version is not public on npm');
    const published = Date.parse(registry.time[version]);
    assert(Number.isFinite(published), 'Missing publication timestamp');
    if ((!requested && published <= since) || existing.has(version)) continue;
    const { dist, name, version: actual } = registry.versions[version];
    assert.equal(name, 'cripta-node');
    assert.equal(actual, version);
    assert.equal(dist.tarball, 'https://registry.npmjs.org/cripta-node/-/cripta-node-' + version + '.tgz');
    assert.match(dist.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/);
    // Backfills and pre-releases must not overwrite an already current latest.
    pending.push({ version, integrity: dist.integrity, tag: version === latest ? 'latest' : 'mirror' });
  }
  return pending.sort((a, b) => Date.parse(registry.time[a.version]) - Date.parse(registry.time[b.version]));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const registry = JSON.parse(readFileSync(process.argv[2], 'utf8'));
  const existing = new Set(readFileSync(process.argv[3], 'utf8').split(/\s+/).filter(Boolean));
  const pending = planMirror(registry, existing, process.env.VERSION);
  console.log('Public npm latest:', registry['dist-tags'].latest);
  console.log('GitHub Packages:', [...existing].join(', '));
  console.log('Missing versions:', pending.map((item) => item.version).join(', ') || 'none');
  if (process.env.VERIFY_ONLY === 'true') assert.equal(pending.length, 0, 'Missing GitHub package version');
  appendFileSync(process.env.GITHUB_OUTPUT, 'pending=' + JSON.stringify(pending) + '\n');
}
