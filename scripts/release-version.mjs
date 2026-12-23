import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import semver from 'semver';

export function releaseVersion(before, after) {
  for (const { name, version } of [before, after]) {
    if (name !== 'cripta-node' || typeof version !== 'string' || semver.valid(version) !== version) {
      throw new Error('Expected cripta-node with a canonical npm version');
    }
  }
  if (before.version === after.version) return '';
  if (!semver.gt(after.version, before.version)) throw new Error('Version must increase');
  return after.version;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { BEFORE, GITHUB_OUTPUT } = process.env;
  if (!/^[a-f0-9]{40}$/.test(BEFORE)) throw new Error('Invalid push base');
  const before = JSON.parse(execFileSync('git', ['show', BEFORE + ':package.json'], { encoding: 'utf8' }));
  const version = releaseVersion(before, JSON.parse(readFileSync('package.json', 'utf8')));
  if (version) appendFileSync(GITHUB_OUTPUT, 'version=' + version + '\n');
  console.log(version ? 'New version: ' + version : 'Version unchanged. Skipping npm staging.');
}
