import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const repo = 'remix-pc/cipherfield-node';
const base = 'repos/' + repo;

export function tagAndStage(version, sha, published, gh) {
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.test(version) ||
      !/^[a-f0-9]{40}$/.test(sha)) throw new Error('Invalid version or commit');
  if (Object.hasOwn(published, version)) return 'Already public on npm';

  const tag = 'v' + version;
  const ref = 'refs/tags/' + tag;
  const get = path => JSON.parse(gh('api', base + path));
  const existing = get('/git/matching-refs/tags/' + tag).find(item => item.ref === ref);
  if (existing) {
    const target = existing.object.type === 'tag'
      ? get('/git/tags/' + existing.object.sha).object : existing.object;
    if (target.type !== 'commit' || target.sha !== sha) throw new Error('Conflicting tag: ' + tag);
  } else {
    gh('api', '--method', 'POST', base + '/git/refs', '-f', 'ref=' + ref, '-f', 'sha=' + sha);
  }

  const runs = get('/actions/workflows/release.yml/runs?event=workflow_dispatch&head_sha=' + sha + '&per_page=100');
  if (runs.workflow_runs.some(run => run.head_branch === tag && run.head_sha === sha)) {
    return 'Release workflow already requested for ' + tag;
  }
  gh('workflow', 'run', 'release.yml', '--repo', repo, '--ref', tag, '-f', 'stage=true');
  return 'Requested npm staging for ' + tag;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  if (env.GITHUB_REPOSITORY !== repo || env.GITHUB_EVENT_NAME !== 'push' ||
      env.GITHUB_REF !== 'refs/heads/main') throw new Error('Expected a main push');
  const response = await fetch('https://registry.npmjs.org/cripta-node', {
    signal: AbortSignal.timeout(20000), headers: { 'Cache-Control': 'no-cache' },
  });
  if (!response.ok) throw new Error('npm registry HTTP ' + response.status);
  const { versions } = await response.json();
  const gh = (...args) => execFileSync('gh', args, { encoding: 'utf8' });
  console.log(tagAndStage(env.VERSION, env.GITHUB_SHA, versions, gh));
}
