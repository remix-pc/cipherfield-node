import { execFileSync } from 'node:child_process';
import { mkdtempSync, copyFileSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';

const node = process.execPath;
const npm = process.env.npm_execpath ?? join(dirname(node), 'node_modules/npm/bin/npm-cli.js');
const pack = JSON.parse(
  execFileSync(node, [npm, 'pack', '--ignore-scripts', '--json'], { encoding: 'utf8' }),
)[0];
assert.deepEqual(pack.files.map((f) => f.path).sort(), [
  'LICENSE',
  'README.md',
  'dist/index.cjs',
  'dist/index.d.cts',
  'dist/index.d.ts',
  'dist/index.js',
  'package.json',
]);
const file = resolve(pack.filename);
const hash = () => createHash('sha256').update(readFileSync(file)).digest('hex');
const before = hash();
const cwd = mkdtempSync(join(tmpdir(), 'cripta-consumer-'));
try {
  writeFileSync(join(cwd, 'package.json'), '{"name":"consumer","private":true}');
  execFileSync(node, [npm, 'install', '--ignore-scripts', '--no-audit', '--prefer-offline', file], {
    cwd,
    stdio: 'inherit',
  });
  const check = `
    const fields=new api.FieldCipher(api.Keyset.generate('AEAD'))
    if(fields.decrypt(fields.encrypt('ok','t'),'t')!=='ok') throw Error('failed')
  `;
  const env = { ...process.env, PATH: '', Path: '', JAVA_HOME: '' };
  for (const [mode, load] of [
    ['module', "import * as api from 'cripta-node';"],
    ['commonjs', "const api=require('cripta-node');"],
  ]) {
    execFileSync(node, ['--input-type=' + mode, '-e', load + check], { cwd, env, stdio: 'inherit' });
  }
  for (const name of ['types.mts', 'types.cts']) copyFileSync('test/' + name, join(cwd, name));
  const require = createRequire(import.meta.url);
  execFileSync(
    node,
    [
      require.resolve('typescript/bin/tsc'),
      '--noEmit',
      '--module',
      'nodenext',
      '--target',
      'es2022',
      '--strict',
      '--typeRoots',
      resolve('node_modules/@types'),
      '--types',
      'node',
      'types.mts',
      'types.cts',
    ],
    { cwd, stdio: 'inherit' },
  );
  assert.equal(hash(), before);
  console.log(pack.filename, 'ESM, CJS, TypeScript OK, SHA-256', before);
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
