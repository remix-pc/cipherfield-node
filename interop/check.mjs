import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { keys, vectors } from '../test/fixtures.mjs';
import {
  FieldCipher,
  DeterministicCipher,
  BlindIndexer,
  PasswordHasher,
  TokenService,
  JsonCipher,
  StreamCipher,
  RowTagger,
  MasterKey,
  Keyset,
  TenantCipher,
  SubjectCipher,
  MemoryKeyStore,
} from '../dist/index.js';

const cwd = import.meta.dirname;
function classpath() {
  const windows = process.platform === 'win32';
  const target = join(cwd, '../../cripta/cripta-core/target');
  const jar = join(target, 'cripta-core-1.3.0.jar');
  if (!windows || process.env.CI || !existsSync(jar)) {
    const args = [
      '-B',
      'org.apache.maven.plugins:maven-dependency-plugin:3.8.1:build-classpath',
      '-Dmdep.outputFile=target/cp.txt',
    ];
    const options = { cwd, stdio: 'inherit' };
    if (windows) execFileSync('cmd.exe', ['/d', '/c', 'mvn.cmd', ...args], options);
    else execFileSync('mvn', args, options);
    return readFileSync(join(cwd, 'target/cp.txt'), 'utf8').trim();
  }
  // Local Windows development with a trusted sibling Cripta build and no mvn on PATH.
  const reports = join(target, 'surefire-reports');
  const report = readdirSync(reports).find((name) => /^TEST-.*CompatibilityVectorsTest\.xml$/.test(name));
  assert(report, 'Run CompatibilityVectorsTest in ../cripta first');
  const xml = readFileSync(join(reports, report), 'utf8');
  const paths = xml.match(/name="java\.class\.path" value="([^"]+)"/)?.[1];
  assert(paths, 'Missing Surefire classpath');
  const jars = paths
    .replaceAll('&amp;', '&')
    .split(';')
    .filter((p) => p.endsWith('.jar'));
  return [jar, ...jars].join(';');
}

const cp = classpath();
const ctx = 'Cliente.nome',
  text = 'Maria José';
const bytes = Buffer.from('0123456789'.repeat(1000));
const collect = async (chunks) => Buffer.concat(await Array.fromAsync(chunks));
const master = MasterKey.generateBase64();
const protector = MasterKey.fromBase64(master);
const aead = keys('AEAD'),
  mac = keys('MAC');
const fields = new FieldCipher(aead);
const det = new DeterministicCipher(keys('DAEAD'));
const index = new BlindIndexer(mac);
const rows = new RowTagger(mac);
const tokens = new TokenService(mac);
const passwords = new PasswordHasher();
const streams = new StreamCipher(keys('STREAMING'));
const store = new MemoryKeyStore();
const subjects = new MemoryKeyStore();
const tenant = new TenantCipher(aead, store);
const subject = new SubjectCipher(aead, subjects);
const json = JSON.stringify({ text });
const sizes = [0, 4040, 4041, bytes.length];
const request = {
  ...Object.fromEntries(['AEAD', 'DAEAD', 'MAC', 'STREAMING'].map((p) => [p, vectors['keyset.' + p]])),
  text,
  bytes,
  master,
  wrapped: aead.toEncryptedJSON(protector),
  field: fields.encrypt(text, ctx),
  binary: fields.encryptBytes(bytes, ctx),
  det: det.encrypt(text, ctx),
  tag: rows.tag('Cliente', 7n, [bytes]),
  token: tokens.sign(text, new Date('2100-01-01T00:00:00Z'), ctx),
  password: await passwords.hash(text),
  json,
  jsonField: new JsonCipher(fields).encrypt(json, ctx),
  legacyTag: vectors.rowtag,
  tenantBinary: await tenant.encryptBytes('acme', bytes, ctx),
  tenant: await tenant.encrypt('acme', text, ctx),
  tenantKey: store.load('acme'),
  subject: await subject.encrypt('ana', text, ctx),
  subjectKey: subjects.load('ana'),
};
for (const size of sizes) {
  request['stream' + size] = await collect(streams.encrypting([bytes.subarray(0, size)], ctx));
}
const input = Object.entries(request)
  .map(([k, v]) => k + ' ' + Buffer.from(v).toString('base64'))
  .join('\n');
const output = execFileSync('java', ['-cp', cp, 'Check.java'], {
  cwd,
  input,
  encoding: 'utf8',
  stdio: ['pipe', 'pipe', 'inherit'],
  timeout: 120000,
});
const response = Object.fromEntries(
  output
    .split(/\r?\n/)
    .filter((s) => s.startsWith('RESULT '))
    .map((s) => {
      const [, k, v] = s.split(' ');
      return [k, Buffer.from(v, 'base64')];
    }),
);
const get = (k) => response[k].toString('utf8');
const opened = new FieldCipher(Keyset.fromEncryptedJSON(get('wrapped'), 'AEAD', protector));
assert.equal(opened.decrypt(get('field'), ctx), text);
assert.equal(new JsonCipher(opened).decrypt(get('jsonField'), ctx), json);
assert.throws(() => new JsonCipher(opened).decrypt(get('legacyJson'), ctx));
assert.equal(new JsonCipher(opened, true).decrypt(get('legacyJson'), ctx), json);
assert.deepEqual(opened.decryptBytes(response.binary, ctx), bytes);
assert.equal(det.decrypt(get('det'), ctx), text);
assert.equal(get('det'), request.det);
assert.equal(get('index'), index.index(ctx, text, 'LOWER_TRIM'));
assert.equal(get('search'), index.searchTokens(ctx, text, 'WORD_PREFIXES', 'FOLD', 3, 8, 8));
assert.equal(get('hash'), tokens.hash(text));
assert.equal(get('tag'), request.tag);
assert(rows.verify(vectors.rowtag, 'Cliente', 7n, [Buffer.from('a')]));
assert.equal(tokens.verify(get('token'), ctx), text);
assert(await passwords.verify(text, get('password')));
for (const size of sizes) {
  assert.deepEqual(
    await collect(streams.decrypting([response['stream' + size]], ctx)),
    bytes.subarray(0, size),
  );
}
store.saveIfAbsent('beta', get('tenantKey'));
subjects.saveIfAbsent('bia', get('subjectKey'));
assert.deepEqual(await tenant.decryptBytes('beta', response.tenantBinary, ctx), bytes);
assert.equal(await tenant.decrypt('beta', get('tenant'), ctx), text);
assert.equal(await subject.decrypt('bia', get('subject'), ctx), text);
console.log('Cripta Java 1.3.0 <-> Node interoperability passed');
