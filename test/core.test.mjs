import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createCipherField } from 'cipherfield-node';
function fixture() {
  const keys = { encryption: { e1: Buffer.alloc(32, 1), e2: Buffer.alloc(32, 2) }, index: { i1: Buffer.alloc(32, 3), i2: Buffer.alloc(32, 4) } };
  const primary = { encryption: 'e1', index: 'i1' };
  const provider = {
    async getPrimary(purpose) { const id = primary[purpose]; return { id, key: keys[purpose][id] }; },
    async getKey(purpose, id) { return keys[purpose][id]; }
  };
  return { keys, primary, provider };
}
test('round trip, empty, Unicode and randomized nonce', async () => {
  const { provider } = fixture(); const cf = await createCipherField(provider);
  for (const value of ['', 'abc', 'cafe\u0301 \ud83d\udd12']) assert.equal(await cf.decrypt(await cf.encrypt(value, 'user.email'), 'user.email'), value);
  const a = await cf.encrypt('secret', 'user.email'); const b = await cf.encrypt('secret', 'user.email');
  assert.notEqual(a, b); assert.ok(a.startsWith('cf1.')); assert.equal(a.includes('secret'), false);
});
test('authentication and malformed inputs fail closed', async () => {
  const { provider, keys } = fixture(); const cf = await createCipherField(provider);
  const ct = await cf.encrypt('hello', 'user.email');
  await assert.rejects(cf.decrypt(ct, 'other'), /Decryption failed/);
  const env = JSON.parse(Buffer.from(ct.slice(4), 'base64url').toString('utf8'));
  const tag = Buffer.from(env.t, 'base64url'); tag[0] ^= 1; env.t = tag.toString('base64url');
  const changed = 'cf1.' + Buffer.from(JSON.stringify(env)).toString('base64url');
  await assert.rejects(cf.decrypt(changed, 'user.email'), /Decryption failed/);
  env.k = 'e2'; await assert.rejects(cf.decrypt('cf1.' + Buffer.from(JSON.stringify(env)).toString('base64url'), 'user.email'), /Decryption failed/);
  for (const bad of ['cripta1:abc', 'cf1.!!!', 'cf1.e30', '']) await assert.rejects(cf.decrypt(bad, 'user.email'), /Decryption failed/);
  delete keys.encryption.e1; await assert.rejects(cf.decrypt(ct, 'user.email'), /Decryption failed/);
});
test('rotation preserves old decrypt and old index lookup', async () => {
  const { provider, primary } = fixture(); const cf = await createCipherField(provider);
  const old = await cf.encrypt('x', 'field'); const oldIndex = await cf.blindIndex('x', 'field');
  primary.encryption = 'e2'; primary.index = 'i2';
  assert.equal(await cf.decrypt(old, 'field'), 'x');
  assert.equal(await cf.blindIndex('x', 'field', 'i1'), oldIndex);
  assert.notEqual(await cf.blindIndex('x', 'field'), oldIndex);
  assert.notEqual(await cf.blindIndex('x', 'other'), await cf.blindIndex('x', 'field'));
  assert.equal(await cf.blindIndex('x', 'field'), await cf.blindIndex('x', 'field'));
});
test('invalid configuration and inputs', async () => {
  const { provider, keys } = fixture(); keys.index.i1 = keys.encryption.e1;
  await assert.rejects(createCipherField(provider), /distinct/);
  const cf = await createCipherField(fixture().provider);
  await assert.rejects(cf.encrypt(null, 'ctx'), /Invalid value/);
  await assert.rejects(cf.encrypt('x', ''), /Invalid context/);
  await assert.rejects(cf.encrypt('\ud800', 'ctx'), /Invalid value/);
  await assert.rejects(cf.blindIndex('x', ''), /Invalid domain/);
  await assert.rejects(cf.blindIndex('x', 'domain', 'missing'), /Invalid key/);
});
test('CommonJS export uses the same API', async () => {
  const cjs = createRequire(import.meta.url)('cipherfield-node');
  const cf = await cjs.createCipherField(fixture().provider);
  assert.equal(await cf.decrypt(await cf.encrypt('hi', 'ctx'), 'ctx'), 'hi');
});
test('checks lookup after rotation and authenticates key id', async () => {
  const f = fixture(); f.keys.encryption.e2 = f.keys.encryption.e1;
  const cf = await createCipherField(f.provider); const ct = await cf.encrypt('x', 'ctx');
  const env = JSON.parse(Buffer.from(ct.slice(4), 'base64url').toString('utf8')); env.k = 'e2';
  await assert.rejects(cf.decrypt('cf1.' + Buffer.from(JSON.stringify(env)).toString('base64url'), 'ctx'), /Decryption failed/);
  f.provider.getKey = async () => Buffer.alloc(32, 9);
  await assert.rejects(cf.encrypt('x', 'ctx'), /lookup mismatch/);
  await assert.rejects(cf.blindIndex('x', 'field'), /lookup mismatch/);
});
test('rejects authenticated malformed UTF-8', async () => {
  const { createCipheriv } = await import('node:crypto'); const f = fixture();
  const cf = await createCipherField(f.provider); const nonce = Buffer.alloc(12, 7);
  const cipher = createCipheriv('aes-256-gcm', f.keys.encryption.e1, nonce);
  cipher.setAAD(Buffer.from(JSON.stringify(['cipherfield-v1', 'e1', 'ctx'])));
  const body = Buffer.concat([cipher.update(Buffer.from([255])), cipher.final()]);
  const env = { v: 1, k: 'e1', n: nonce.toString('base64url'), c: body.toString('base64url'), t: cipher.getAuthTag().toString('base64url') };
  await assert.rejects(cf.decrypt('cf1.' + Buffer.from(JSON.stringify(env)).toString('base64url'), 'ctx'), /Decryption failed/);
});
test('preserves a leading BOM character', async () => {
  const cf = await createCipherField(fixture().provider);
  const value = '\ufeffhello';
  assert.equal(await cf.decrypt(await cf.encrypt(value, 'ctx'), 'ctx'), value);
});
