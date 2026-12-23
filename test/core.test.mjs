import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, writeFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buffer } from 'node:stream/consumers';
import {
  FieldCipher,
  StreamCipher,
  Keyset,
  JsonCipher,
  Masker,
  TenantCipher,
  SubjectCipher,
  MemoryKeyStore,
  observe,
  ColumnMigrator,
  CriptaTenant,
} from '../dist/index.js';
import { vectors, keys } from './fixtures.mjs';

test('tenant context survives asynchronous boundaries without leaking', async () => {
  await Promise.all(
    ['A', 'B'].map((id) =>
      CriptaTenant.run(id, async () => {
        await new Promise((resolve) => setImmediate(resolve));
        assert.equal(CriptaTenant.current(), id);
      }),
    ),
  );
  assert.equal(CriptaTenant.current(), null);
});

test('binary migration and explicit plaintext import', async () => {
  const app = keys('AEAD'),
    old = new FieldCipher(app),
    next = new FieldCipher(app.rotate());
  const migration = new ColumnMigrator(next, 'x');
  const rows = [{ id: 1, value: old.encryptBytes(Buffer.of(9), 'x') }];
  const write = async (row, value) => {
    row.value = value;
    return true;
  };
  assert.equal((await migration.reencryptBytes(rows, write)).updated, 1);
  assert.deepEqual(next.decryptBytes(rows[0].value, 'x'), Buffer.of(9));
  const plain = [{ id: 1, value: 'original' }];
  await assert.rejects(migration.reencrypt(plain, write));
  await migration.reencrypt(plain, async (row, change) => write(row, change.value), { fromPlaintext: true });
  assert.equal(next.decrypt(plain[0].value, 'x'), 'original');
});

test('0.9: tenant, subject and stream', async () => {
  for (const [cls, domain, id, ctx, expected] of [
    [TenantCipher, 'tenant', 'acme', 'Fatura.obs', 'segredo'],
    [SubjectCipher, 'subject', 'ana', 'Laudo.texto', 'diagnóstico'],
  ]) {
    const store = new MemoryKeyStore();
    store.saveIfAbsent(id, vectors[domain + '.keyset']);
    const cipher = new cls(keys('AEAD'), store);
    assert.equal(await cipher.decrypt(id, vectors[domain + '.text'], ctx), expected);
  }
  const s = new StreamCipher(keys('STREAMING'));
  assert.equal(
    (await buffer(s.decrypting([Buffer.from(vectors.stream, 'base64')], 'Arquivo.pdf'))).toString(),
    'conteúdo',
  );
});

test('tenant creation policy, race, isolation, rotation, rewrap and deletion', async () => {
  const app = Keyset.generate('AEAD'),
    store = new MemoryKeyStore();
  const t = new TenantCipher(app, store, (id) => id !== 'denied');
  await assert.rejects(t.encrypt('denied', 'data', 'x'));
  const [a, b] = await Promise.all(['a', 'b'].map((x) => t.encrypt('1', x, 'x')));
  assert.equal(await t.decrypt('1', a, 'x'), 'a');
  assert.equal(await t.decrypt('1', b, 'x'), 'b');
  await t.encrypt('2', 'data', 'x');
  await assert.rejects(t.decrypt('2', a, 'x'));
  await assert.rejects(t.decrypt('1', a, 'y'));
  await assert.rejects(t.encrypt('bad\0id', 'data', 'x'));
  assert.equal(await t.usesPrimaryKey('1', a), true);
  await t.rotate('1');
  assert.equal(await t.usesPrimaryKey('1', a), false);
  assert.equal(await t.decrypt('1', a, 'x'), 'a');
  const data = Buffer.from([42, 0, 1]);
  const value = await t.encryptBytes('1', data, 'x');
  const rotated = app.rotate(),
    next = new TenantCipher(rotated, store);
  assert.equal((await next.keyWrapStatus()).onOlderKeys, 2);
  assert.equal(await next.rewrapKeys(), 2);
  assert.equal(await next.rewrapKeys(), 0);
  const latest = new TenantCipher(rotated.onlyPrimary(), store);
  assert.equal(await latest.removeOlderKeys('1'), 1);
  await assert.rejects(latest.decrypt('1', a, 'x'));
  assert.deepEqual(await latest.decryptBytes('1', value, 'x'), data);
  assert.equal(await latest.forget('1'), true);
  await assert.rejects(latest.decryptBytes('1', value, 'x'));
});

test('streams: empty, first segment boundary, multiple segments and rotation', async () => {
  const k = keys('STREAMING'),
    enc = new StreamCipher(k),
    dec = new StreamCipher(k.rotate());
  for (const size of [0, 1, 4039, 4040, 4041, 8120, 8121, 1024 * 1024]) {
    const data = randomBytes(size);
    const ct = await buffer(enc.encrypting([data.subarray(0, 7), data.subarray(7)], 'pdf'));
    assert.deepEqual(await buffer(dec.decrypting([ct.subarray(0, 1), ct.subarray(1)], 'pdf')), data);
    await assert.rejects(buffer(dec.decrypting([ct.subarray(0, -1)], 'pdf')));
    await assert.rejects(buffer(dec.decrypting([ct], 'other')));
  }
});

test('files: no partial output on authentication failure', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'cripta-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const [src, ct, out] = ['a', 'b', 'c'].map((n) => join(dir, n));
  const stream = new StreamCipher(keys('STREAMING')),
    data = randomBytes(50000);
  await writeFile(src, data);
  await stream.encryptFile(src, ct, 'doc');
  await stream.decryptFile(ct, out, 'doc');
  assert.deepEqual(await readFile(out), data);
  await writeFile(out, 'original');
  await writeFile(ct, (await readFile(ct)).subarray(0, -10));
  await assert.rejects(stream.decryptFile(ct, out, 'doc'));
  assert.equal(await readFile(out, 'utf8'), 'original');
  assert.deepEqual((await readdir(dir)).sort(), ['a', 'b', 'c']);
});

test('JSON explicit legacy mode, masking and observer isolation', () => {
  const cipher = new FieldCipher(keys('AEAD')),
    legacy = cipher.encrypt('a', 'x');
  const json = new JsonCipher(cipher);
  assert.throws(() => json.decrypt(legacy, 'x'));
  assert.equal(new JsonCipher(cipher, true).decrypt(legacy, 'x'), 'a');
  const fields = { email: 'User.email' },
    record = { email: 'a@b', name: 'Ana' };
  const encrypted = json.transform(record, fields, 'encrypt');
  assert.notEqual(encrypted.email, record.email);
  assert.deepEqual(json.transform(encrypted, fields, 'decrypt'), record);
  assert.equal(Masker.cpf('123.456.789-09'), '***.***.***-09');
  assert.equal(Masker.email('maria@x.com'), 'm***@x.com');
  const events = [];
  const wrapped = observe(cipher, (name, ok) => {
    events.push([name, ok]);
    throw Error();
  });
  assert.equal(wrapped.decrypt(legacy, 'x'), 'a');
  assert.throws(() => wrapped.decrypt(legacy, 'y'));
  assert.deepEqual(events, [
    ['decrypt', true],
    ['decrypt', false],
  ]);
});

test('column rotation skips concurrent updates and supports reindexing', async () => {
  const app = keys('AEAD'),
    old = new FieldCipher(app),
    next = new FieldCipher(app.rotate());
  const migration = new ColumnMigrator(next, 'x');
  const rows = [1, 2].map((id) => ({ id, value: old.encrypt('v', 'x') }));
  const write = async (row, change) => {
    if (row.id === 2) return false;
    Object.assign(row, change);
    return true;
  };
  assert.deepEqual(await migration.reencrypt(rows, write), { scanned: 2, updated: 1, skipped: 1 });
  assert.equal((await migration.status(rows)).onPrimaryKey, 1);
  assert.equal((await migration.reindex(rows, (x) => x.length.toString(), write)).updated, 1);
  assert.equal(rows[0].index, '1');
});
