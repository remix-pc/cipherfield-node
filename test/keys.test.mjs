import test from 'node:test';
import assert from 'node:assert/strict';
import {
  Keyset,
  MasterKey,
  EnvKeyProvider,
  encodeKeyset,
  decodeKeyset,
  PasswordHasher,
} from '../dist/index.js';
import { vectors } from './fixtures.mjs';

for (const purpose of ['AEAD', 'DAEAD', 'MAC', 'STREAMING']) {
  test('Keyset rotation, storage and provider ' + purpose, () => {
    const initial = Keyset.generate(purpose);
    const current = initial.rotate();
    const old = initial.primary;
    initial.primary.key.fill(0);
    assert.deepEqual(initial.primary, old);
    assert.notEqual(current.primary.id, old.id);
    assert.deepEqual(current.get(old.id), old);
    assert.throws(() => current.onlyPrimary().get(old.id));
    const data = encodeKeyset(current);
    assert.deepEqual(decodeKeyset(data).entries, current.entries);
    assert.throws(() => decodeKeyset(data.subarray(0, -1)));
    const secret = MasterKey.generateBase64();
    const master = MasterKey.fromBase64(secret);
    const json = current.toEncryptedJSON(master);
    const env = { CRIPTA_MASTER_KEY: secret, ['CRIPTA_' + purpose + '_KEYSET']: json };
    assert.deepEqual(EnvKeyProvider.from(env).keyset(purpose).primary, current.primary);
    assert.throws(() => Keyset.fromEncryptedJSON(json, purpose === 'AEAD' ? 'MAC' : 'AEAD', master));
    assert.throws(() => EnvKeyProvider.from({ ...env, CRIPTA_MASTER_KEY: MasterKey.generateBase64() }));
    const clear = { ['CRIPTA_' + purpose + '_KEYSET']: current.toCleartextJSON() };
    assert.throws(() => EnvKeyProvider.from(clear));
    assert.deepEqual(
      EnvKeyProvider.from({ ...clear, CRIPTA_ALLOW_CLEARTEXT_KEYSET: 'true' }).keyset(purpose).entries,
      current.entries,
    );
  });
}

test('Keyset accepts uint32 IDs and refuses unsupported or ambiguous material', () => {
  const obj = JSON.parse(Keyset.generate('AEAD').toCleartextJSON());
  obj.primaryKeyId = obj.key[0].keyId = 0xffffffff;
  assert.equal(decodeKeyset(encodeKeyset(Keyset.fromJSON(JSON.stringify(obj)))).primary.id, 0xffffffff);
  for (const change of [
    { status: 'DISABLED' },
    { outputPrefixType: 'RAW' },
    { keyId: 0 },
    { keyData: null },
  ]) {
    assert.throws(() => Keyset.fromJSON(JSON.stringify({ ...obj, key: [{ ...obj.key[0], ...change }] })));
  }
  obj.key.push(obj.key[0]);
  assert.throws(() => Keyset.fromJSON(JSON.stringify(obj)));
});

test('Argon2id reads Java 0.9 and Password4j 1.8.4 with secret', async () => {
  const plain = new PasswordHasher();
  assert.equal(await plain.verify('senha forte', vectors.password), true);
  const java =
    '$argon2id$v=19$m=19456,t=2,p=1$4I2l3c7kNWuqYVP18bShlQ$jBbtGqMxCfkhYq5J2iI5VSxedG2FFlzjsZywsZLLBSc';
  const peppered = new PasswordHasher(undefined, 'pep');
  assert.equal(await peppered.verify('Senha1', java), true);
  assert.equal(await plain.verify('Senha1', java), false);
  const hash = await plain.hash('ç😊');
  assert.equal(await plain.verify('ç😊', hash), true);
  assert.equal(await plain.verify('wrong', hash), false);
  assert.equal(plain.needsRehash(hash), false);
  assert.equal(
    new PasswordHasher({ memoryKiB: 19456, iterations: 3, parallelism: 1, hashLength: 32 }).needsRehash(hash),
    true,
  );
  await assert.rejects(plain.hash(''));
  for (const invalid of [
    null,
    '',
    hash.replace('19456', '999999999'),
    hash.replace('p=1', 'p=0'),
    hash + '!',
  ]) {
    assert.equal(await plain.verify('ç😊', invalid), false);
    assert.equal(plain.needsRehash(invalid), true);
  }
});
