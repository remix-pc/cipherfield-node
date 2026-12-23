import assert from 'node:assert/strict';
import test from 'node:test';
import { inspect } from 'node:util';
import {
  FieldCipher,
  DeterministicCipher,
  BlindIndexer,
  Normalize,
  normalize,
  SearchKind,
  RowTagger,
  TokenService,
} from '../dist/index.js';
import { vectors, keys } from './fixtures.mjs';

test('reads Java 0.9 text and binary fields, reproduces the deterministic envelope', () => {
  const fields = new FieldCipher(keys('AEAD'));
  assert.equal(fields.decrypt(vectors['field.text'], 'Cliente.nome'), 'Maria José');
  const bytes = Buffer.from(vectors['field.bytes'], 'base64');
  assert.deepEqual(fields.decryptBytes(bytes, 'Cliente.doc'), Buffer.from([1, 2, 3]));
  assert.ok(fields.usesPrimaryKey(bytes));
  const det = new DeterministicCipher(keys('DAEAD'));
  assert.equal(det.decrypt(vectors['det.text'], 'Cliente.cartaoSus'), 'SUS-123');
  assert.equal(det.encrypt('SUS-123', 'Cliente.cartaoSus'), vectors['det.text']);
});

test('reads Java 0.9 row tags and reproduces Java indexes, search and signed values', () => {
  const mac = keys('MAC');
  const b = new BlindIndexer(mac);
  assert.equal(b.index('Cliente.email', ' Maria@X.com ', Normalize.LOWER_TRIM), vectors.bidx);
  assert.equal(
    b.searchTokens('Cliente.nome', 'Maria José', SearchKind.WORD_PREFIXES, 'FOLD', 3, 8, 8),
    vectors.search,
  );
  assert.ok(new RowTagger(mac).verify(vectors.rowtag, 'Cliente', 7, [Buffer.from('a')]));
  const tokens = new TokenService(mac);
  assert.equal(tokens.hash('tok_abc'), vectors['token.hash']);
  assert.equal(tokens.verify(vectors['token.signed'], 'link'), 'pedido-42');
  assert.equal(tokens.sign('pedido-42', new Date('2100-01-01T00:00:00Z'), 'link'), vectors['token.signed']);
});

for (const [Cipher, purpose] of [
  [FieldCipher, 'AEAD'],
  [DeterministicCipher, 'DAEAD'],
]) {
  test(purpose + ' handles null, Unicode, rotation, malformed data and context binding', () => {
    const initial = keys(purpose);
    const current = initial.rotate();
    const old = new Cipher(initial);
    const rotated = new Cipher(current);
    const ctx = 'Cliente.📫';
    for (const value of ['', '\uFEFFteste', 'Olá 🚀', 'a'.repeat(257)]) {
      const ct = old.encrypt(value, ctx);
      assert.equal(ct === old.encrypt(value, ctx), purpose === 'DAEAD');
      assert.ok(Cipher.isEncrypted(ct));
      assert.ok(old.usesPrimaryKey(ct));
      assert.ok(!rotated.usesPrimaryKey(ct));
      assert.equal(rotated.decrypt(ct, ctx), value);
      assert.throws(() => new Cipher(current.onlyPrimary()).decrypt(ct, ctx));
      assert.throws(() => rotated.decrypt(ct, 'Cliente.id'));
      const raw = Buffer.from(ct.slice(Cipher.TEXT_PREFIX.length), 'base64url');
      raw[raw.length - 1] ^= 1;
      assert.throws(() => old.decrypt(Cipher.TEXT_PREFIX + raw.toString('base64url'), ctx));
      assert.throws(() => old.decrypt(ct + '$', ctx));
    }
    assert.equal(old.encrypt(null, ctx), null);
    assert.equal(old.decrypt(null, ctx), null);
    assert.equal(old.usesPrimaryKey(Cipher.TEXT_PREFIX + '???'), false);
    assert.throws(() => old.encrypt('bad', '\t'));
    assert.throws(() => old.encrypt('\ud800', ctx));
    assert.throws(() => new Cipher(keys('MAC')));
  });
}

test('field binary version, reserved contexts and null semantics', () => {
  const fields = new FieldCipher(keys('AEAD'));
  assert.throws(() => fields.encrypt('bad', 'det|1:x'));
  const ct = fields.encryptBytes(Uint8Array.of(0xff), 'obj');
  assert.deepEqual(fields.decryptBytes(ct, 'obj'), Buffer.of(0xff));
  ct[0] = 2;
  assert.throws(() => fields.decryptBytes(ct, 'obj'));
  assert.equal(fields.usesPrimaryKey(ct), false);
  assert.equal(fields.encryptBytes(null, 'obj'), null);
  assert.equal(fields.decryptBytes(null, 'obj'), null);
});

test('Java normalization, index sizes and domain separation', () => {
  assert.equal(normalize('  X  ', 'NONE'), '  X  ');
  assert.equal(normalize('\u001c M \u00a0', 'TRIM'), 'M \u00a0');
  assert.equal(normalize(' JOSE\u0301 ', 'LOWER_TRIM'), 'josé');
  assert.equal(normalize('  José  DA Silva', 'FOLD'), 'jose da silva');
  assert.equal(normalize(' +55 21.8', 'DIGITS_ONLY'), '55218');
  const b = new BlindIndexer(keys('MAC'));
  assert.equal(b.index('a', null, 'NONE'), null);
  for (const size of [8, 16, 32]) {
    assert.equal(Buffer.from(b.index('a', '', 'NONE', size), 'base64url').length, size);
  }
  assert.notEqual(b.index('a', '', 'NONE'), b.index('b', '', 'NONE'));
  for (const size of [7, 12.5, 33]) assert.throws(() => b.index('a', '', 'NONE', size));
});

test('search uses code points, deduplicates terms and trims long prefixes', () => {
  const b = new BlindIndexer(keys('MAC'));
  for (const [kind, value, query] of [
    ['WORDS', 'Dá casa', 'da da'],
    ['PREFIX', '💡luzes', '💡luzzzz'],
    ['WORD_PREFIXES', 'Dá casa', 'cas caS'],
  ]) {
    const stored = b.searchTokens('q', value, kind, 'FOLD', 3, 4, 8);
    const terms = b.searchTerms('q', query, kind, 'FOLD', 3, 4, 8);
    assert.equal(terms.length, 1);
    assert.ok(stored.includes(' ' + terms[0] + ' '));
  }
  assert.equal(b.searchTokens('q', '', 'WORDS', 'NONE', 3, 8, 8), ' ');
  assert.throws(() => b.searchTerms('q', '💡x', 'PREFIX', 'NONE', 3, 8, 8));
  assert.throws(() => b.searchTerms('q', 'a', 'WORDS', 'NONE', 0, 8, 8));
});

test('Java 1.3 row identity kinds, field order and MAC rotation', () => {
  const mac = keys('MAC');
  const rotated = mac.rotate();
  const fields = [null, Buffer.alloc(0), Buffer.from('A')];
  const old = new RowTagger(mac);
  const current = new RowTagger(rotated);
  const tag = old.tag('Cliente', 1, fields);
  assert.ok(current.verify(tag, 'Cliente', 1n, fields));
  assert.ok(!current.verify(tag, 'Cliente', '1', fields));
  assert.ok(!current.verify(tag, 'Cliente', 1, fields.toReversed()));
  assert.ok(!current.verify(tag, 'Cliente', 1, [Buffer.alloc(0), ...fields.slice(1)]));
  assert.ok(!new RowTagger(rotated.onlyPrimary()).verify(tag, 'Cliente', 1, fields));
  assert.throws(() => old.tag('Cliente', Number.MAX_SAFE_INTEGER + 1, fields));
  const uuid = '2c9c9a27-1ce3-459f-bf07-f98dc8b2a6ca';
  assert.notEqual(
    old.tag('Cliente', { kind: 'uuid', value: uuid }, fields),
    old.tag('Cliente', uuid, fields),
  );
});

test('API keys, expiry, context and MAC rotation', () => {
  const basic = new TokenService();
  const pair = basic.newApiKey('app');
  assert.ok(!inspect(pair).includes(pair.token));
  assert.ok(basic.matches(pair.token, pair.hash));
  assert.ok(!basic.matches(pair.token + '!', pair.hash));
  assert.throws(() => basic.newApiKey('X'));
  assert.throws(() => basic.randomToken(15));
  assert.throws(() => basic.sign('x', new Date(), 'token'));
  const mac = keys('MAC');
  const old = new TokenService(mac);
  const current = new TokenService(mac.rotate());
  const signed = old.sign('Olá!', new Date(Date.now() + 60000), 'token');
  assert.equal(current.verify(signed, 'token'), 'Olá!');
  assert.throws(() => current.verify(signed, 'wrong'));
  assert.throws(() => current.verify('z' + signed, 'token'));
  assert.throws(() => current.verify(old.sign('x', new Date(0), 'token'), 'token'));
});
