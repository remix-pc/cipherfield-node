import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
                                             
                                                            
                              
                                                     
                                                                        
 
const PREFIX = 'cf1.';
const MAX_BYTES = 1024 * 1024;
const ID = /^[A-Za-z0-9_-]{1,64}$/;
function bounded(value        , name        , max        , allowEmpty = false)       {
  if (typeof value !== 'string' || (!allowEmpty && !value.length) || Buffer.byteLength(value, 'utf8') > max || Buffer.from(value, 'utf8').toString('utf8') !== value) throw new Error('Invalid ' + name);
}
function keyBytes(value                        )         {
  if (!(value instanceof Uint8Array) || value.byteLength !== 32) throw new Error('Invalid key');
  return Buffer.from(value);
}
function keyId(id        )         {
  if (typeof id !== 'string' || !ID.test(id)) throw new Error('Invalid key id');
  return id;
}
function b64(bytes            )         { return Buffer.from(bytes).toString('base64url'); }
function unb64(value        )         {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) throw new Error('Invalid encoding');
  const bytes = Buffer.from(value, 'base64url');
  if (b64(bytes) !== value) throw new Error('Invalid encoding');
  return bytes;
}
function aad(id        , context        )         {
  return Buffer.from(JSON.stringify(['cipherfield-v1', id, context]), 'utf8');
}
export async function createCipherField(provider             ) {
  if (!provider || typeof provider.getPrimary !== 'function' || typeof provider.getKey !== 'function') throw new Error('Invalid key provider');
  const enc = await provider.getPrimary('encryption');
  const idx = await provider.getPrimary('index');
  keyId(enc.id); keyId(idx.id);
  if (keyBytes(enc.key).equals(keyBytes(idx.key))) throw new Error('Keys must be distinct');
  if (!keyBytes(await provider.getKey('encryption', enc.id)).equals(keyBytes(enc.key))) throw new Error('Encryption key lookup mismatch');
  if (!keyBytes(await provider.getKey('index', idx.id)).equals(keyBytes(idx.key))) throw new Error('Index key lookup mismatch');
  return Object.freeze({
    async encrypt(value        , context        )                  {
      bounded(value, 'value', MAX_BYTES, true); bounded(context, 'context', 4096);
      const material = await provider.getPrimary('encryption');
      const id = keyId(material.id);
      const key = keyBytes(material.key);
      if (!key.equals(keyBytes(await provider.getKey('encryption', id)))) throw new Error('Encryption key lookup mismatch');
      const nonce = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
      cipher.setAAD(aad(id, context));
      const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
      const envelope = { v: 1, k: id, n: b64(nonce), c: b64(ciphertext), t: b64(cipher.getAuthTag()) };
      return PREFIX + b64(Buffer.from(JSON.stringify(envelope), 'utf8'));
    },
    async decrypt(value        , context        )                  {
      try {
        bounded(context, 'context', 4096);
        bounded(value, 'envelope', MAX_BYTES * 2);
        if (!value.startsWith(PREFIX)) throw new Error('Invalid format');
        const envelope = JSON.parse(unb64(value.slice(PREFIX.length)).toString('utf8'));
        if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) || Object.keys(envelope).sort().join(',') !== 'c,k,n,t,v' || envelope.v !== 1) throw new Error('Invalid envelope');
        const id = keyId(envelope.k);
        const nonce = unb64(envelope.n), ciphertext = unb64(envelope.c), tag = unb64(envelope.t);
        if (nonce.length !== 12 || tag.length !== 16 || ciphertext.length > MAX_BYTES) throw new Error('Invalid envelope');
        const decipher = createDecipheriv('aes-256-gcm', keyBytes(await provider.getKey('encryption', id)), nonce, { authTagLength: 16 });
        decipher.setAAD(aad(id, context)); decipher.setAuthTag(tag);
        return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
      } catch { throw new Error('Decryption failed'); }
    },
    async blindIndex(value        , domain        , indexKeyId         )                  {
      bounded(value, 'value', MAX_BYTES, true); bounded(domain, 'domain', 4096);
      const material = indexKeyId === undefined ? await provider.getPrimary('index') : { id: keyId(indexKeyId), key: await provider.getKey('index', indexKeyId) };
      const id = keyId(material.id);
      const key = keyBytes(material.key);
      if (indexKeyId === undefined && !key.equals(keyBytes(await provider.getKey('index', id)))) throw new Error('Index key lookup mismatch');
      const input = Buffer.from(JSON.stringify(['cipherfield-index-v1', id, domain, value]), 'utf8');
      const digest = createHmac('sha256', key).update(input).digest().subarray(0, 16);
      return 'bi1.' + id + '.' + b64(digest);
    }
  });
}
