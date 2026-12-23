import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import { Keyset, encodeKeyset, decodeKeyset } from './keys';

type Maybe<T> = T | Promise<T>;
const currentTenant = new AsyncLocalStorage<string>();
let resolveTenant: (() => string | null) | null = null;
function run<T>(id: string, body: () => T): T {
  return currentTenant.run(owner(id), body);
}
export const CriptaTenant = {
  current: () => (resolveTenant ? resolveTenant() : (currentTenant.getStore() ?? null)),
  setResolver(resolver: (() => string | null) | null) {
    resolveTenant = resolver;
  },
  run,
  call: run,
};
/** Each operation must be atomic. Use a separate store per domain. */
export interface SubjectKeyStore {
  load(id: string): Maybe<string | undefined>;
  saveIfAbsent(id: string, wrapped: string): Maybe<boolean>;
  replace(id: string, expected: string, replacement: string): Maybe<boolean>;
  delete(id: string): Maybe<boolean>;
  ids(): AsyncIterable<string> | Iterable<string>;
}

/** Ephemeral storage for tests. Restarting loses all keys. */
export class MemoryKeyStore implements SubjectKeyStore {
  #data = new Map<string, string>();
  load(id: string) {
    return this.#data.get(id);
  }
  saveIfAbsent(id: string, wrapped: string) {
    if (this.#data.has(id)) return false;
    this.#data.set(id, wrapped);
    return true;
  }
  replace(id: string, expected: string, replacement: string) {
    if (this.#data.get(id) !== expected) return false;
    this.#data.set(id, replacement);
    return true;
  }
  delete(id: string) {
    return this.#data.delete(id);
  }
  ids() {
    return this.#data.keys();
  }
}

function owner(id: string) {
  if (
    typeof id !== 'string' ||
    !id.trim() ||
    id.length > 128 ||
    /[\x00-\x1f\x7f-\x9f\ud800-\udfff]/u.test(id)
  )
    throw new Error('Invalid owner id');
  return id;
}
function aad(domain: string, value: string) {
  if (typeof value !== 'string' || /[\ud800-\udfff]/u.test(value)) throw new Error('Invalid context');
  return Buffer.from('cripta1|' + domain + '|' + value.length + ':' + value);
}
function seal(keys: Keyset, plain: Uint8Array, context: Buffer) {
  const { key, id } = keys.primary;
  const prefix = Buffer.of(1, 0, 0, 0, 0);
  prefix.writeUInt32BE(id, 1);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(context);
  return Buffer.concat([prefix, iv, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}
function readId(data: Buffer) {
  if (data.length < 33 || data[0] !== 1) throw new Error('Invalid ciphertext');
  return data.readUInt32BE(1);
}
function open(keys: Keyset, data: Buffer, context: Buffer) {
  try {
    const cipher = createDecipheriv('aes-256-gcm', keys.get(readId(data)).key, data.subarray(5, 17));
    cipher.setAAD(context);
    cipher.setAuthTag(data.subarray(-16));
    return Buffer.concat([cipher.update(data.subarray(17, -16)), cipher.final()]);
  } catch {
    throw new Error('Decryption failed');
  }
}
function encrypted(json: string): Buffer {
  try {
    return Buffer.from(JSON.parse(json).encryptedKeyset, 'base64');
  } catch {
    throw new Error('Invalid wrapped keyset');
  }
}

export type TenantKeyPolicy = (id: string) => Maybe<boolean>;
abstract class OwnerCipher {
  #app: Keyset;
  #store: SubjectKeyStore;
  #domain: string;
  #prefix: string;
  #policy: TenantKeyPolicy;
  protected constructor(
    app: Keyset,
    store: SubjectKeyStore,
    domain: 'tenant' | 'subject',
    policy: TenantKeyPolicy,
  ) {
    if (app.purpose !== 'AEAD') throw new Error('Expected AEAD keyset');
    this.#app = app;
    this.#store = store;
    this.#domain = domain;
    this.#prefix = domain === 'tenant' ? 'cripta1t:' : 'cripta1s:';
    this.#policy = policy;
  }
  #wrap(id: string, keys: Keyset) {
    const bytes = encodeKeyset(keys);
    try {
      const wrapped = seal(this.#app, bytes, aad(this.#domain + '-keyset', owner(id)));
      return JSON.stringify({ encryptedKeyset: wrapped.toString('base64') });
    } finally {
      bytes.fill(0);
    }
  }
  #unwrap(id: string, json: string) {
    const bytes = open(this.#app, encrypted(json), aad(this.#domain + '-keyset', owner(id)));
    try {
      const keys = decodeKeyset(bytes);
      if (keys.purpose !== 'AEAD') throw new Error('Invalid owner keyset');
      return keys;
    } finally {
      bytes.fill(0);
    }
  }
  protected async load(id: string, create = false) {
    let json = await this.#store.load(owner(id));
    if (json === undefined && create) {
      if (!(await this.#policy(id))) throw new Error('Key creation not allowed');
      const fresh = Keyset.generate('AEAD');
      if (await this.#store.saveIfAbsent(id, this.#wrap(id, fresh))) return fresh;
      json = await this.#store.load(id);
    }
    if (json === undefined) throw new Error('Missing owner key');
    return this.#unwrap(id, json);
  }
  protected async change(id: string, transform: (keys: Keyset) => Keyset) {
    const json = await this.#store.load(owner(id));
    if (json === undefined) throw new Error('Missing owner key');
    const keys = this.#unwrap(id, json);
    const next = transform(keys);
    if (!(await this.#store.replace(id, json, this.#wrap(id, next))))
      throw new Error('Concurrent key change');
    return keys.entries.length - next.entries.length;
  }
  protected context(id: string, context: string) {
    if (typeof context !== 'string') throw new Error('Missing context');
    return aad(this.#domain, owner(id) + '\0' + context);
  }
  async encrypt(id: string, value: string | null, context: string) {
    if (value === null) return null;
    if (typeof value !== 'string' || Buffer.from(value).toString() !== value) throw new Error('Invalid text');
    const ad = this.context(id, context);
    return this.#prefix + seal(await this.load(id, true), Buffer.from(value), ad).toString('base64url');
  }
  async decrypt(id: string, value: string | null, context: string) {
    if (value === null) return null;
    if (!value.startsWith(this.#prefix)) throw new Error('Invalid owner ciphertext');
    const encoded = value.slice(this.#prefix.length);
    const data = Buffer.from(encoded, 'base64url');
    if (data.toString('base64url') !== encoded) throw new Error('Invalid encoding');
    return open(await this.load(id), data, this.context(id, context)).toString();
  }
  async forget(id: string) {
    return this.#store.delete(owner(id));
  }
  async keyWrapStatus() {
    let keys = 0,
      onPrimaryKey = 0;
    for await (const id of this.#store.ids()) {
      const json = await this.#store.load(id);
      if (json === undefined) continue;
      keys++;
      if (readId(encrypted(json)) === this.#app.primary.id) onPrimaryKey++;
    }
    return { keys, onPrimaryKey, onOlderKeys: keys - onPrimaryKey };
  }
  async rewrapKeys() {
    let count = 0;
    for await (const id of this.#store.ids()) {
      const json = await this.#store.load(id);
      if (json === undefined || readId(encrypted(json)) === this.#app.primary.id) continue;
      const next = this.#wrap(id, this.#unwrap(id, json));
      if (!(await this.#store.replace(id, json, next))) throw new Error('Concurrent key change');
      count++;
    }
    return count;
  }
}

export class SubjectCipher extends OwnerCipher {
  constructor(keys: Keyset, store: SubjectKeyStore) {
    super(keys, store, 'subject', () => true);
  }
}

export class TenantCipher extends OwnerCipher {
  constructor(keys: Keyset, store: SubjectKeyStore, policy: TenantKeyPolicy = () => true) {
    super(keys, store, 'tenant', policy);
  }
  async rotate(id: string) {
    await this.change(id, (k) => k.rotate());
  }
  async removeOlderKeys(id: string) {
    return this.change(id, (k) => k.onlyPrimary());
  }
  async encryptBytes(id: string, value: Uint8Array | null, context: string) {
    if (value === null) return null;
    const ad = this.context(id, context);
    return Buffer.concat([Buffer.of(2), seal(await this.load(id, true), value, ad)]);
  }
  async decryptBytes(id: string, value: Uint8Array | null, context: string) {
    if (value === null) return null;
    if (value[0] !== 2) throw new Error('Invalid tenant ciphertext');
    return open(await this.load(id), Buffer.from(value.subarray(1)), this.context(id, context));
  }
  static isTenantValue(value: string | Uint8Array | null) {
    return typeof value === 'string'
      ? value.startsWith('cripta1t:')
      : !!value && value.length > 1 && value[0] === 2;
  }
  async usesPrimaryKey(id: string, value: string | Uint8Array) {
    if (!TenantCipher.isTenantValue(value)) return false;
    const raw =
      typeof value === 'string' ? Buffer.from(value.slice(9), 'base64url') : Buffer.from(value.subarray(1));
    return raw.length >= 33 && raw[0] === 1 && readId(raw) === (await this.load(id)).primary.id;
  }
}
