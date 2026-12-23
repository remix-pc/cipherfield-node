import { createCipheriv, createDecipheriv, randomBytes, randomInt } from 'node:crypto';

// Canonical version-0 protobuf headers used by Cripta's four Tink templates.
// Each ends with the key_value field tag and byte count.
const templates = {
  AEAD: ['AesGcmKey', '1a20', 'TINK'],
  DAEAD: ['AesSivKey', '1240', 'TINK'],
  MAC: ['HmacKey', '1204080310201a20', 'RAW'],
  STREAMING: ['AesGcmHkdfStreamingKey', '1207088020102018031a20', 'RAW'],
} as const;
export type Purpose = keyof typeof templates;
const purposes = Object.keys(templates) as Purpose[];
const url = (p: Purpose) => 'type.googleapis.com/google.crypto.tink.' + templates[p][0];
const header = (p: Purpose) => Buffer.from(templates[p][1], 'hex');
const maxKeys = 1024;
type Entry = { id: number; key: Buffer };

function check(condition: unknown): asserts condition {
  if (!condition) throw new Error('Invalid or unsupported keyset');
}
function base64(value: string) {
  check(typeof value === 'string' && value.length > 0);
  const bytes = Buffer.from(value, 'base64');
  check(bytes.toString('base64') === value);
  return bytes;
}
function parse(json: string) {
  check(typeof json === 'string' && json.length <= 1048576);
  try {
    return JSON.parse(json);
  } catch {
    throw new Error('Invalid keyset JSON');
  }
}
function newEntry(p: Purpose, existing: readonly Entry[]): Entry {
  check(purposes.includes(p) && existing.length < maxKeys);
  let id: number;
  do {
    id = randomInt(1, 0x80000000);
  } while (existing.some((e) => e.id === id));
  return { id, key: randomBytes(p === 'DAEAD' ? 64 : 32) };
}
function copy(e: Entry) {
  return { id: e.id, key: Buffer.from(e.key) };
}

export interface KeysetProtector {
  encrypt(data: Buffer, aad: Buffer): Uint8Array;
  decrypt(data: Buffer, aad: Buffer): Uint8Array;
}
export class MasterKey implements KeysetProtector {
  readonly #key: Buffer;
  private constructor(key: Buffer) {
    if (key.length !== 32) throw new Error('Expected 32-byte master key');
    this.#key = Buffer.from(key);
  }
  static generateBase64() {
    return randomBytes(32).toString('base64');
  }
  static fromBase64(value: string) {
    return new MasterKey(base64(value.trim()));
  }
  encrypt(data: Buffer, aad: Buffer): Buffer {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.#key, nonce);
    cipher.setAAD(aad);
    return Buffer.concat([nonce, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  }
  decrypt(data: Buffer, aad: Buffer): Buffer {
    check(data.length >= 28);
    const cipher = createDecipheriv('aes-256-gcm', this.#key, data.subarray(0, 12));
    cipher.setAAD(aad);
    cipher.setAuthTag(data.subarray(-16));
    return Buffer.concat([cipher.update(data.subarray(12, -16)), cipher.final()]);
  }
}
function associatedData(p: Purpose) {
  check(purposes.includes(p));
  return Buffer.from('cripta-keyset:' + p.toLowerCase());
}

export class Keyset {
  readonly #keys: readonly Entry[];
  readonly #primary: number;
  readonly purpose: Purpose;
  private constructor(p: Purpose, keys: readonly Entry[], primary: number) {
    check(purposes.includes(p) && keys.length <= maxKeys);
    const seen = new Set<number>();
    for (const { id, key } of keys) {
      check(Number.isInteger(id) && id > 0 && id <= 0xffffffff && !seen.has(id));
      check(Buffer.isBuffer(key) && key.length === (p === 'DAEAD' ? 64 : 32));
      seen.add(id);
    }
    check(seen.has(primary));
    this.#primary = primary;
    this.#keys = keys.map(copy);
    this.purpose = p;
    Object.freeze(this);
  }
  static generate(p: Purpose): Keyset {
    const key = newEntry(p, []);
    return new Keyset(p, [key], key.id);
  }
  rotate(): Keyset {
    const key = newEntry(this.purpose, this.#keys);
    return new Keyset(this.purpose, [...this.#keys, key], key.id);
  }
  get entries(): readonly Entry[] {
    return this.#keys.map(copy);
  }
  get primary(): Entry {
    return this.get(this.#primary);
  }
  onlyPrimary(): Keyset {
    return new Keyset(this.purpose, [this.primary], this.#primary);
  }
  get(id: number): Entry {
    const entry = this.#keys.find((e) => e.id === id);
    if (!entry) throw new Error('Unknown key ID');
    return copy(entry);
  }
  static fromJSON(json: string): Keyset {
    const obj = parse(json);
    check(Array.isArray(obj?.key) && obj.key.length > 0 && obj.key.length <= maxKeys);
    const p = purposes.find((t) => url(t) === obj.key[0]?.keyData?.typeUrl);
    check(p);
    const prefix = header(p);
    const keys = [];
    for (const item of obj.key) {
      check(item?.status === 'ENABLED' && item.outputPrefixType === templates[p][2]);
      check(item.keyData?.typeUrl === url(p) && item.keyData.keyMaterialType === 'SYMMETRIC');
      const value = base64(item.keyData.value);
      check(value.subarray(0, prefix.length).equals(prefix));
      keys.push({ id: item.keyId, key: value.subarray(prefix.length) });
    }
    return new Keyset(p, keys, obj.primaryKeyId);
  }
  #info() {
    return {
      primaryKeyId: this.#primary,
      keyInfo: this.#keys.map((e) => ({
        typeUrl: url(this.purpose),
        keyId: e.id,
        status: 'ENABLED',
        outputPrefixType: templates[this.purpose][2],
      })),
    };
  }
  toCleartextJSON(): string {
    const { primaryKeyId, keyInfo } = this.#info();
    return JSON.stringify({
      primaryKeyId,
      key: keyInfo.map(({ typeUrl, ...info }, i) => ({
        ...info,
        keyData: {
          typeUrl,
          keyMaterialType: 'SYMMETRIC',
          value: Buffer.concat([header(this.purpose), this.#keys[i].key]).toString('base64'),
        },
      })),
    });
  }
  toEncryptedJSON(master: KeysetProtector): string {
    const raw = encodeKeyset(this);
    try {
      const encrypted = master.encrypt(raw, associatedData(this.purpose));
      return JSON.stringify({
        encryptedKeyset: Buffer.from(encrypted).toString('base64'),
        keysetInfo: this.#info(),
      });
    } finally {
      raw.fill(0);
    }
  }
  static fromEncryptedJSON(json: string, purpose: Purpose, master: KeysetProtector): Keyset {
    const raw = master.decrypt(base64(parse(json)?.encryptedKeyset), associatedData(purpose));
    try {
      const keys = decodeKeyset(raw);
      check(keys.purpose === purpose);
      return keys;
    } finally {
      raw.fill(0);
    }
  }
}

// Only the canonical Tink Keyset, Key and KeyData field order is supported.
function uint(n: number) {
  const bytes = [];
  while (n >= 128) {
    bytes.push((n & 127) | 128);
    n >>>= 7;
  }
  return Buffer.from([...bytes, n]);
}
function field(tag: number, data: Buffer) {
  return Buffer.concat([Buffer.from([tag]), uint(data.length), data]);
}
export function encodeKeyset(keys: Keyset): Buffer {
  const p = keys.purpose;
  const fields = keys.entries.map(({ id, key }) => {
    const data = Buffer.concat([
      field(10, Buffer.from(url(p))),
      field(18, Buffer.concat([header(p), key])),
      Buffer.from([24, 1]),
    ]);
    return field(
      18,
      Buffer.concat([
        field(10, data),
        Buffer.from([16, 1, 24]),
        uint(id),
        Buffer.from([32, templates[p][2] === 'RAW' ? 3 : 1]),
      ]),
    );
  });
  return Buffer.concat([Buffer.from([8]), uint(keys.primary.id), ...fields]);
}
class Reader {
  pos = 0;
  data: Buffer;
  constructor(data: Buffer) {
    this.data = data;
  }
  get done() {
    return this.pos === this.data.length;
  }
  number(tag: number) {
    check(this.data[this.pos++] === tag);
    let n = 0;
    for (let shift = 0; shift <= 28; shift += 7) {
      const b = this.data[this.pos++];
      check(b !== undefined && (shift < 28 || b < 16));
      n += (b & 127) * 2 ** shift;
      if (b < 128) {
        check(!shift || b !== 0);
        return n;
      }
    }
    throw new Error('Invalid keyset integer');
  }
  bytes(tag: number) {
    const length = this.number(tag);
    const start = this.pos;
    this.pos += length;
    check(this.pos <= this.data.length);
    return this.data.subarray(start, this.pos);
  }
}
export function decodeKeyset(data: Uint8Array): Keyset {
  check(data.length <= 524288);
  const reader = new Reader(Buffer.from(data.buffer, data.byteOffset, data.byteLength));
  const primaryKeyId = reader.number(8);
  const key = [];
  while (!reader.done) {
    check(key.length < maxKeys);
    const entry = new Reader(reader.bytes(18));
    const material = new Reader(entry.bytes(10));
    const typeUrl = material.bytes(10).toString();
    const value = material.bytes(18).toString('base64');
    check(material.number(24) === 1 && material.done && entry.number(16) === 1);
    const keyId = entry.number(24);
    const prefix = entry.number(32);
    check((prefix === 1 || prefix === 3) && entry.done);
    key.push({
      keyId,
      status: 'ENABLED',
      outputPrefixType: prefix === 1 ? 'TINK' : 'RAW',
      keyData: { typeUrl, value, keyMaterialType: 'SYMMETRIC' },
    });
  }
  return Keyset.fromJSON(JSON.stringify({ primaryKeyId, key }));
}

export interface KeysetProvider {
  keyset(purpose: Purpose): Keyset;
}
export class StaticKeyProvider implements KeysetProvider {
  readonly #sets = new Map<Purpose, Keyset>();
  constructor(sets: Partial<Record<Purpose, Keyset>>) {
    for (const p of purposes) {
      const set = sets[p];
      if (set) {
        check(set.purpose === p);
        this.#sets.set(p, set);
      }
    }
  }
  has(p: Purpose) {
    return this.#sets.has(p);
  }
  keyset(p: Purpose) {
    const keys = this.#sets.get(p);
    if (!keys) throw new Error('Missing keyset');
    return keys;
  }
}
export class EnvKeyProvider {
  static from(
    env: Record<string, string | undefined> = process.env,
    protector?: KeysetProtector,
  ): StaticKeyProvider {
    if (env.CRIPTA_KMS_URI?.trim() && !protector) throw new Error('KMS requires a keyset protector');
    const master =
      protector ?? (env.CRIPTA_MASTER_KEY ? MasterKey.fromBase64(env.CRIPTA_MASTER_KEY) : undefined);
    const sets: Partial<Record<Purpose, Keyset>> = {};
    for (const p of purposes) {
      const json = env['CRIPTA_' + p + '_KEYSET'];
      if (!json?.trim()) continue;
      if (master) sets[p] = Keyset.fromEncryptedJSON(json, p, master);
      else {
        if (env.CRIPTA_ALLOW_CLEARTEXT_KEYSET?.toLowerCase() !== 'true')
          throw new Error('Master key required');
        sets[p] = Keyset.fromJSON(json);
      }
    }
    return new StaticKeyProvider(sets);
  }
}
