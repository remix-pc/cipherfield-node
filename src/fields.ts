import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import { inspect } from 'node:util';
import { aessiv } from '@noble/ciphers/aes.js';
import type { Keyset } from './keys';

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function text(value: string): string {
  if (typeof value !== 'string' || /[\ud800-\udfff]/u.test(value)) throw new Error('Invalid Unicode text');
  return value;
}

// Java String.strip uses Character.isWhitespace, which excludes non-breaking spaces.
const whitespace = /[\u0009-\u000d\u001c-\u0020\u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]/;
function strip(value: string): string {
  let start = 0,
    end = value.length;
  while (start < end && whitespace.test(value[start])) start++;
  while (end > start && whitespace.test(value[end - 1])) end--;
  return value.slice(start, end);
}

function aad(domain: string, context: string): Buffer {
  if (!strip(text(context))) throw new Error('Context must not be blank');
  if (!domain && /^[^|]*\|\d+:/.test(context)) throw new Error('Reserved field context');
  // Java String.length and JS string.length both count UTF-16 code units.
  return Buffer.from('cripta1|' + (domain ? domain + '|' + context.length + ':' : '') + context);
}

function decode(value: string): Buffer {
  const raw = Buffer.from(value, 'base64url');
  if (raw.toString('base64url') !== value) throw new Error('Invalid Base64url');
  return raw;
}

function requireKeys(keys: Keyset, purpose: string): Keyset {
  if (keys?.purpose !== purpose) throw new Error('Expected ' + purpose + ' keyset');
  return keys;
}

function prefix(id: number): Buffer {
  const out = Buffer.alloc(5);
  out[0] = 1;
  out.writeUInt32BE(id, 1);
  return out;
}

function keyId(raw: Buffer): number {
  if (raw[0] !== 1 || raw.length < 5) throw new Error('Invalid Tink prefix');
  return raw.readUInt32BE(1);
}

function seal(keys: Keyset, plain: Uint8Array, context: string): Buffer {
  const { id, key } = keys.primary;
  if (keys.purpose === 'DAEAD') {
    const encrypted = aessiv(key, aad('det', context)).encrypt(plain);
    return Buffer.concat([prefix(id), encrypted]);
  }
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad('', context));
  return Buffer.concat([prefix(id), nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}

function open(keys: Keyset, raw: Buffer, context: string): Buffer {
  try {
    const { key } = keys.get(keyId(raw));
    if (keys.purpose === 'DAEAD') {
      return Buffer.from(aessiv(key, aad('det', context)).decrypt(raw.subarray(5)));
    }
    if (raw.length < 33) throw new Error();
    const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(5, 17));
    decipher.setAAD(aad('', context));
    decipher.setAuthTag(raw.subarray(-16));
    return Buffer.concat([decipher.update(raw.subarray(17, -16)), decipher.final()]);
  } catch {
    throw new Error('Decryption failed');
  }
}

abstract class TextCipher {
  readonly #keys: Keyset;
  readonly #prefix: string;
  protected constructor(keys: Keyset, prefix: string) {
    this.#keys = keys;
    this.#prefix = prefix;
  }

  encrypt(value: string, context: string): string;
  encrypt(value: string | null, context: string): string | null;
  encrypt(value: string | null, context: string): string | null {
    if (value === null) return null;
    const plain = Buffer.from(text(value));
    try {
      return this.#prefix + seal(this.#keys, plain, context).toString('base64url');
    } finally {
      plain.fill(0);
    }
  }

  decrypt(value: string, context: string): string;
  decrypt(value: string | null, context: string): string | null;
  decrypt(value: string | null, context: string): string | null {
    if (value === null) return null;
    if (!value.startsWith(this.#prefix)) throw new Error('Invalid field format');
    const plain = open(this.#keys, decode(value.slice(this.#prefix.length)), context);
    try {
      return utf8.decode(plain);
    } finally {
      plain.fill(0);
    }
  }

  /** Metadata hint for rotation. Call decrypt to authenticate the value. */
  usesPrimaryKey(value: string | null): boolean {
    try {
      return (
        !!value &&
        value.startsWith(this.#prefix) &&
        keyId(decode(value.slice(this.#prefix.length))) === this.#keys.primary.id
      );
    } catch {
      return false;
    }
  }
}

export class FieldCipher extends TextCipher {
  static readonly TEXT_PREFIX = 'cripta1:';
  readonly #keys: Keyset;
  constructor(keys: Keyset) {
    super(requireKeys(keys, 'AEAD'), FieldCipher.TEXT_PREFIX);
    this.#keys = keys;
  }

  static isEncrypted(value: string | null): boolean {
    return typeof value === 'string' && value.startsWith(FieldCipher.TEXT_PREFIX);
  }

  encryptBytes(value: Uint8Array, context: string): Buffer;
  encryptBytes(value: Uint8Array | null, context: string): Buffer | null;
  encryptBytes(value: Uint8Array | null, context: string): Buffer | null {
    if (value === null) return null;
    return Buffer.concat([Buffer.from([1]), seal(this.#keys, value, context)]);
  }

  decryptBytes(value: Uint8Array, context: string): Buffer;
  decryptBytes(value: Uint8Array | null, context: string): Buffer | null;
  decryptBytes(value: Uint8Array | null, context: string): Buffer | null {
    if (value === null) return null;
    if (value[0] !== 1) throw new Error('Invalid binary version');
    return open(this.#keys, Buffer.from(value.subarray(1)), context);
  }

  override usesPrimaryKey(value: string | Uint8Array | null): boolean {
    if (!(value instanceof Uint8Array)) return super.usesPrimaryKey(value);
    return (
      value.length >= 6 &&
      value[0] === 1 &&
      value[1] === 1 &&
      Buffer.from(value.subarray(2, 6)).readUInt32BE() === this.#keys.primary.id
    );
  }
}

export class DeterministicCipher extends TextCipher {
  static readonly TEXT_PREFIX = 'cripta1d:';
  constructor(keys: Keyset) {
    super(requireKeys(keys, 'DAEAD'), DeterministicCipher.TEXT_PREFIX);
  }

  static isEncrypted(value: string | null): boolean {
    return typeof value === 'string' && value.startsWith(DeterministicCipher.TEXT_PREFIX);
  }
}

export const Normalize = {
  NONE: 'NONE',
  TRIM: 'TRIM',
  LOWER_TRIM: 'LOWER_TRIM',
  DIGITS_ONLY: 'DIGITS_ONLY',
  FOLD: 'FOLD',
} as const;
export type Normalize = keyof typeof Normalize;
export const SearchKind = { PREFIX: 'PREFIX', WORDS: 'WORDS', WORD_PREFIXES: 'WORD_PREFIXES' } as const;
export type SearchKind = keyof typeof SearchKind;

export function normalize(value: string, mode: Normalize): string;
export function normalize(value: string | null, mode: Normalize): string | null;
export function normalize(value: string | null, mode: Normalize): string | null {
  if (value === null) return null;
  text(value);
  switch (mode) {
    case 'NONE':
      return value;
    case 'TRIM':
      return strip(value);
    case 'LOWER_TRIM':
      return strip(value).normalize('NFC').toLowerCase();
    case 'DIGITS_ONLY':
      return value.replace(/\D/g, '');
    case 'FOLD':
      return strip(
        value
          .normalize('NFD')
          .replace(/\p{M}+/gu, '')
          .toLowerCase(),
      ).replace(/[\t-\r ]+/g, ' ');
    default:
      throw new Error('Invalid normalization');
  }
}

function domainInput(domain: string, context: string, value: string): Buffer {
  return Buffer.concat([aad(domain, context), Buffer.from([0]), Buffer.from(value)]);
}

function mac(key: Buffer, input: Buffer): Buffer {
  return createHmac('sha256', key).update(input).digest();
}

function verifies(keys: Keyset, tag: Buffer, input: Buffer): boolean {
  if (tag.length !== 32) return false;
  return keys.entries.some(({ key }) => timingSafeEqual(tag, mac(key, input)));
}

function searchParts(value: string, kind: SearchKind, min: number, max: number, bytes: number): string[] {
  if (
    ![min, max, bytes].every(Number.isInteger) ||
    min < 1 ||
    max < min ||
    max > 64 ||
    bytes < 4 ||
    bytes > 16
  )
    throw new Error('Invalid search parameters');
  if (kind === 'PREFIX') return value.length ? [value] : [];
  if (kind !== 'WORDS' && kind !== 'WORD_PREFIXES') throw new Error('Invalid search kind');
  return [...new Set(value.match(/[\p{L}\p{N}]+/gu))];
}

export class BlindIndexer {
  static readonly DEFAULT_BYTES = 16;
  readonly #keys: Keyset;
  constructor(keys: Keyset) {
    this.#keys = requireKeys(keys, 'MAC');
  }

  index(name: string, value: string, mode: Normalize, bytes?: number): string;
  index(name: string, value: string | null, mode: Normalize, bytes?: number): string | null;
  index(name: string, value: string | null, mode: Normalize, bytes = 16): string | null {
    if (value === null) return null;
    if (!Number.isInteger(bytes) || bytes < 8 || bytes > 32) throw new Error('Invalid index size');
    const input = domainInput('bidx', name, normalize(value, mode));
    try {
      return mac(this.#keys.primary.key, input).subarray(0, bytes).toString('base64url');
    } finally {
      input.fill(0);
    }
  }

  #token(name: string, value: string, bytes: number): string {
    return mac(this.#keys.primary.key, domainInput('sidx', name, value))
      .subarray(0, bytes)
      .toString('hex');
  }

  searchTokens(
    name: string,
    value: string,
    kind: SearchKind,
    mode: Normalize,
    min: number,
    max: number,
    bytes: number,
  ): string;
  searchTokens(
    name: string,
    value: string | null,
    kind: SearchKind,
    mode: Normalize,
    min: number,
    max: number,
    bytes: number,
  ): string | null;
  searchTokens(
    name: string,
    value: string | null,
    kind: SearchKind,
    mode: Normalize,
    min: number,
    max: number,
    bytes: number,
  ): string | null {
    if (value === null) return null;
    const tokens = new Set<string>();
    for (const part of searchParts(normalize(value, mode), kind, min, max, bytes)) {
      const chars = Array.from(part);
      if (kind === 'WORDS' || chars.length < min) {
        tokens.add(this.#token(name, part, bytes));
      } else {
        for (let n = min; n <= Math.min(chars.length, max); n++) {
          tokens.add(this.#token(name, chars.slice(0, n).join(''), bytes));
        }
      }
    }
    return tokens.size ? ' ' + [...tokens].sort().join(' ') + ' ' : ' ';
  }

  searchTerms(
    name: string,
    query: string,
    kind: SearchKind,
    mode: Normalize,
    min: number,
    max: number,
    bytes: number,
  ): string[] {
    const parts = searchParts(normalize(query, mode), kind, min, max, bytes);
    if (!parts.length) throw new Error('Empty search');
    const terms = new Set<string>();
    for (const part of parts) {
      const chars = Array.from(part);
      if (kind !== 'WORDS' && chars.length < min) throw new Error('Search term too short');
      terms.add(this.#token(name, kind === 'WORDS' ? part : chars.slice(0, max).join(''), bytes));
    }
    return [...terms];
  }
}

export type RowId = string | number | bigint | { kind: 'uuid' | 'other'; value: string };
type RowValues = readonly (Uint8Array | null)[];

function idParts(id: RowId): [string, string] {
  if (typeof id === 'string') return ['s', text(id)];
  if (typeof id === 'bigint' || Number.isSafeInteger(id)) return ['i', String(id)];
  if (id && typeof id === 'object') {
    if (id.kind === 'other') return ['o', text(id.value)];
    if (id.kind === 'uuid' && /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(text(id.value))) {
      return ['u', id.value.toLowerCase()];
    }
  }
  throw new Error('Invalid row ID. Use bigint for large integer IDs');
}

function rowInput(entity: string, id: RowId, values: RowValues, legacy = false): Buffer {
  const [kind, value] = idParts(id);
  const chunks: Uint8Array[] = [aad(legacy ? 'row' : 'row2', entity)];
  for (const field of [Buffer.from(legacy ? value : kind + ':' + value), ...values]) {
    if (field !== null && !(field instanceof Uint8Array)) throw new Error('Invalid row field');
    const size = Buffer.alloc(4);
    size.writeInt32BE(field === null ? -1 : field.length);
    chunks.push(size);
    if (field !== null) chunks.push(field);
  }
  return Buffer.concat(chunks);
}

export class RowTagger {
  readonly #keys: Keyset;
  constructor(keys: Keyset) {
    this.#keys = requireKeys(keys, 'MAC');
  }

  tag(entity: string, id: RowId, values: RowValues): string {
    return mac(this.#keys.primary.key, rowInput(entity, id, values)).toString('base64url');
  }

  verify(tag: string | null, entity: string, id: RowId, values: RowValues): boolean {
    if (!tag || tag.length !== 43) return false;
    let bytes: Buffer;
    try {
      bytes = decode(tag);
    } catch {
      return false;
    }
    return (
      verifies(this.#keys, bytes, rowInput(entity, id, values)) ||
      verifies(this.#keys, bytes, rowInput(entity, id, values, true))
    );
  }
}

export class TokenService {
  readonly #keys?: Keyset;
  constructor(keys?: Keyset) {
    if (keys) this.#keys = requireKeys(keys, 'MAC');
  }

  randomToken(bytes: number): string {
    if (!Number.isInteger(bytes) || bytes < 16) throw new Error('Tokens need at least 16 bytes');
    return randomBytes(bytes).toString('base64url');
  }

  hash(token: string): string {
    return createHash('sha256').update(text(token)).digest('base64url');
  }

  matches(token: string | null, storedHash: string | null): boolean {
    if (token === null || !storedHash || !/^[\w-]{43}$/.test(storedHash)) return false;
    return timingSafeEqual(Buffer.from(this.hash(token)), Buffer.from(storedHash));
  }

  newApiKey(prefix: string): { token: string; hash: string } {
    if (!/^[a-z][a-z0-9]{1,15}$/.test(text(prefix))) throw new Error('Invalid API key prefix');
    const token = prefix + '_' + this.randomToken(32);
    const hash = this.hash(token);
    const result = { token, hash };
    Object.defineProperty(result, inspect.custom, { value: () => 'ApiKey[hash=' + hash + ']' });
    return result;
  }

  sign(payload: string, expiresAt: Date, context: string): string {
    if (!this.#keys) throw new Error('Signing needs a MAC keyset');
    if (!(expiresAt instanceof Date) || !Number.isFinite(expiresAt.getTime()))
      throw new Error('Invalid expiry');
    const body =
      Buffer.from(text(payload)).toString('base64url') + '.' + Math.floor(expiresAt.getTime() / 1000);
    return body + '.' + mac(this.#keys.primary.key, domainInput('sign', context, body)).toString('base64url');
  }

  verify(signed: string, context: string): string {
    if (!this.#keys) throw new Error('Verification needs a MAC keyset');
    const parts = text(signed).split('.', 4);
    const [payload, seconds, signature] = parts;
    if (parts.length !== 3 || !/^-?\d+$/.test(seconds) || signature.length !== 43)
      throw new Error('Malformed signed value');
    const input = domainInput('sign', context, payload + '.' + seconds);
    if (!verifies(this.#keys, decode(signature), input)) throw new Error('Invalid signature');
    if (!Number.isSafeInteger(Number(seconds)) || Number(seconds) <= Date.now() / 1000)
      throw new Error('Signed value expired');
    return utf8.decode(decode(payload));
  }
}
