"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  BlindIndexer: () => BlindIndexer,
  ColumnMigrator: () => ColumnMigrator,
  CriptaTenant: () => CriptaTenant,
  DeterministicCipher: () => DeterministicCipher,
  EnvKeyProvider: () => EnvKeyProvider,
  FieldCipher: () => FieldCipher,
  JsonCipher: () => JsonCipher,
  Keyset: () => Keyset,
  Masker: () => Masker,
  MasterKey: () => MasterKey,
  MemoryKeyStore: () => MemoryKeyStore,
  Normalize: () => Normalize,
  PasswordHasher: () => PasswordHasher,
  RowTagger: () => RowTagger,
  SearchKind: () => SearchKind,
  StaticKeyProvider: () => StaticKeyProvider,
  StreamCipher: () => StreamCipher,
  SubjectCipher: () => SubjectCipher,
  TenantCipher: () => TenantCipher,
  TokenService: () => TokenService,
  decodeKeyset: () => decodeKeyset,
  encodeKeyset: () => encodeKeyset,
  normalize: () => normalize,
  observe: () => observe
});
module.exports = __toCommonJS(index_exports);

// src/keys.ts
var import_node_crypto = require("crypto");
var templates = {
  AEAD: ["AesGcmKey", "1a20", "TINK"],
  DAEAD: ["AesSivKey", "1240", "TINK"],
  MAC: ["HmacKey", "1204080310201a20", "RAW"],
  STREAMING: ["AesGcmHkdfStreamingKey", "1207088020102018031a20", "RAW"]
};
var purposes = Object.keys(templates);
var url = (p) => "type.googleapis.com/google.crypto.tink." + templates[p][0];
var header = (p) => Buffer.from(templates[p][1], "hex");
var maxKeys = 1024;
function check(condition) {
  if (!condition) throw new Error("Invalid or unsupported keyset");
}
function base64(value) {
  check(typeof value === "string" && value.length > 0);
  const bytes = Buffer.from(value, "base64");
  check(bytes.toString("base64") === value);
  return bytes;
}
function parse(json) {
  check(typeof json === "string" && json.length <= 1048576);
  try {
    return JSON.parse(json);
  } catch {
    throw new Error("Invalid keyset JSON");
  }
}
function newEntry(p, existing) {
  check(purposes.includes(p) && existing.length < maxKeys);
  let id;
  do {
    id = (0, import_node_crypto.randomInt)(1, 2147483648);
  } while (existing.some((e) => e.id === id));
  return { id, key: (0, import_node_crypto.randomBytes)(p === "DAEAD" ? 64 : 32) };
}
function copy(e) {
  return { id: e.id, key: Buffer.from(e.key) };
}
var MasterKey = class _MasterKey {
  #key;
  constructor(key) {
    if (key.length !== 32) throw new Error("Expected 32-byte master key");
    this.#key = Buffer.from(key);
  }
  static generateBase64() {
    return (0, import_node_crypto.randomBytes)(32).toString("base64");
  }
  static fromBase64(value) {
    return new _MasterKey(base64(value.trim()));
  }
  encrypt(data, aad3) {
    const nonce2 = (0, import_node_crypto.randomBytes)(12);
    const cipher = (0, import_node_crypto.createCipheriv)("aes-256-gcm", this.#key, nonce2);
    cipher.setAAD(aad3);
    return Buffer.concat([nonce2, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  }
  decrypt(data, aad3) {
    check(data.length >= 28);
    const cipher = (0, import_node_crypto.createDecipheriv)("aes-256-gcm", this.#key, data.subarray(0, 12));
    cipher.setAAD(aad3);
    cipher.setAuthTag(data.subarray(-16));
    return Buffer.concat([cipher.update(data.subarray(12, -16)), cipher.final()]);
  }
};
function associatedData(p) {
  check(purposes.includes(p));
  return Buffer.from("cripta-keyset:" + p.toLowerCase());
}
var Keyset = class _Keyset {
  #keys;
  #primary;
  purpose;
  constructor(p, keys, primary) {
    check(purposes.includes(p) && keys.length <= maxKeys);
    const seen = /* @__PURE__ */ new Set();
    for (const { id, key } of keys) {
      check(Number.isInteger(id) && id > 0 && id <= 4294967295 && !seen.has(id));
      check(Buffer.isBuffer(key) && key.length === (p === "DAEAD" ? 64 : 32));
      seen.add(id);
    }
    check(seen.has(primary));
    this.#primary = primary;
    this.#keys = keys.map(copy);
    this.purpose = p;
    Object.freeze(this);
  }
  static generate(p) {
    const key = newEntry(p, []);
    return new _Keyset(p, [key], key.id);
  }
  rotate() {
    const key = newEntry(this.purpose, this.#keys);
    return new _Keyset(this.purpose, [...this.#keys, key], key.id);
  }
  get entries() {
    return this.#keys.map(copy);
  }
  get primary() {
    return this.get(this.#primary);
  }
  onlyPrimary() {
    return new _Keyset(this.purpose, [this.primary], this.#primary);
  }
  get(id) {
    const entry = this.#keys.find((e) => e.id === id);
    if (!entry) throw new Error("Unknown key ID");
    return copy(entry);
  }
  static fromJSON(json) {
    const obj = parse(json);
    check(Array.isArray(obj?.key) && obj.key.length > 0 && obj.key.length <= maxKeys);
    const p = purposes.find((t) => url(t) === obj.key[0]?.keyData?.typeUrl);
    check(p);
    const prefix2 = header(p);
    const keys = [];
    for (const item of obj.key) {
      check(item?.status === "ENABLED" && item.outputPrefixType === templates[p][2]);
      check(item.keyData?.typeUrl === url(p) && item.keyData.keyMaterialType === "SYMMETRIC");
      const value = base64(item.keyData.value);
      check(value.subarray(0, prefix2.length).equals(prefix2));
      keys.push({ id: item.keyId, key: value.subarray(prefix2.length) });
    }
    return new _Keyset(p, keys, obj.primaryKeyId);
  }
  #info() {
    return {
      primaryKeyId: this.#primary,
      keyInfo: this.#keys.map((e) => ({
        typeUrl: url(this.purpose),
        keyId: e.id,
        status: "ENABLED",
        outputPrefixType: templates[this.purpose][2]
      }))
    };
  }
  toCleartextJSON() {
    const { primaryKeyId, keyInfo } = this.#info();
    return JSON.stringify({
      primaryKeyId,
      key: keyInfo.map(({ typeUrl, ...info }, i) => ({
        ...info,
        keyData: {
          typeUrl,
          keyMaterialType: "SYMMETRIC",
          value: Buffer.concat([header(this.purpose), this.#keys[i].key]).toString("base64")
        }
      }))
    });
  }
  toEncryptedJSON(master) {
    const raw = encodeKeyset(this);
    try {
      const encrypted2 = master.encrypt(raw, associatedData(this.purpose));
      return JSON.stringify({
        encryptedKeyset: Buffer.from(encrypted2).toString("base64"),
        keysetInfo: this.#info()
      });
    } finally {
      raw.fill(0);
    }
  }
  static fromEncryptedJSON(json, purpose, master) {
    const raw = master.decrypt(base64(parse(json)?.encryptedKeyset), associatedData(purpose));
    try {
      const keys = decodeKeyset(raw);
      check(keys.purpose === purpose);
      return keys;
    } finally {
      raw.fill(0);
    }
  }
};
function uint(n) {
  const bytes = [];
  while (n >= 128) {
    bytes.push(n & 127 | 128);
    n >>>= 7;
  }
  return Buffer.from([...bytes, n]);
}
function field(tag, data) {
  return Buffer.concat([Buffer.from([tag]), uint(data.length), data]);
}
function encodeKeyset(keys) {
  const p = keys.purpose;
  const fields2 = keys.entries.map(({ id, key }) => {
    const data = Buffer.concat([
      field(10, Buffer.from(url(p))),
      field(18, Buffer.concat([header(p), key])),
      Buffer.from([24, 1])
    ]);
    return field(
      18,
      Buffer.concat([
        field(10, data),
        Buffer.from([16, 1, 24]),
        uint(id),
        Buffer.from([32, templates[p][2] === "RAW" ? 3 : 1])
      ])
    );
  });
  return Buffer.concat([Buffer.from([8]), uint(keys.primary.id), ...fields2]);
}
var Reader = class {
  pos = 0;
  data;
  constructor(data) {
    this.data = data;
  }
  get done() {
    return this.pos === this.data.length;
  }
  number(tag) {
    check(this.data[this.pos++] === tag);
    let n = 0;
    for (let shift = 0; shift <= 28; shift += 7) {
      const b = this.data[this.pos++];
      check(b !== void 0 && (shift < 28 || b < 16));
      n += (b & 127) * 2 ** shift;
      if (b < 128) {
        check(!shift || b !== 0);
        return n;
      }
    }
    throw new Error("Invalid keyset integer");
  }
  bytes(tag) {
    const length = this.number(tag);
    const start = this.pos;
    this.pos += length;
    check(this.pos <= this.data.length);
    return this.data.subarray(start, this.pos);
  }
};
function decodeKeyset(data) {
  check(data.length <= 524288);
  const reader = new Reader(Buffer.from(data.buffer, data.byteOffset, data.byteLength));
  const primaryKeyId = reader.number(8);
  const key = [];
  while (!reader.done) {
    check(key.length < maxKeys);
    const entry = new Reader(reader.bytes(18));
    const material = new Reader(entry.bytes(10));
    const typeUrl = material.bytes(10).toString();
    const value = material.bytes(18).toString("base64");
    check(material.number(24) === 1 && material.done && entry.number(16) === 1);
    const keyId2 = entry.number(24);
    const prefix2 = entry.number(32);
    check((prefix2 === 1 || prefix2 === 3) && entry.done);
    key.push({
      keyId: keyId2,
      status: "ENABLED",
      outputPrefixType: prefix2 === 1 ? "TINK" : "RAW",
      keyData: { typeUrl, value, keyMaterialType: "SYMMETRIC" }
    });
  }
  return Keyset.fromJSON(JSON.stringify({ primaryKeyId, key }));
}
var StaticKeyProvider = class {
  #sets = /* @__PURE__ */ new Map();
  constructor(sets) {
    for (const p of purposes) {
      const set = sets[p];
      if (set) {
        check(set.purpose === p);
        this.#sets.set(p, set);
      }
    }
  }
  has(p) {
    return this.#sets.has(p);
  }
  keyset(p) {
    const keys = this.#sets.get(p);
    if (!keys) throw new Error("Missing keyset");
    return keys;
  }
};
var EnvKeyProvider = class {
  static from(env = process.env, protector) {
    if (env.CRIPTA_KMS_URI?.trim() && !protector) throw new Error("KMS requires a keyset protector");
    const master = protector ?? (env.CRIPTA_MASTER_KEY ? MasterKey.fromBase64(env.CRIPTA_MASTER_KEY) : void 0);
    const sets = {};
    for (const p of purposes) {
      const json = env["CRIPTA_" + p + "_KEYSET"];
      if (!json?.trim()) continue;
      if (master) sets[p] = Keyset.fromEncryptedJSON(json, p, master);
      else {
        if (env.CRIPTA_ALLOW_CLEARTEXT_KEYSET?.toLowerCase() !== "true")
          throw new Error("Master key required");
        sets[p] = Keyset.fromJSON(json);
      }
    }
    return new StaticKeyProvider(sets);
  }
};

// src/password.ts
var import_node_crypto2 = require("crypto");
var defaults = { memoryKiB: 19456, iterations: 2, parallelism: 1, hashLength: 32 };
var limits = { memoryKiB: 262144, iterations: 10, parallelism: 8, hashLength: 96 };
var fields = Object.keys(defaults);
var b64 = (value) => value.toString("base64").replace(/=+$/, "");
function parsePHC(value) {
  if (typeof value !== "string" || value.length > 512) return;
  const m = /^\$argon2id\$v=19\$m=([1-9]\d{0,9}),t=([1-9]\d{0,9}),p=([1-9]\d{0,9})\$([a-zA-Z0-9+/]+)\$([a-zA-Z0-9+/]+)$/.exec(
    value
  );
  if (!m) return;
  const salt = Buffer.from(m[4], "base64");
  const tag = Buffer.from(m[5], "base64");
  const params = { memoryKiB: +m[1], iterations: +m[2], parallelism: +m[3], hashLength: tag.length };
  if (salt.length < 8 || tag.length < 4 || b64(salt) !== m[4] || b64(tag) !== m[5] || params.memoryKiB < 8 * params.parallelism || fields.some((k) => params[k] > limits[k]))
    return;
  return { salt, tag, params };
}
var PasswordHasher = class {
  #params;
  #secret;
  constructor(params = defaults, pepper = "") {
    const copy2 = { ...params };
    if (fields.some((k) => !Number.isInteger(copy2[k]) || copy2[k] < defaults[k] || copy2[k] > limits[k])) {
      throw new Error("Invalid Argon2id parameters");
    }
    if (typeof pepper !== "string" || Buffer.from(pepper).toString() !== pepper)
      throw new Error("Invalid pepper");
    this.#params = copy2;
    this.#secret = Buffer.from(pepper);
  }
  #derive(password, nonce2, params) {
    if (typeof password !== "string" || !password) throw new Error("Password must not be empty");
    const message = Buffer.from(password);
    if (message.toString() !== password) throw new Error("Invalid password encoding");
    return new Promise((resolve, reject) => {
      (0, import_node_crypto2.argon2)(
        "argon2id",
        {
          message,
          nonce: nonce2,
          secret: this.#secret,
          memory: params.memoryKiB,
          passes: params.iterations,
          parallelism: params.parallelism,
          tagLength: params.hashLength
        },
        (error, tag) => error ? reject(error) : resolve(tag)
      );
    }).finally(() => message.fill(0));
  }
  async hash(password) {
    const salt = (0, import_node_crypto2.randomBytes)(16);
    const tag = await this.#derive(password, salt, this.#params);
    const { memoryKiB, iterations, parallelism } = this.#params;
    return "$argon2id$v=19$m=" + memoryKiB + ",t=" + iterations + ",p=" + parallelism + "$" + b64(salt) + "$" + b64(tag);
  }
  async verify(password, stored) {
    const parsed = parsePHC(stored);
    if (!parsed) return false;
    try {
      const actual = await this.#derive(password, parsed.salt, parsed.params);
      return (0, import_node_crypto2.timingSafeEqual)(actual, parsed.tag);
    } catch {
      return false;
    }
  }
  needsRehash(stored) {
    const parsed = parsePHC(stored);
    return !parsed || fields.some((k) => parsed.params[k] < this.#params[k]);
  }
};

// src/fields.ts
var import_node_crypto3 = require("crypto");
var import_node_util = require("util");
var import_aes = require("@noble/ciphers/aes.js");
var utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
function text(value) {
  if (typeof value !== "string" || /[\ud800-\udfff]/u.test(value)) throw new Error("Invalid Unicode text");
  return value;
}
var whitespace = /[\u0009-\u000d\u001c-\u0020\u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]/;
function strip(value) {
  let start = 0, end = value.length;
  while (start < end && whitespace.test(value[start])) start++;
  while (end > start && whitespace.test(value[end - 1])) end--;
  return value.slice(start, end);
}
function aad(domain, context) {
  if (!strip(text(context))) throw new Error("Context must not be blank");
  if (!domain && /^[^|]*\|\d+:/.test(context)) throw new Error("Reserved field context");
  return Buffer.from("cripta1|" + (domain ? domain + "|" + context.length + ":" : "") + context);
}
function decode(value) {
  const raw = Buffer.from(value, "base64url");
  if (raw.toString("base64url") !== value) throw new Error("Invalid Base64url");
  return raw;
}
function requireKeys(keys, purpose) {
  if (keys?.purpose !== purpose) throw new Error("Expected " + purpose + " keyset");
  return keys;
}
function prefix(id) {
  const out = Buffer.alloc(5);
  out[0] = 1;
  out.writeUInt32BE(id, 1);
  return out;
}
function keyId(raw) {
  if (raw[0] !== 1 || raw.length < 5) throw new Error("Invalid Tink prefix");
  return raw.readUInt32BE(1);
}
function seal(keys, plain, context) {
  const { id, key } = keys.primary;
  if (keys.purpose === "DAEAD") {
    const encrypted2 = (0, import_aes.aessiv)(key, aad("det", context)).encrypt(plain);
    return Buffer.concat([prefix(id), encrypted2]);
  }
  const nonce2 = (0, import_node_crypto3.randomBytes)(12);
  const cipher = (0, import_node_crypto3.createCipheriv)("aes-256-gcm", key, nonce2);
  cipher.setAAD(aad("", context));
  return Buffer.concat([prefix(id), nonce2, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}
function open(keys, raw, context) {
  try {
    const { key } = keys.get(keyId(raw));
    if (keys.purpose === "DAEAD") {
      return Buffer.from((0, import_aes.aessiv)(key, aad("det", context)).decrypt(raw.subarray(5)));
    }
    if (raw.length < 33) throw new Error();
    const decipher = (0, import_node_crypto3.createDecipheriv)("aes-256-gcm", key, raw.subarray(5, 17));
    decipher.setAAD(aad("", context));
    decipher.setAuthTag(raw.subarray(-16));
    return Buffer.concat([decipher.update(raw.subarray(17, -16)), decipher.final()]);
  } catch {
    throw new Error("Decryption failed");
  }
}
var TextCipher = class {
  #keys;
  #prefix;
  constructor(keys, prefix2) {
    this.#keys = keys;
    this.#prefix = prefix2;
  }
  encrypt(value, context) {
    if (value === null) return null;
    const plain = Buffer.from(text(value));
    try {
      return this.#prefix + seal(this.#keys, plain, context).toString("base64url");
    } finally {
      plain.fill(0);
    }
  }
  decrypt(value, context) {
    if (value === null) return null;
    if (!value.startsWith(this.#prefix)) throw new Error("Invalid field format");
    const plain = open(this.#keys, decode(value.slice(this.#prefix.length)), context);
    try {
      return utf8.decode(plain);
    } finally {
      plain.fill(0);
    }
  }
  /** Metadata hint for rotation. Call decrypt to authenticate the value. */
  usesPrimaryKey(value) {
    try {
      return !!value && value.startsWith(this.#prefix) && keyId(decode(value.slice(this.#prefix.length))) === this.#keys.primary.id;
    } catch {
      return false;
    }
  }
};
var FieldCipher = class _FieldCipher extends TextCipher {
  static TEXT_PREFIX = "cripta1:";
  #keys;
  constructor(keys) {
    super(requireKeys(keys, "AEAD"), _FieldCipher.TEXT_PREFIX);
    this.#keys = keys;
  }
  static isEncrypted(value) {
    return typeof value === "string" && value.startsWith(_FieldCipher.TEXT_PREFIX);
  }
  encryptBytes(value, context) {
    if (value === null) return null;
    return Buffer.concat([Buffer.from([1]), seal(this.#keys, value, context)]);
  }
  decryptBytes(value, context) {
    if (value === null) return null;
    if (value[0] !== 1) throw new Error("Invalid binary version");
    return open(this.#keys, Buffer.from(value.subarray(1)), context);
  }
  usesPrimaryKey(value) {
    if (!(value instanceof Uint8Array)) return super.usesPrimaryKey(value);
    return value.length >= 6 && value[0] === 1 && value[1] === 1 && Buffer.from(value.subarray(2, 6)).readUInt32BE() === this.#keys.primary.id;
  }
};
var DeterministicCipher = class _DeterministicCipher extends TextCipher {
  static TEXT_PREFIX = "cripta1d:";
  constructor(keys) {
    super(requireKeys(keys, "DAEAD"), _DeterministicCipher.TEXT_PREFIX);
  }
  static isEncrypted(value) {
    return typeof value === "string" && value.startsWith(_DeterministicCipher.TEXT_PREFIX);
  }
};
var Normalize = {
  NONE: "NONE",
  TRIM: "TRIM",
  LOWER_TRIM: "LOWER_TRIM",
  DIGITS_ONLY: "DIGITS_ONLY",
  FOLD: "FOLD"
};
var SearchKind = { PREFIX: "PREFIX", WORDS: "WORDS", WORD_PREFIXES: "WORD_PREFIXES" };
function normalize(value, mode) {
  if (value === null) return null;
  text(value);
  switch (mode) {
    case "NONE":
      return value;
    case "TRIM":
      return strip(value);
    case "LOWER_TRIM":
      return strip(value).normalize("NFC").toLowerCase();
    case "DIGITS_ONLY":
      return value.replace(/\D/g, "");
    case "FOLD":
      return strip(
        value.normalize("NFD").replace(new RegExp("\\p{M}+", "gu"), "").toLowerCase()
      ).replace(/[\t-\r ]+/g, " ");
    default:
      throw new Error("Invalid normalization");
  }
}
function domainInput(domain, context, value) {
  return Buffer.concat([aad(domain, context), Buffer.from([0]), Buffer.from(value)]);
}
function mac(key, input) {
  return (0, import_node_crypto3.createHmac)("sha256", key).update(input).digest();
}
function verifies(keys, tag, input) {
  if (tag.length !== 32) return false;
  return keys.entries.some(({ key }) => (0, import_node_crypto3.timingSafeEqual)(tag, mac(key, input)));
}
function searchParts(value, kind, min, max, bytes) {
  if (![min, max, bytes].every(Number.isInteger) || min < 1 || max < min || max > 64 || bytes < 4 || bytes > 16)
    throw new Error("Invalid search parameters");
  if (kind === "PREFIX") return value.length ? [value] : [];
  if (kind !== "WORDS" && kind !== "WORD_PREFIXES") throw new Error("Invalid search kind");
  return [...new Set(value.match(/[\p{L}\p{N}]+/gu))];
}
var BlindIndexer = class {
  static DEFAULT_BYTES = 16;
  #keys;
  constructor(keys) {
    this.#keys = requireKeys(keys, "MAC");
  }
  index(name, value, mode, bytes = 16) {
    if (value === null) return null;
    if (!Number.isInteger(bytes) || bytes < 8 || bytes > 32) throw new Error("Invalid index size");
    const input = domainInput("bidx", name, normalize(value, mode));
    try {
      return mac(this.#keys.primary.key, input).subarray(0, bytes).toString("base64url");
    } finally {
      input.fill(0);
    }
  }
  #token(name, value, bytes) {
    return mac(this.#keys.primary.key, domainInput("sidx", name, value)).subarray(0, bytes).toString("hex");
  }
  searchTokens(name, value, kind, mode, min, max, bytes) {
    if (value === null) return null;
    const tokens = /* @__PURE__ */ new Set();
    for (const part of searchParts(normalize(value, mode), kind, min, max, bytes)) {
      const chars = Array.from(part);
      if (kind === "WORDS" || chars.length < min) {
        tokens.add(this.#token(name, part, bytes));
      } else {
        for (let n = min; n <= Math.min(chars.length, max); n++) {
          tokens.add(this.#token(name, chars.slice(0, n).join(""), bytes));
        }
      }
    }
    return tokens.size ? " " + [...tokens].sort().join(" ") + " " : " ";
  }
  searchTerms(name, query, kind, mode, min, max, bytes) {
    const parts = searchParts(normalize(query, mode), kind, min, max, bytes);
    if (!parts.length) throw new Error("Empty search");
    const terms = /* @__PURE__ */ new Set();
    for (const part of parts) {
      const chars = Array.from(part);
      if (kind !== "WORDS" && chars.length < min) throw new Error("Search term too short");
      terms.add(this.#token(name, kind === "WORDS" ? part : chars.slice(0, max).join(""), bytes));
    }
    return [...terms];
  }
};
function idParts(id) {
  if (typeof id === "string") return ["s", text(id)];
  if (typeof id === "bigint" || Number.isSafeInteger(id)) return ["i", String(id)];
  if (id && typeof id === "object") {
    if (id.kind === "other") return ["o", text(id.value)];
    if (id.kind === "uuid" && /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(text(id.value))) {
      return ["u", id.value.toLowerCase()];
    }
  }
  throw new Error("Invalid row ID. Use bigint for large integer IDs");
}
function rowInput(entity, id, values, legacy = false) {
  const [kind, value] = idParts(id);
  const chunks = [aad(legacy ? "row" : "row2", entity)];
  for (const field2 of [Buffer.from(legacy ? value : kind + ":" + value), ...values]) {
    if (field2 !== null && !(field2 instanceof Uint8Array)) throw new Error("Invalid row field");
    const size = Buffer.alloc(4);
    size.writeInt32BE(field2 === null ? -1 : field2.length);
    chunks.push(size);
    if (field2 !== null) chunks.push(field2);
  }
  return Buffer.concat(chunks);
}
var RowTagger = class {
  #keys;
  constructor(keys) {
    this.#keys = requireKeys(keys, "MAC");
  }
  tag(entity, id, values) {
    return mac(this.#keys.primary.key, rowInput(entity, id, values)).toString("base64url");
  }
  verify(tag, entity, id, values) {
    if (!tag || tag.length !== 43) return false;
    let bytes;
    try {
      bytes = decode(tag);
    } catch {
      return false;
    }
    return verifies(this.#keys, bytes, rowInput(entity, id, values)) || verifies(this.#keys, bytes, rowInput(entity, id, values, true));
  }
};
var TokenService = class {
  #keys;
  constructor(keys) {
    if (keys) this.#keys = requireKeys(keys, "MAC");
  }
  randomToken(bytes) {
    if (!Number.isInteger(bytes) || bytes < 16) throw new Error("Tokens need at least 16 bytes");
    return (0, import_node_crypto3.randomBytes)(bytes).toString("base64url");
  }
  hash(token) {
    return (0, import_node_crypto3.createHash)("sha256").update(text(token)).digest("base64url");
  }
  matches(token, storedHash) {
    if (token === null || !storedHash || !/^[\w-]{43}$/.test(storedHash)) return false;
    return (0, import_node_crypto3.timingSafeEqual)(Buffer.from(this.hash(token)), Buffer.from(storedHash));
  }
  newApiKey(prefix2) {
    if (!/^[a-z][a-z0-9]{1,15}$/.test(text(prefix2))) throw new Error("Invalid API key prefix");
    const token = prefix2 + "_" + this.randomToken(32);
    const hash = this.hash(token);
    const result = { token, hash };
    Object.defineProperty(result, import_node_util.inspect.custom, { value: () => "ApiKey[hash=" + hash + "]" });
    return result;
  }
  sign(payload, expiresAt, context) {
    if (!this.#keys) throw new Error("Signing needs a MAC keyset");
    if (!(expiresAt instanceof Date) || !Number.isFinite(expiresAt.getTime()))
      throw new Error("Invalid expiry");
    const body = Buffer.from(text(payload)).toString("base64url") + "." + Math.floor(expiresAt.getTime() / 1e3);
    return body + "." + mac(this.#keys.primary.key, domainInput("sign", context, body)).toString("base64url");
  }
  verify(signed, context) {
    if (!this.#keys) throw new Error("Verification needs a MAC keyset");
    const parts = text(signed).split(".", 4);
    const [payload, seconds, signature] = parts;
    if (parts.length !== 3 || !/^-?\d+$/.test(seconds) || signature.length !== 43)
      throw new Error("Malformed signed value");
    const input = domainInput("sign", context, payload + "." + seconds);
    if (!verifies(this.#keys, decode(signature), input)) throw new Error("Invalid signature");
    if (!Number.isSafeInteger(Number(seconds)) || Number(seconds) <= Date.now() / 1e3)
      throw new Error("Signed value expired");
    return utf8.decode(decode(payload));
  }
};

// src/stream.ts
var import_node_crypto4 = require("crypto");
var import_node_fs = require("fs");
var import_promises = require("fs/promises");
var import_promises2 = require("stream/promises");
var HEADER = 40;
var SEGMENT = 4096;
var TAG = 16;
async function* segments(source, encrypt) {
  const size = SEGMENT - (encrypt ? TAG : 0);
  let limit = encrypt ? size - HEADER : size + 1;
  let block = Buffer.alloc(limit), used = 0;
  for await (const chunk of source) {
    if (!(chunk instanceof Uint8Array)) throw new TypeError("Expected binary chunks");
    for (let offset = 0; offset < chunk.length; ) {
      if (used === limit) {
        yield { data: block, last: false };
        limit = size;
        block = Buffer.alloc(limit);
        used = 0;
      }
      const length = Math.min(limit - used, chunk.length - offset);
      block.set(chunk.subarray(offset, offset + length), used);
      used += length;
      offset += length;
    }
  }
  yield { data: block.subarray(0, used), last: true };
}
function derive(key, header2, context) {
  if (!context?.trim()) throw new Error("Missing stream context");
  const info = Buffer.from("cripta1|stream|" + context.length + ":" + context);
  return Buffer.from((0, import_node_crypto4.hkdfSync)("sha256", key, header2.subarray(1, 33), info, 32));
}
function nonce(header2, index, last) {
  const iv = Buffer.alloc(12);
  iv.set(header2.subarray(33));
  iv.writeUInt32BE(index, 7);
  iv[11] = Number(last);
  return iv;
}
var StreamCipher = class {
  #keys;
  constructor(keys) {
    if (keys.purpose !== "STREAMING") throw new Error("Expected STREAMING keyset");
    this.#keys = keys;
  }
  async *encrypting(source, context) {
    const header2 = Buffer.concat([Buffer.of(HEADER), (0, import_node_crypto4.randomBytes)(39)]);
    const key = derive(this.#keys.primary.key, header2, context);
    try {
      yield Buffer.concat([Buffer.of(1), header2]);
      let index = 0;
      for await (const { data, last } of segments(source, true)) {
        const cipher = (0, import_node_crypto4.createCipheriv)("aes-256-gcm", key, nonce(header2, index++, last));
        yield Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
      }
    } finally {
      key.fill(0);
    }
  }
  async *decrypting(source, context) {
    let header2 = Buffer.alloc(0), key, index = 0;
    try {
      for await (const block of segments(source, false)) {
        let data = block.data;
        if (!index) {
          if (data[0] !== 1 || data[1] !== HEADER) throw new Error("Invalid stream header");
          header2 = data.subarray(1, 1 + HEADER);
          data = data.subarray(1 + HEADER);
        }
        if (data.length < TAG) throw new Error("Truncated stream");
        const iv = nonce(header2, index++, block.last);
        let plain;
        for (const candidate of key ? [key] : this.#keys.entries.map((e) => e.key)) {
          const current = key ?? derive(candidate, header2, context);
          try {
            const cipher = (0, import_node_crypto4.createDecipheriv)("aes-256-gcm", current, iv);
            cipher.setAuthTag(data.subarray(-TAG));
            plain = Buffer.concat([cipher.update(data.subarray(0, -TAG)), cipher.final()]);
            key = current;
            break;
          } catch {
            current.fill(0);
          }
        }
        if (!plain) throw new Error("Stream authentication failed");
        yield plain;
      }
    } finally {
      key?.fill(0);
    }
  }
  encryptFile(source, target, context) {
    return this.#file(source, target, context, true);
  }
  decryptFile(source, target, context) {
    return this.#file(source, target, context, false);
  }
  async #file(source, target, context, encrypt) {
    const tmp = target + "." + (0, import_node_crypto4.randomBytes)(16).toString("hex") + ".tmp";
    const file = await (0, import_promises.open)(tmp, "wx", 384);
    try {
      const transform = encrypt ? this.encrypting.bind(this) : this.decrypting.bind(this);
      await (0, import_promises2.pipeline)(
        (0, import_node_fs.createReadStream)(source),
        (input) => transform(input, context),
        file.createWriteStream()
      );
      await (0, import_promises.rename)(tmp, target);
    } catch (err) {
      await file.close();
      await (0, import_promises.unlink)(tmp);
      throw err;
    }
  }
};

// src/owners.ts
var import_node_crypto5 = require("crypto");
var import_node_async_hooks = require("async_hooks");
var currentTenant = new import_node_async_hooks.AsyncLocalStorage();
var resolveTenant = null;
function run(id, body) {
  return currentTenant.run(owner(id), body);
}
var CriptaTenant = {
  current: () => resolveTenant ? resolveTenant() : currentTenant.getStore() ?? null,
  setResolver(resolver) {
    resolveTenant = resolver;
  },
  run,
  call: run
};
var MemoryKeyStore = class {
  #data = /* @__PURE__ */ new Map();
  load(id) {
    return this.#data.get(id);
  }
  saveIfAbsent(id, wrapped) {
    if (this.#data.has(id)) return false;
    this.#data.set(id, wrapped);
    return true;
  }
  replace(id, expected, replacement) {
    if (this.#data.get(id) !== expected) return false;
    this.#data.set(id, replacement);
    return true;
  }
  delete(id) {
    return this.#data.delete(id);
  }
  ids() {
    return this.#data.keys();
  }
};
function owner(id) {
  if (typeof id !== "string" || !id.trim() || id.length > 128 || /[\x00-\x1f\x7f-\x9f\ud800-\udfff]/u.test(id))
    throw new Error("Invalid owner id");
  return id;
}
function aad2(domain, value) {
  if (typeof value !== "string" || /[\ud800-\udfff]/u.test(value)) throw new Error("Invalid context");
  return Buffer.from("cripta1|" + domain + "|" + value.length + ":" + value);
}
function seal2(keys, plain, context) {
  const { key, id } = keys.primary;
  const prefix2 = Buffer.of(1, 0, 0, 0, 0);
  prefix2.writeUInt32BE(id, 1);
  const iv = (0, import_node_crypto5.randomBytes)(12);
  const cipher = (0, import_node_crypto5.createCipheriv)("aes-256-gcm", key, iv);
  cipher.setAAD(context);
  return Buffer.concat([prefix2, iv, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}
function readId(data) {
  if (data.length < 33 || data[0] !== 1) throw new Error("Invalid ciphertext");
  return data.readUInt32BE(1);
}
function open3(keys, data, context) {
  try {
    const cipher = (0, import_node_crypto5.createDecipheriv)("aes-256-gcm", keys.get(readId(data)).key, data.subarray(5, 17));
    cipher.setAAD(context);
    cipher.setAuthTag(data.subarray(-16));
    return Buffer.concat([cipher.update(data.subarray(17, -16)), cipher.final()]);
  } catch {
    throw new Error("Decryption failed");
  }
}
function encrypted(json) {
  try {
    return Buffer.from(JSON.parse(json).encryptedKeyset, "base64");
  } catch {
    throw new Error("Invalid wrapped keyset");
  }
}
var OwnerCipher = class {
  #app;
  #store;
  #domain;
  #prefix;
  #policy;
  constructor(app, store, domain, policy) {
    if (app.purpose !== "AEAD") throw new Error("Expected AEAD keyset");
    this.#app = app;
    this.#store = store;
    this.#domain = domain;
    this.#prefix = domain === "tenant" ? "cripta1t:" : "cripta1s:";
    this.#policy = policy;
  }
  #wrap(id, keys) {
    const bytes = encodeKeyset(keys);
    try {
      const wrapped = seal2(this.#app, bytes, aad2(this.#domain + "-keyset", owner(id)));
      return JSON.stringify({ encryptedKeyset: wrapped.toString("base64") });
    } finally {
      bytes.fill(0);
    }
  }
  #unwrap(id, json) {
    const bytes = open3(this.#app, encrypted(json), aad2(this.#domain + "-keyset", owner(id)));
    try {
      const keys = decodeKeyset(bytes);
      if (keys.purpose !== "AEAD") throw new Error("Invalid owner keyset");
      return keys;
    } finally {
      bytes.fill(0);
    }
  }
  async load(id, create = false) {
    let json = await this.#store.load(owner(id));
    if (json === void 0 && create) {
      if (!await this.#policy(id)) throw new Error("Key creation not allowed");
      const fresh = Keyset.generate("AEAD");
      if (await this.#store.saveIfAbsent(id, this.#wrap(id, fresh))) return fresh;
      json = await this.#store.load(id);
    }
    if (json === void 0) throw new Error("Missing owner key");
    return this.#unwrap(id, json);
  }
  async change(id, transform) {
    const json = await this.#store.load(owner(id));
    if (json === void 0) throw new Error("Missing owner key");
    const keys = this.#unwrap(id, json);
    const next = transform(keys);
    if (!await this.#store.replace(id, json, this.#wrap(id, next)))
      throw new Error("Concurrent key change");
    return keys.entries.length - next.entries.length;
  }
  context(id, context) {
    if (typeof context !== "string") throw new Error("Missing context");
    return aad2(this.#domain, owner(id) + "\0" + context);
  }
  async encrypt(id, value, context) {
    if (value === null) return null;
    if (typeof value !== "string" || Buffer.from(value).toString() !== value) throw new Error("Invalid text");
    const ad = this.context(id, context);
    return this.#prefix + seal2(await this.load(id, true), Buffer.from(value), ad).toString("base64url");
  }
  async decrypt(id, value, context) {
    if (value === null) return null;
    if (!value.startsWith(this.#prefix)) throw new Error("Invalid owner ciphertext");
    const encoded = value.slice(this.#prefix.length);
    const data = Buffer.from(encoded, "base64url");
    if (data.toString("base64url") !== encoded) throw new Error("Invalid encoding");
    return open3(await this.load(id), data, this.context(id, context)).toString();
  }
  async forget(id) {
    return this.#store.delete(owner(id));
  }
  async keyWrapStatus() {
    let keys = 0, onPrimaryKey = 0;
    for await (const id of this.#store.ids()) {
      const json = await this.#store.load(id);
      if (json === void 0) continue;
      keys++;
      if (readId(encrypted(json)) === this.#app.primary.id) onPrimaryKey++;
    }
    return { keys, onPrimaryKey, onOlderKeys: keys - onPrimaryKey };
  }
  async rewrapKeys() {
    let count = 0;
    for await (const id of this.#store.ids()) {
      const json = await this.#store.load(id);
      if (json === void 0 || readId(encrypted(json)) === this.#app.primary.id) continue;
      const next = this.#wrap(id, this.#unwrap(id, json));
      if (!await this.#store.replace(id, json, next)) throw new Error("Concurrent key change");
      count++;
    }
    return count;
  }
};
var SubjectCipher = class extends OwnerCipher {
  constructor(keys, store) {
    super(keys, store, "subject", () => true);
  }
};
var TenantCipher = class _TenantCipher extends OwnerCipher {
  constructor(keys, store, policy = () => true) {
    super(keys, store, "tenant", policy);
  }
  async rotate(id) {
    await this.change(id, (k) => k.rotate());
  }
  async removeOlderKeys(id) {
    return this.change(id, (k) => k.onlyPrimary());
  }
  async encryptBytes(id, value, context) {
    if (value === null) return null;
    const ad = this.context(id, context);
    return Buffer.concat([Buffer.of(2), seal2(await this.load(id, true), value, ad)]);
  }
  async decryptBytes(id, value, context) {
    if (value === null) return null;
    if (value[0] !== 2) throw new Error("Invalid tenant ciphertext");
    return open3(await this.load(id), Buffer.from(value.subarray(1)), this.context(id, context));
  }
  static isTenantValue(value) {
    return typeof value === "string" ? value.startsWith("cripta1t:") : !!value && value.length > 1 && value[0] === 2;
  }
  async usesPrimaryKey(id, value) {
    if (!_TenantCipher.isTenantValue(value)) return false;
    const raw = typeof value === "string" ? Buffer.from(value.slice(9), "base64url") : Buffer.from(value.subarray(1));
    return raw.length >= 33 && raw[0] === 1 && readId(raw) === (await this.load(id)).primary.id;
  }
};

// src/extras.ts
var mask = (s) => "*".repeat(Math.max(3, Math.min(8, s.length)));
function keepLast(value, visible) {
  if (value === null) return null;
  if (!Number.isInteger(visible) || visible < 0 || value.length <= visible) return mask(value);
  return "*".repeat(value.length - visible) + value.slice(value.length - visible);
}
var Masker = {
  keepLast,
  cpf(value) {
    if (value === null) return null;
    const digits = value.replace(/\D/g, "");
    return digits.length === 11 ? "***.***.***-" + digits.slice(-2) : mask(value);
  },
  email(value) {
    if (value === null) return null;
    const at = value.indexOf("@");
    return at <= 0 ? mask(value) : value[0] + "***" + value.slice(at);
  },
  phone(value) {
    return value === null ? null : keepLast(value.replace(/\D/g, ""), 4);
  },
  card(value) {
    if (value === null) return null;
    const digits = value.replace(/\D/g, "");
    return digits.length >= 12 ? "**** **** **** " + digits.slice(-4) : mask(value);
  }
};
var JsonCipher = class {
  constructor(cipher, acceptLegacyContext = false) {
    this.cipher = cipher;
    this.acceptLegacyContext = acceptLegacyContext;
  }
  encrypt(value, context) {
    return this.cipher.encrypt(value, "json:" + context);
  }
  decrypt(value, context) {
    try {
      return this.cipher.decrypt(value, "json:" + context);
    } catch (err) {
      if (!this.acceptLegacyContext) throw err;
      return this.cipher.decrypt(value, context);
    }
  }
  transform(obj, contexts, operation) {
    const output = { ...obj };
    for (const [field2, context] of Object.entries(contexts)) {
      if (!Object.hasOwn(output, field2)) continue;
      const value = output[field2];
      if (typeof value !== "string" && value !== null) throw new TypeError("Expected string or null");
      output[field2] = this[operation](value, context);
    }
    return output;
  }
};
function observe(target, observer) {
  return new Proxy(target, {
    get(obj, prop) {
      const method = Reflect.get(obj, prop, obj);
      if (typeof method !== "function" || prop === "constructor") return method;
      return (...args) => {
        const start = performance.now();
        const report = (ok) => {
          try {
            observer(String(prop), ok, performance.now() - start);
          } catch {
          }
        };
        try {
          const result = Reflect.apply(method, obj, args);
          if (result instanceof Promise)
            return result.then(
              (x) => {
                report(true);
                return x;
              },
              (err) => {
                report(false);
                throw err;
              }
            );
          report(true);
          return result;
        } catch (err) {
          report(false);
          throw err;
        }
      };
    }
  });
}
var ColumnMigrator = class {
  constructor(cipher, context, tenants) {
    this.cipher = cipher;
    this.context = context;
    this.tenants = tenants;
  }
  async #primary(row) {
    if (TenantCipher.isTenantValue(row.value)) {
      if (!this.tenants || !row.tenant) throw new Error("Missing tenant configuration");
      return this.tenants.usesPrimaryKey(row.tenant, row.value);
    }
    return this.cipher.usesPrimaryKey(row.value);
  }
  async status(rows) {
    const result = { values: 0, onPrimaryKey: 0, onOlderKeys: 0, plaintext: 0, ownKeys: 0 };
    for await (const row of rows) {
      result.values++;
      if (/^cripta1[st]:/.test(row.value)) result.ownKeys++;
      else if (!/^cripta1d?:/.test(row.value)) result.plaintext++;
      else if (await this.#primary(row)) result.onPrimaryKey++;
      else result.onOlderKeys++;
    }
    return result;
  }
  async #read(row) {
    if (TenantCipher.isTenantValue(row.value)) {
      if (!this.tenants || !row.tenant) throw new Error("Missing tenant configuration");
      return await this.tenants.decrypt(row.tenant, row.value, this.context);
    }
    return this.cipher.decrypt(row.value, this.context);
  }
  async reencrypt(rows, write, options = {}) {
    const result = { scanned: 0, updated: 0, skipped: 0 };
    for await (const row of rows) {
      result.scanned++;
      if (row.value.startsWith("cripta1s:") || !this.tenants && TenantCipher.isTenantValue(row.value) || await this.#primary(row)) {
        result.skipped++;
        continue;
      }
      const plain = options.fromPlaintext && !/^cripta1[dst]?:/.test(row.value) ? row.value : await this.#read(row);
      const value = TenantCipher.isTenantValue(row.value) ? await this.tenants.encrypt(row.tenant, plain, this.context) : this.cipher.encrypt(plain, this.context);
      if (await write(row, { value })) result.updated++;
      else result.skipped++;
    }
    return result;
  }
  async reencryptBytes(rows, write, options = {}) {
    if (!(this.cipher instanceof FieldCipher)) throw new Error("Binary columns require FieldCipher");
    const result = { scanned: 0, updated: 0, skipped: 0 };
    for await (const row of rows) {
      result.scanned++;
      let value;
      if (TenantCipher.isTenantValue(row.value)) {
        if (!this.tenants) {
          result.skipped++;
          continue;
        }
        if (!row.tenant) throw new Error("Missing tenant");
        if (await this.tenants.usesPrimaryKey(row.tenant, row.value)) {
          result.skipped++;
          continue;
        }
        const plain = await this.tenants.decryptBytes(row.tenant, row.value, this.context);
        value = await this.tenants.encryptBytes(row.tenant, plain, this.context);
      } else {
        if (this.cipher.usesPrimaryKey(row.value)) {
          result.skipped++;
          continue;
        }
        const plain = options.fromPlaintext && row.value[0] !== 1 ? row.value : this.cipher.decryptBytes(row.value, this.context);
        value = this.cipher.encryptBytes(plain, this.context);
      }
      if (await write(row, value)) result.updated++;
      else result.skipped++;
    }
    return result;
  }
  async reindex(rows, compute, write) {
    const result = { scanned: 0, updated: 0, skipped: 0 };
    for await (const row of rows) {
      result.scanned++;
      const index = compute(await this.#read(row), row);
      if (index !== row.index && await write(row, { index })) result.updated++;
      else result.skipped++;
    }
    return result;
  }
};
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  BlindIndexer,
  ColumnMigrator,
  CriptaTenant,
  DeterministicCipher,
  EnvKeyProvider,
  FieldCipher,
  JsonCipher,
  Keyset,
  Masker,
  MasterKey,
  MemoryKeyStore,
  Normalize,
  PasswordHasher,
  RowTagger,
  SearchKind,
  StaticKeyProvider,
  StreamCipher,
  SubjectCipher,
  TenantCipher,
  TokenService,
  decodeKeyset,
  encodeKeyset,
  normalize,
  observe
});
