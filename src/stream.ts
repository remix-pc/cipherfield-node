import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open, rename, unlink } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import { Keyset } from './keys';

type Source = AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
const HEADER = 40,
  SEGMENT = 4096,
  TAG = 16;

// Keep one full segment pending until EOF: the final flag is authenticated.
async function* segments(source: Source, encrypt: boolean) {
  const size = SEGMENT - (encrypt ? TAG : 0);
  let limit = encrypt ? size - HEADER : size + 1;
  let block = Buffer.alloc(limit),
    used = 0;
  for await (const chunk of source) {
    if (!(chunk instanceof Uint8Array)) throw new TypeError('Expected binary chunks');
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

function derive(key: Buffer, header: Buffer, context: string) {
  if (!context?.trim()) throw new Error('Missing stream context');
  const info = Buffer.from('cripta1|stream|' + context.length + ':' + context);
  return Buffer.from(hkdfSync('sha256', key, header.subarray(1, 33), info, 32));
}

function nonce(header: Buffer, index: number, last: boolean) {
  const iv = Buffer.alloc(12);
  iv.set(header.subarray(33));
  iv.writeUInt32BE(index, 7);
  iv[11] = Number(last);
  return iv;
}

export class StreamCipher {
  readonly #keys: Keyset;
  constructor(keys: Keyset) {
    if (keys.purpose !== 'STREAMING') throw new Error('Expected STREAMING keyset');
    this.#keys = keys;
  }

  async *encrypting(source: Source, context: string): AsyncGenerator<Buffer> {
    const header = Buffer.concat([Buffer.of(HEADER), randomBytes(39)]);
    const key = derive(this.#keys.primary.key, header, context);
    try {
      yield Buffer.concat([Buffer.of(1), header]);
      let index = 0;
      for await (const { data, last } of segments(source, true)) {
        const cipher = createCipheriv('aes-256-gcm', key, nonce(header, index++, last));
        yield Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
      }
    } finally {
      key.fill(0);
    }
  }

  async *decrypting(source: Source, context: string): AsyncGenerator<Buffer> {
    let header: Buffer = Buffer.alloc(0),
      key: Buffer | undefined,
      index = 0;
    try {
      for await (const block of segments(source, false)) {
        let data = block.data;
        if (!index) {
          if (data[0] !== 1 || data[1] !== HEADER) throw new Error('Invalid stream header');
          header = data.subarray(1, 1 + HEADER);
          data = data.subarray(1 + HEADER);
        }
        if (data.length < TAG) throw new Error('Truncated stream');
        const iv = nonce(header, index++, block.last);
        let plain: Buffer | undefined;
        // Tink STREAMING has a RAW prefix. Only the first segment selects the key.
        for (const candidate of key ? [key] : this.#keys.entries.map((e) => e.key)) {
          const current: Buffer = key ?? derive(candidate, header, context);
          try {
            const cipher = createDecipheriv('aes-256-gcm', current, iv);
            cipher.setAuthTag(data.subarray(-TAG));
            plain = Buffer.concat([cipher.update(data.subarray(0, -TAG)), cipher.final()]);
            key = current;
            break;
          } catch {
            current.fill(0);
          }
        }
        if (!plain) throw new Error('Stream authentication failed');
        yield plain;
      }
    } finally {
      key?.fill(0);
    }
  }

  encryptFile(source: string, target: string, context: string) {
    return this.#file(source, target, context, true);
  }
  decryptFile(source: string, target: string, context: string) {
    return this.#file(source, target, context, false);
  }
  async #file(source: string, target: string, context: string, encrypt: boolean) {
    const tmp = target + '.' + randomBytes(16).toString('hex') + '.tmp';
    const file = await open(tmp, 'wx', 0o600);
    try {
      const transform = encrypt ? this.encrypting.bind(this) : this.decrypting.bind(this);
      await pipeline(
        createReadStream(source),
        (input) => transform(input, context),
        file.createWriteStream(),
      );
      await rename(tmp, target);
    } catch (err) {
      await file.close();
      await unlink(tmp);
      throw err;
    }
  }
}
