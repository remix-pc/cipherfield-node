import { argon2, randomBytes, timingSafeEqual } from 'node:crypto';

export interface PasswordParams {
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
}
const defaults = { memoryKiB: 19456, iterations: 2, parallelism: 1, hashLength: 32 };
const limits = { memoryKiB: 262144, iterations: 10, parallelism: 8, hashLength: 96 };
const fields = Object.keys(defaults) as (keyof PasswordParams)[];
const b64 = (value: Buffer) => value.toString('base64').replace(/=+$/, '');

function parsePHC(value: string) {
  if (typeof value !== 'string' || value.length > 512) return;
  const m =
    /^\$argon2id\$v=19\$m=([1-9]\d{0,9}),t=([1-9]\d{0,9}),p=([1-9]\d{0,9})\$([a-zA-Z0-9+/]+)\$([a-zA-Z0-9+/]+)$/.exec(
      value,
    );
  if (!m) return;
  const salt = Buffer.from(m[4], 'base64');
  const tag = Buffer.from(m[5], 'base64');
  const params = { memoryKiB: +m[1], iterations: +m[2], parallelism: +m[3], hashLength: tag.length };
  if (
    salt.length < 8 ||
    tag.length < 4 ||
    b64(salt) !== m[4] ||
    b64(tag) !== m[5] ||
    params.memoryKiB < 8 * params.parallelism ||
    fields.some((k) => params[k] > limits[k])
  )
    return;
  return { salt, tag, params };
}

export class PasswordHasher {
  readonly #params: PasswordParams;
  readonly #secret: Buffer;
  constructor(params: PasswordParams = defaults, pepper = '') {
    const copy = { ...params };
    if (fields.some((k) => !Number.isInteger(copy[k]) || copy[k] < defaults[k] || copy[k] > limits[k])) {
      throw new Error('Invalid Argon2id parameters');
    }
    if (typeof pepper !== 'string' || Buffer.from(pepper).toString() !== pepper)
      throw new Error('Invalid pepper');
    this.#params = copy;
    this.#secret = Buffer.from(pepper);
  }
  #derive(password: string, nonce: Buffer, params: PasswordParams) {
    if (typeof password !== 'string' || !password) throw new Error('Password must not be empty');
    const message = Buffer.from(password);
    if (message.toString() !== password) throw new Error('Invalid password encoding');
    return new Promise<Buffer>((resolve, reject) => {
      argon2(
        'argon2id',
        {
          message,
          nonce,
          secret: this.#secret,
          memory: params.memoryKiB,
          passes: params.iterations,
          parallelism: params.parallelism,
          tagLength: params.hashLength,
        },
        (error, tag) => (error ? reject(error) : resolve(tag)),
      );
    }).finally(() => message.fill(0));
  }
  async hash(password: string): Promise<string> {
    const salt = randomBytes(16);
    const tag = await this.#derive(password, salt, this.#params);
    const { memoryKiB, iterations, parallelism } = this.#params;
    return (
      '$argon2id$v=19$m=' +
      memoryKiB +
      ',t=' +
      iterations +
      ',p=' +
      parallelism +
      '$' +
      b64(salt) +
      '$' +
      b64(tag)
    );
  }
  async verify(password: string, stored: string): Promise<boolean> {
    const parsed = parsePHC(stored);
    if (!parsed) return false;
    try {
      const actual = await this.#derive(password, parsed.salt, parsed.params);
      return timingSafeEqual(actual, parsed.tag);
    } catch {
      return false;
    }
  }
  needsRehash(stored: string): boolean {
    const parsed = parsePHC(stored);
    return !parsed || fields.some((k) => parsed.params[k] < this.#params[k]);
  }
}
