import { FieldCipher, DeterministicCipher } from './fields';
import { TenantCipher } from './owners';

const mask = (s: string) => '*'.repeat(Math.max(3, Math.min(8, s.length)));
function keepLast(value: string | null, visible: number) {
  if (value === null) return null;
  if (!Number.isInteger(visible) || visible < 0 || value.length <= visible) return mask(value);
  return '*'.repeat(value.length - visible) + value.slice(value.length - visible);
}
export const Masker = {
  keepLast,
  cpf(value: string | null) {
    if (value === null) return null;
    const digits = value.replace(/\D/g, '');
    return digits.length === 11 ? '***.***.***-' + digits.slice(-2) : mask(value);
  },
  email(value: string | null) {
    if (value === null) return null;
    const at = value.indexOf('@');
    return at <= 0 ? mask(value) : value[0] + '***' + value.slice(at);
  },
  phone(value: string | null) {
    return value === null ? null : keepLast(value.replace(/\D/g, ''), 4);
  },
  card(value: string | null) {
    if (value === null) return null;
    const digits = value.replace(/\D/g, '');
    return digits.length >= 12 ? '**** **** **** ' + digits.slice(-4) : mask(value);
  },
};

/** Applies the Cripta Jackson context to explicitly selected string properties. */
export class JsonCipher {
  constructor(
    private readonly cipher: FieldCipher,
    private readonly acceptLegacyContext = false,
  ) {}
  encrypt(value: string | null, context: string) {
    return this.cipher.encrypt(value, 'json:' + context);
  }
  decrypt(value: string | null, context: string) {
    try {
      return this.cipher.decrypt(value, 'json:' + context);
    } catch (err) {
      if (!this.acceptLegacyContext) throw err;
      return this.cipher.decrypt(value, context);
    }
  }
  transform<T extends Record<string, unknown>>(
    obj: T,
    contexts: Record<string, string>,
    operation: 'encrypt' | 'decrypt',
  ): T {
    const output: Record<string, unknown> = { ...obj };
    for (const [field, context] of Object.entries(contexts)) {
      if (!Object.hasOwn(output, field)) continue;
      const value = output[field];
      if (typeof value !== 'string' && value !== null) throw new TypeError('Expected string or null');
      output[field] = this[operation](value, context);
    }
    return output as T;
  }
}

export type OperationObserver = (name: string, success: boolean, elapsedMs: number) => void;
/** Opt in per instance. Never forwards arguments or results to the observer. */
export function observe<T extends object>(target: T, observer: OperationObserver): T {
  return new Proxy(target, {
    get(obj, prop) {
      const method = Reflect.get(obj, prop, obj);
      if (typeof method !== 'function' || prop === 'constructor') return method;
      return (...args: unknown[]) => {
        const start = performance.now();
        const report = (ok: boolean) => {
          try {
            observer(String(prop), ok, performance.now() - start);
          } catch {
            /* metrics must not affect callers */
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
              },
            );
          report(true);
          return result;
        } catch (err) {
          report(false);
          throw err;
        }
      };
    },
  });
}

export interface ColumnRow {
  id: string | number | bigint;
  value: string;
  tenant?: string;
  index?: string | null;
}
type Rows = Iterable<ColumnRow> | AsyncIterable<ColumnRow>;
/** The adapter must check that both the original value and index are unchanged. */
type Write = (expected: ColumnRow, change: { value: string } | { index: string }) => Promise<boolean>;
export class ColumnMigrator {
  constructor(
    private readonly cipher: FieldCipher | DeterministicCipher,
    private readonly context: string,
    private readonly tenants?: TenantCipher,
  ) {}

  async #primary(row: ColumnRow) {
    if (TenantCipher.isTenantValue(row.value)) {
      if (!this.tenants || !row.tenant) throw new Error('Missing tenant configuration');
      return this.tenants.usesPrimaryKey(row.tenant, row.value);
    }
    return this.cipher.usesPrimaryKey(row.value);
  }
  async status(rows: Rows) {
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
  async #read(row: ColumnRow) {
    if (TenantCipher.isTenantValue(row.value)) {
      if (!this.tenants || !row.tenant) throw new Error('Missing tenant configuration');
      return (await this.tenants.decrypt(row.tenant, row.value, this.context))!;
    }
    return this.cipher.decrypt(row.value, this.context);
  }
  async reencrypt(rows: Rows, write: Write, options: { fromPlaintext?: boolean } = {}) {
    const result = { scanned: 0, updated: 0, skipped: 0 };
    for await (const row of rows) {
      result.scanned++;
      if (
        row.value.startsWith('cripta1s:') ||
        (!this.tenants && TenantCipher.isTenantValue(row.value)) ||
        (await this.#primary(row))
      ) {
        result.skipped++;
        continue;
      }
      const plain =
        options.fromPlaintext && !/^cripta1[dst]?:/.test(row.value) ? row.value : await this.#read(row);
      const value = TenantCipher.isTenantValue(row.value)
        ? (await this.tenants!.encrypt(row.tenant!, plain, this.context))!
        : this.cipher.encrypt(plain, this.context);
      if (await write(row, { value })) result.updated++;
      else result.skipped++;
    }
    return result;
  }
  async reencryptBytes(
    rows: Iterable<BinaryRow> | AsyncIterable<BinaryRow>,
    write: (expected: BinaryRow, value: Buffer) => Promise<boolean>,
    options: { fromPlaintext?: boolean } = {},
  ) {
    if (!(this.cipher instanceof FieldCipher)) throw new Error('Binary columns require FieldCipher');
    const result = { scanned: 0, updated: 0, skipped: 0 };
    for await (const row of rows) {
      result.scanned++;
      let value: Buffer;
      if (TenantCipher.isTenantValue(row.value)) {
        if (!this.tenants) {
          result.skipped++;
          continue;
        }
        if (!row.tenant) throw new Error('Missing tenant');
        if (await this.tenants.usesPrimaryKey(row.tenant, row.value)) {
          result.skipped++;
          continue;
        }
        const plain = await this.tenants.decryptBytes(row.tenant, row.value, this.context);
        value = (await this.tenants.encryptBytes(row.tenant, plain, this.context))!;
      } else {
        if (this.cipher.usesPrimaryKey(row.value)) {
          result.skipped++;
          continue;
        }
        const plain =
          options.fromPlaintext && row.value[0] !== 1
            ? row.value
            : this.cipher.decryptBytes(row.value, this.context);
        value = this.cipher.encryptBytes(plain, this.context);
      }
      if (await write(row, value)) result.updated++;
      else result.skipped++;
    }
    return result;
  }
  async reindex(rows: Rows, compute: (plain: string, row: ColumnRow) => string, write: Write) {
    const result = { scanned: 0, updated: 0, skipped: 0 };
    for await (const row of rows) {
      result.scanned++;
      const index = compute(await this.#read(row), row);
      if (index !== row.index && (await write(row, { index }))) result.updated++;
      else result.skipped++;
    }
    return result;
  }
}
export type BinaryRow = Omit<ColumnRow, 'value'> & { value: Uint8Array };
