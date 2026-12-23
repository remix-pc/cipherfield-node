declare const templates: {
    readonly AEAD: readonly ["AesGcmKey", "1a20", "TINK"];
    readonly DAEAD: readonly ["AesSivKey", "1240", "TINK"];
    readonly MAC: readonly ["HmacKey", "1204080310201a20", "RAW"];
    readonly STREAMING: readonly ["AesGcmHkdfStreamingKey", "1207088020102018031a20", "RAW"];
};
type Purpose = keyof typeof templates;
type Entry = {
    id: number;
    key: Buffer;
};
interface KeysetProtector {
    encrypt(data: Buffer, aad: Buffer): Uint8Array;
    decrypt(data: Buffer, aad: Buffer): Uint8Array;
}
declare class MasterKey implements KeysetProtector {
    #private;
    private constructor();
    static generateBase64(): string;
    static fromBase64(value: string): MasterKey;
    encrypt(data: Buffer, aad: Buffer): Buffer;
    decrypt(data: Buffer, aad: Buffer): Buffer;
}
declare class Keyset {
    #private;
    readonly purpose: Purpose;
    private constructor();
    static generate(p: Purpose): Keyset;
    rotate(): Keyset;
    get entries(): readonly Entry[];
    get primary(): Entry;
    onlyPrimary(): Keyset;
    get(id: number): Entry;
    static fromJSON(json: string): Keyset;
    toCleartextJSON(): string;
    toEncryptedJSON(master: KeysetProtector): string;
    static fromEncryptedJSON(json: string, purpose: Purpose, master: KeysetProtector): Keyset;
}
declare function encodeKeyset(keys: Keyset): Buffer;
declare function decodeKeyset(data: Uint8Array): Keyset;
interface KeysetProvider {
    keyset(purpose: Purpose): Keyset;
}
declare class StaticKeyProvider implements KeysetProvider {
    #private;
    constructor(sets: Partial<Record<Purpose, Keyset>>);
    has(p: Purpose): boolean;
    keyset(p: Purpose): Keyset;
}
declare class EnvKeyProvider {
    static from(env?: Record<string, string | undefined>, protector?: KeysetProtector): StaticKeyProvider;
}

interface PasswordParams {
    memoryKiB: number;
    iterations: number;
    parallelism: number;
    hashLength: number;
}
declare class PasswordHasher {
    #private;
    constructor(params?: PasswordParams, pepper?: string);
    hash(password: string): Promise<string>;
    verify(password: string, stored: string): Promise<boolean>;
    needsRehash(stored: string): boolean;
}

declare abstract class TextCipher {
    #private;
    protected constructor(keys: Keyset, prefix: string);
    encrypt(value: string, context: string): string;
    encrypt(value: string | null, context: string): string | null;
    decrypt(value: string, context: string): string;
    decrypt(value: string | null, context: string): string | null;
    /** Metadata hint for rotation. Call decrypt to authenticate the value. */
    usesPrimaryKey(value: string | null): boolean;
}
declare class FieldCipher extends TextCipher {
    #private;
    static readonly TEXT_PREFIX = "cripta1:";
    constructor(keys: Keyset);
    static isEncrypted(value: string | null): boolean;
    encryptBytes(value: Uint8Array, context: string): Buffer;
    encryptBytes(value: Uint8Array | null, context: string): Buffer | null;
    decryptBytes(value: Uint8Array, context: string): Buffer;
    decryptBytes(value: Uint8Array | null, context: string): Buffer | null;
    usesPrimaryKey(value: string | Uint8Array | null): boolean;
}
declare class DeterministicCipher extends TextCipher {
    static readonly TEXT_PREFIX = "cripta1d:";
    constructor(keys: Keyset);
    static isEncrypted(value: string | null): boolean;
}
declare const Normalize: {
    readonly NONE: "NONE";
    readonly TRIM: "TRIM";
    readonly LOWER_TRIM: "LOWER_TRIM";
    readonly DIGITS_ONLY: "DIGITS_ONLY";
    readonly FOLD: "FOLD";
};
type Normalize = keyof typeof Normalize;
declare const SearchKind: {
    readonly PREFIX: "PREFIX";
    readonly WORDS: "WORDS";
    readonly WORD_PREFIXES: "WORD_PREFIXES";
};
type SearchKind = keyof typeof SearchKind;
declare function normalize(value: string, mode: Normalize): string;
declare function normalize(value: string | null, mode: Normalize): string | null;
declare class BlindIndexer {
    #private;
    static readonly DEFAULT_BYTES = 16;
    constructor(keys: Keyset);
    index(name: string, value: string, mode: Normalize, bytes?: number): string;
    index(name: string, value: string | null, mode: Normalize, bytes?: number): string | null;
    searchTokens(name: string, value: string, kind: SearchKind, mode: Normalize, min: number, max: number, bytes: number): string;
    searchTokens(name: string, value: string | null, kind: SearchKind, mode: Normalize, min: number, max: number, bytes: number): string | null;
    searchTerms(name: string, query: string, kind: SearchKind, mode: Normalize, min: number, max: number, bytes: number): string[];
}
type RowId = string | number | bigint | {
    kind: 'uuid' | 'other';
    value: string;
};
type RowValues = readonly (Uint8Array | null)[];
declare class RowTagger {
    #private;
    constructor(keys: Keyset);
    tag(entity: string, id: RowId, values: RowValues): string;
    verify(tag: string | null, entity: string, id: RowId, values: RowValues): boolean;
}
declare class TokenService {
    #private;
    constructor(keys?: Keyset);
    randomToken(bytes: number): string;
    hash(token: string): string;
    matches(token: string | null, storedHash: string | null): boolean;
    newApiKey(prefix: string): {
        token: string;
        hash: string;
    };
    sign(payload: string, expiresAt: Date, context: string): string;
    verify(signed: string, context: string): string;
}

type Source = AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
declare class StreamCipher {
    #private;
    constructor(keys: Keyset);
    encrypting(source: Source, context: string): AsyncGenerator<Buffer>;
    decrypting(source: Source, context: string): AsyncGenerator<Buffer>;
    encryptFile(source: string, target: string, context: string): Promise<void>;
    decryptFile(source: string, target: string, context: string): Promise<void>;
}

type Maybe<T> = T | Promise<T>;
declare function run<T>(id: string, body: () => T): T;
declare const CriptaTenant: {
    current: () => string | null;
    setResolver(resolver: (() => string | null) | null): void;
    run: typeof run;
    call: typeof run;
};
/** Each operation must be atomic. Use a separate store per domain. */
interface SubjectKeyStore {
    load(id: string): Maybe<string | undefined>;
    saveIfAbsent(id: string, wrapped: string): Maybe<boolean>;
    replace(id: string, expected: string, replacement: string): Maybe<boolean>;
    delete(id: string): Maybe<boolean>;
    ids(): AsyncIterable<string> | Iterable<string>;
}
/** Ephemeral storage for tests. Restarting loses all keys. */
declare class MemoryKeyStore implements SubjectKeyStore {
    #private;
    load(id: string): string | undefined;
    saveIfAbsent(id: string, wrapped: string): boolean;
    replace(id: string, expected: string, replacement: string): boolean;
    delete(id: string): boolean;
    ids(): MapIterator<string>;
}
type TenantKeyPolicy = (id: string) => Maybe<boolean>;
declare abstract class OwnerCipher {
    #private;
    protected constructor(app: Keyset, store: SubjectKeyStore, domain: 'tenant' | 'subject', policy: TenantKeyPolicy);
    protected load(id: string, create?: boolean): Promise<Keyset>;
    protected change(id: string, transform: (keys: Keyset) => Keyset): Promise<number>;
    protected context(id: string, context: string): Buffer<ArrayBuffer>;
    encrypt(id: string, value: string | null, context: string): Promise<string | null>;
    decrypt(id: string, value: string | null, context: string): Promise<string | null>;
    forget(id: string): Promise<boolean>;
    keyWrapStatus(): Promise<{
        keys: number;
        onPrimaryKey: number;
        onOlderKeys: number;
    }>;
    rewrapKeys(): Promise<number>;
}
declare class SubjectCipher extends OwnerCipher {
    constructor(keys: Keyset, store: SubjectKeyStore);
}
declare class TenantCipher extends OwnerCipher {
    constructor(keys: Keyset, store: SubjectKeyStore, policy?: TenantKeyPolicy);
    rotate(id: string): Promise<void>;
    removeOlderKeys(id: string): Promise<number>;
    encryptBytes(id: string, value: Uint8Array | null, context: string): Promise<Buffer<ArrayBuffer> | null>;
    decryptBytes(id: string, value: Uint8Array | null, context: string): Promise<Buffer<ArrayBuffer> | null>;
    static isTenantValue(value: string | Uint8Array | null): boolean;
    usesPrimaryKey(id: string, value: string | Uint8Array): Promise<boolean>;
}

declare function keepLast(value: string | null, visible: number): string | null;
declare const Masker: {
    keepLast: typeof keepLast;
    cpf(value: string | null): string | null;
    email(value: string | null): string | null;
    phone(value: string | null): string | null;
    card(value: string | null): string | null;
};
/** Applies the Cripta Jackson context to explicitly selected string properties. */
declare class JsonCipher {
    private readonly cipher;
    private readonly acceptLegacyContext;
    constructor(cipher: FieldCipher, acceptLegacyContext?: boolean);
    encrypt(value: string | null, context: string): string | null;
    decrypt(value: string | null, context: string): string | null;
    transform<T extends Record<string, unknown>>(obj: T, contexts: Record<string, string>, operation: 'encrypt' | 'decrypt'): T;
}
type OperationObserver = (name: string, success: boolean, elapsedMs: number) => void;
/** Opt in per instance. Never forwards arguments or results to the observer. */
declare function observe<T extends object>(target: T, observer: OperationObserver): T;
interface ColumnRow {
    id: string | number | bigint;
    value: string;
    tenant?: string;
    index?: string | null;
}
type Rows = Iterable<ColumnRow> | AsyncIterable<ColumnRow>;
/** The adapter must check that both the original value and index are unchanged. */
type Write = (expected: ColumnRow, change: {
    value: string;
} | {
    index: string;
}) => Promise<boolean>;
declare class ColumnMigrator {
    #private;
    private readonly cipher;
    private readonly context;
    private readonly tenants?;
    constructor(cipher: FieldCipher | DeterministicCipher, context: string, tenants?: TenantCipher | undefined);
    status(rows: Rows): Promise<{
        values: number;
        onPrimaryKey: number;
        onOlderKeys: number;
        plaintext: number;
        ownKeys: number;
    }>;
    reencrypt(rows: Rows, write: Write, options?: {
        fromPlaintext?: boolean;
    }): Promise<{
        scanned: number;
        updated: number;
        skipped: number;
    }>;
    reencryptBytes(rows: Iterable<BinaryRow> | AsyncIterable<BinaryRow>, write: (expected: BinaryRow, value: Buffer) => Promise<boolean>, options?: {
        fromPlaintext?: boolean;
    }): Promise<{
        scanned: number;
        updated: number;
        skipped: number;
    }>;
    reindex(rows: Rows, compute: (plain: string, row: ColumnRow) => string, write: Write): Promise<{
        scanned: number;
        updated: number;
        skipped: number;
    }>;
}
type BinaryRow = Omit<ColumnRow, 'value'> & {
    value: Uint8Array;
};

export { type BinaryRow, BlindIndexer, ColumnMigrator, type ColumnRow, CriptaTenant, DeterministicCipher, EnvKeyProvider, FieldCipher, JsonCipher, Keyset, type KeysetProtector, type KeysetProvider, Masker, MasterKey, MemoryKeyStore, Normalize, type OperationObserver, PasswordHasher, type PasswordParams, type Purpose, type RowId, RowTagger, SearchKind, StaticKeyProvider, StreamCipher, SubjectCipher, type SubjectKeyStore, TenantCipher, type TenantKeyPolicy, TokenService, decodeKeyset, encodeKeyset, normalize, observe };
