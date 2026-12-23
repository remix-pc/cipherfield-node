export type Purpose = 'encryption' | 'index';
export interface KeyMaterial { id: string; key: Uint8Array }
export interface KeyProvider {
  getPrimary(purpose: Purpose): Promise<KeyMaterial>;
  getKey(purpose: Purpose, id: string): Promise<Uint8Array | undefined>;
}
export interface CipherField {
  encrypt(value: string, context: string): Promise<string>;
  decrypt(value: string, context: string): Promise<string>;
  blindIndex(value: string, domain: string, indexKeyId?: string): Promise<string>;
}
export declare function createCipherField(provider: KeyProvider): Promise<CipherField>;
