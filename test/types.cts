import { createCipherField, type KeyProvider } from 'cipherfield-node';
declare const provider: KeyProvider;
const result: Promise<string> = createCipherField(provider).then(cf => cf.encrypt('value', 'context'));
// @ts-expect-error context is mandatory
createCipherField(provider).then(cf => cf.encrypt('value'));
void result;
