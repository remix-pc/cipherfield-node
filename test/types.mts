import { FieldCipher, Keyset } from 'cripta-node';
const field = new FieldCipher(Keyset.generate('AEAD'));
const value: string = field.decrypt(field.encrypt('exemplo', 'x'), 'x');
