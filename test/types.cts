import cripta = require('cripta-node');
const field = new cripta.FieldCipher(cripta.Keyset.generate('AEAD'));
const value: string = field.decrypt(field.encrypt('exemplo', 'x'), 'x');
