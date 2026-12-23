# cripta-node

Biblioteca TypeScript para aplicações Node.js que compartilham registros com o Cripta Java 1.3.0. Usa as APIs do Node e AES-SIV de `@noble/ciphers`. A JVM só participa dos testes cruzados. Distribuição ESM e CommonJS com declarações TypeScript.

**Versão local 0.1.0.** Use Node.js 24.8 ou superior com as correções de segurança da sua linha. A versão mínima foi escolhida pelo suporte a Argon2 em `node:crypto`. Para instalar o artefato antes da publicação, use `npm install ./cripta-node-0.1.0.tgz`. Depois da publicação, use `npm install cripta-node`.

## Primeiro uso

```js
import { Keyset, FieldCipher, BlindIndexer, Normalize } from 'cripta-node'

// Chaves efêmeras, somente para este exemplo.
const fields = new FieldCipher(Keyset.generate('AEAD'))
const emails = new BlindIndexer(Keyset.generate('MAC'))
const email = ' Maria@X.com '
const stored = fields.encrypt(email, 'Cliente.email')
const index = emails.index('Cliente.email', email, Normalize.LOWER_TRIM)

console.log(fields.decrypt(stored, 'Cliente.email') === email) // true
console.log(emails.index('Cliente.email', 'maria@x.com', Normalize.LOWER_TRIM) === index) // true
```

Em CommonJS, carregue os mesmos símbolos com `const { Keyset, FieldCipher } = require('cripta-node')`. Um contexto identifica o uso de um dado e precisa ser reproduzido exatamente na leitura. Combine com o serviço Java os mesmos conjuntos de chaves, finalidade, contexto, normalização, tipo de ID e ordem das colunas. Ambos devem preservar a separação entre tenants.

## Chaves compartilhadas

```js
import { EnvKeyProvider, FieldCipher, BlindIndexer } from 'cripta-node'

const provider = EnvKeyProvider.from()
const fields = new FieldCipher(provider.keyset('AEAD'))
const emails = new BlindIndexer(provider.keyset('MAC'))
```

Forneça `CRIPTA_MASTER_KEY` (32 bytes em Base64) e os JSONs protegidos nas variáveis `CRIPTA_AEAD_KEYSET`, `CRIPTA_MAC_KEYSET`, `CRIPTA_DAEAD_KEYSET` e `CRIPTA_STREAMING_KEYSET` conforme os recursos usados. Injete os segredos pelo gerenciador da aplicação. Nunca gere novas chaves a cada inicialização de um serviço persistente. A leitura direta de JSON em claro expõe material secreto.

Para rotacionar, `keys.rotate()` retorna outro conjunto, mantendo a leitura das chaves anteriores. Persista e distribua o conjunto atualizado de forma coordenada. Regrave os dados e reconstrua os índices antes de remover qualquer chave. Durante a transição do MAC, consulte os índices antigo e novo com os dois conjuntos. Valide os candidatos após descriptografar.

## API por finalidade

| Recurso | Uso |
| --- | --- |
| Campos | `FieldCipher` recebe AEAD. Use `encrypt`, `decrypt`, `encryptBytes`, `decryptBytes` e `usesPrimaryKey`. Valores nulos são preservados. |
| Igualdade | `DeterministicCipher` recebe DAEAD. O mesmo texto com a mesma chave e contexto resulta no mesmo valor. Isso revela repetições. |
| Busca | `BlindIndexer` recebe MAC. Use `index` para igualdade, `searchTokens` na escrita e `searchTerms` na busca. A normalização pode ser NONE, TRIM, LOWER_TRIM, DIGITS_ONLY ou FOLD. |
| Integridade | `RowTagger.tag(entity, id, values)` e `verify(tag, entity, id, values)` usam MAC. Passe bytes na mesma ordem e use bigint para IDs inteiros grandes. |
| Tokens | `TokenService` gera tokens e hashes. Com MAC, `sign(payload, expiresAt, context)` e `verify(signed, context)` autenticam o conteúdo. O payload assinado continua legível. |
| Senhas | `PasswordHasher` oferece `await hash(password)`, `await verify(password, stored)` e `needsRehash(stored)`. |
| JSON | `new JsonCipher(fields).transform(obj, { email: 'Cliente.email' }, 'encrypt')` protege propriedades textuais explícitas. Use `'decrypt'` para ler. O segundo parâmetro do construtor ativa leitura antiga quando for `true`. Desative após regravar. |
| Arquivos | `StreamCipher` recebe STREAMING. Use `await encryptFile(source, target, context)` ou `await decryptFile(source, target, context)`. A saída é substituída após conclusão. |
| Dados pessoais | `Masker` oferece cpf, email, card, phone e keepLast para apresentação. |
| Métricas | `observe(instance, callback)` informa o nome do método, sucesso e duração em ms para operações síncronas e Promises. Para geradores, meça o consumo completo separadamente. |

## Tenants e pessoas

```js
import { TenantCipher, SubjectCipher, MemoryKeyStore, Keyset } from 'cripta-node'

const app = Keyset.generate('AEAD')
const tenants = new TenantCipher(app, new MemoryKeyStore(), id => id === 'acme')
const people = new SubjectCipher(app, new MemoryKeyStore())
const value = await tenants.encrypt('acme', 'exemplo', 'Fatura.obs')
console.log(await tenants.decrypt('acme', value, 'Fatura.obs'))
```

Use armazenamentos **separados** por domínio. `MemoryKeyStore` perde as chaves ao reiniciar. Para produção, implemente `SubjectKeyStore` com load, saveIfAbsent, replace, delete e ids. Garanta criação atômica e substituição condicional no banco. A política do tenant controla somente criação de chaves. Autorize cada operação na aplicação.

`CriptaTenant.run(id, callback)` propaga o tenant no contexto assíncrono. Passe o identificador explicitamente ao cifrar e decifrar. `forget` exclui a chave do armazenamento. Réplicas, backups e outros serviços com cache podem reter cópias. A biblioteca Node consulta o armazenamento em cada operação. Use `keyWrapStatus` e `rewrapKeys` ao trocar a chave da aplicação.

## Limites e validação

- Os formatos do MVP `cf1.` e `bi1.` foram descontinuados sem conversor. O leitor aceita os modelos padrão do Tink usados no Cripta, com chaves habilitadas e protobuf canônico.
- Ao usar `decrypting` diretamente, aguarde o fim autenticado do fluxo antes de publicar o resultado. Um erro tardio pode invalidar o arquivo. Prefira `decryptFile` para gravação em disco.
- Consulte a [matriz de compatibilidade](https://github.com/remix-pc/cipherfield-node/blob/main/docs/PARITY.md), o [relatório de segurança](https://github.com/remix-pc/cipherfield-node/blob/main/docs/SECURITY.md) e o [procedimento de publicação](https://github.com/remix-pc/cipherfield-node/blob/main/docs/PUBLISH.md) no repositório. A revisão do projeto não certifica o uso em produção.

## Desenvolvimento

Execute `npm ci`, `npm run typecheck`, `npm test`, `node interop/check.mjs`, `npm audit` e `npm run test:package`. O último comando empacota o build atual e testa a instalação em uma pasta temporária. O teste cruzado usa Java 21 e Maven em Linux. Em Windows local usa o JAR 1.3.0 e o relatório Surefire de CompatibilityVectorsTest em `../cripta/cripta-core/target`.

Licença Apache-2.0. Os vetores em `test/fixtures/v0.9.properties` vêm da suíte de compatibilidade do Cripta e contêm somente chaves públicas de teste. Nunca as utilize para dados reais.
