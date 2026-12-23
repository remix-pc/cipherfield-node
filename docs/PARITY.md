# Compatibilidade com o Cripta Java

A referência é o JAR de cripta-core 1.3.0 e a árvore Java local na revisão `833db2ff80de5889a5d87a01dee2952800c21def`. A suíte [interop](../interop/check.mjs) passa dados de teste por stdin para um processo Java 21, que lê as gravações do Node e devolve exemplos produzidos pelo Java. O Node valida o retorno. A suíte também usa [vetores históricos](../test/fixtures/v0.9.properties) sem regenerá-los. Esses exemplos não devem ser usados como segredos.

## Evidência por função

| Função do núcleo | Equivalente Node | Conferência |
| --- | --- | --- |
| FieldCipher | FieldCipher, texto cripta1: e bytes 0x01 | Troca nos dois sentidos e leitura 0.9. Testes locais com Unicode, nulos e rotação. |
| DeterministicCipher | DeterministicCipher, texto cripta1d: | Saída idêntica com as mesmas entradas em 1.3 e reprodução de vetor 0.9. |
| BlindIndexer, Normalize, SearchKind | index, normalize, searchTokens, searchTerms | Igualdade exata de LOWER_TRIM e WORD_PREFIXES com FOLD. As demais normalizações têm testes locais. |
| RowTagger | tag, verify | Tag com ID inteiro idêntica à 1.3 e leitura da tag anterior. Testes locais distinguem classes de ID. |
| TokenService | TokenService | Assinatura e verificação cruzadas, igualdade do hash, testes locais de expiração. |
| PasswordHasher | PasswordHasher assíncrono | Argon2id cruzado e leitura 0.9. Vetor Password4j com pepper. |
| StreamCipher | encrypting, decrypting, encryptFile, decryptFile | Troca nos dois sentidos com 0, 4.040, 4.041 e 10.000 bytes. Leitura 0.9 e testes locais com arquivos incompletos. |
| TenantCipher, TenantKeyPolicy, CriptaTenant | TenantCipher, política de criação, AsyncLocalStorage | Texto cripta1t: e binário 0x02 cruzados. Testes locais de isolamento, rotação, remoção e contexto assíncrono. |
| SubjectCipher, Keyring, KeyWrapStatus | SubjectCipher, rewrapKeys, keyWrapStatus, forget | Texto cripta1s: e chaves de pessoa lidos pelos dois serviços. Sem cache em Node. |
| Keysets, Keygen, MasterKey | Keyset.generate, rotate, onlyPrimary, MasterKey | JSON Tink e chave AEAD protegida trocados com Java. As quatro finalidades têm testes locais de rotação e serialização. |
| JSON | JsonCipher | Verificação do contexto json: pelo FieldCipher Java. O modo legado é opt-in. O teste não carrega o módulo Jackson. |
| KeyProvider, EnvKeyProvider, KmsProvider | StaticKeyProvider, EnvKeyProvider, KeysetProtector | Adaptador de proteção síncrono. Não há SDK de nuvem embutido. |
| SubjectKeyStore e JDBC | SubjectKeyStore e MemoryKeyStore | A aplicação fornece armazenamento persistente. Testes locais exercitam substituição condicional e criação concorrente. |
| ColumnMigrator | status, reencrypt, reencryptBytes, reindex | Adaptação por iteráveis e callbacks, testada em memória. Sem acesso JDBC ou SQL gerado. |
| CriptaObservers, Masker | observe e Masker | Observação por instância e máscaras locais. |

## Integração com banco

Passe um iterável assíncrono de linhas em lotes controlados pela aplicação. Em cada atualização compare o ID e os valores lidos com o estado atual do registro de forma atômica. Devolva false se alguém o modificou. Cada operação conta linhas examinadas, alteradas e ignoradas. Investigue linhas ignoradas antes de retirar chaves antigas. O método status usa os identificadores nos cabeçalhos e não substitui a autenticação por decrypt.

```js
const migrator = new ColumnMigrator(new FieldCipher(rotated), 'Cliente.email')
const report = await migrator.reencrypt(rows, (previous, change) =>
  repository.updateIfUnchanged(previous, change))
```

O exemplo pressupõe que a aplicação forneça rows, repository e o conjunto rotated. Para importar texto aberto use a opção explícita `{fromPlaintext: true}`. Não use essa opção para converter dados cifrados do MVP. Migre separadamente as colunas por pessoa. Chaves de tenants podem ser rotacionadas passando o TenantCipher ao construtor e um tenant por linha.

## Condições de entrega

Os testes locais foram executados em Windows x64 com Node.js 24.8.0, 24.24.0 e 26.15.1. A instalação do arquivo npm valida o conteúdo, ESM, CommonJS e os tipos em um consumidor temporário. A execução hospedada no Linux e o envio ao npm exigem o fluxo do repositório. Repita a validação com amostras de homologação antes de adotar a biblioteca, sobretudo para textos Unicode, formatos personalizados e dados de sistemas anteriores. Consulte os [limites de segurança](SECURITY.md).
