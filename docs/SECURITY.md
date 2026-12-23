# Segurança do cripta-node

## Revisão defensiva de 23 de dezembro de 2026

O comando `npm audit` consultou o registro npm com o lockfile do projeto, incluindo dependências de desenvolvimento. A consulta retornou zero vulnerabilidades conhecidas. Repita a verificação em cada versão. O resultado cobre os avisos disponíveis para as dependências e não certifica o código, o sistema operacional ou o runtime.

O Node local 24.21.0 é anterior às [correções de dezembro](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases), que incluíram atualizações do OpenSSL. Use o patch mais recente de uma [linha LTS mantida](https://nodejs.org/en/about/previous-releases) compatível com o pacote. A versão mínima em `engines` indica disponibilidade das APIs. Não se demonstrou impacto específico desses avisos no pacote.

Antes de produção, faça revisão independente da integração com Tink, teste restauração de backups e dimensione a carga de autenticação e rotação. Valide o artefato segundo o [guia de publicação](PUBLISH.md). Os vetores de teste contêm segredos públicos de exemplo. Nunca os use para dados reais.

## Chaves e isolamento

- Gere um conjunto independente por finalidade. Use `Keyset.toEncryptedJSON(master)` e guarde a chave mestra separadamente, com controle de acesso e cópia de recuperação. O contexto autenticado da proteção é `cripta-keyset:<finalidade em minúsculas>`. A aplicação deve isolar ambientes e tenants.
- `EnvKeyProvider.from()` lê `CRIPTA_MASTER_KEY` em Base64 padrão de 32 bytes e `CRIPTA_<FINALIDADE>_KEYSET`. Com `CRIPTA_KMS_URI`, forneça um `KeysetProtector` próprio. O adaptador é síncrono. Para KMS assíncrono, prepare os conjuntos antes de criar o provedor estático.
- Restrinja `CRIPTA_ALLOW_CLEARTEXT_KEYSET=true` ao desenvolvimento local. `fromJSON`, `toCleartextJSON`, `encodeKeyset`, `decodeKeyset`, `entries`, `primary` e `get` dão acesso a material secreto. Evite logs, serialização em telemetria e dumps de memória. JavaScript não garante apagar todas as cópias.
- O leitor aceita até 1.024 chaves habilitadas, com IDs positivos de 32 bits e parâmetros padrão do Cripta. O formato binário cobre a ordem canônica dos campos protobuf gerados pelo Tink Java. Conjuntos com entradas desativadas ou destruídas, parâmetros personalizados ou campos binários extras são recusados.
- `rotate()` devolve um novo conjunto e mantém as chaves antigas. Persista a nova versão atomicamente e distribua as chaves de leitura antes de trocar as gravações. Reprocesse dados e índices, confira as leituras e mantenha recuperação testada antes de usar `onlyPrimary()`. A remoção pode tornar dados antigos irrecuperáveis.

## Campos, índices e senhas

Inclua no contexto autenticado os identificadores estáveis necessários para impedir troca entre registros, campos e tenants. Índices cegos e criptografia determinística revelam igualdade dentro do mesmo domínio. Evite valores com poucas possibilidades, aplique limites às buscas e confirme o dado recuperado antes de autorizar ações.

`PasswordHasher` usa Argon2id v19 com salt de 16 bytes, memória de 19.456 KiB, duas passagens, paralelismo 1 e saída de 32 bytes por padrão. O pepper opcional entra como segredo do Argon2, conforme Password4j. Guarde-o separado do banco. Após uma verificação bem-sucedida, consulte `needsRehash` para atualizar parâmetros antigos.

O leitor limita cada hash a 262.144 KiB, dez passagens, oito vias e 96 bytes de saída. Valores acima desses limites são rejeitados, inclusive os gerados por configurações Java personalizadas. Limite o tamanho da requisição, a taxa de tentativas e a concorrência no servidor. Múltiplas verificações simultâneas somam o consumo de memória.
