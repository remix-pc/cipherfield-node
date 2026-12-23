# CipherField Node
MVP de criptografia de campos para Node.js, inspirado no Cripta Java. Este projeto é independente do formato Tink usado por ele.

## Estado
O core oferece AES-256-GCM com nonce aleatório e AAD obrigatório, além de índice cego HMAC-SHA-256 truncado a 16 bytes. Exporta ESM, CommonJS e tipos. Não há dependências de runtime.
O envelope `cf1.` é próprio e NÃO lê `cripta1:`. Não há interoperabilidade Java, migração, ORM, KMS ou criptografia determinística implementados. Não há promessa de paridade com Cripta.
O pacote está `private: true`, não foi publicado e o nome npm ainda não foi verificado. Protótipo: faça revisão criptográfica independente, testes de carga e validação de ameaças antes de produção.

## Uso
Exemplo TypeScript (keyStore é implementado pela aplicação):

    import { createCipherField, type KeyProvider } from 'cipherfield-node';
    const provider: KeyProvider = {
      async getPrimary(purpose) { return keyStore.primary(purpose); },
      async getKey(purpose, id) { return keyStore.get(purpose, id); }
    };
    const cf = await createCipherField(provider);
    const context = JSON.stringify(['Cliente', clienteId, 'email']);
    const encrypted = await cf.encrypt(email, context);
    const plain = await cf.decrypt(encrypted, context);
    const normalized = email.normalize('NFKC').toLowerCase();
    const index = await cf.blindIndex(normalized, 'Cliente.email.v1');

O exemplo mostra a interface, não fornece o keyStore. O contexto deve ser estável e incluir tenant, identidade do registro e campo quando apropriado. Exatamente o mesmo contexto é exigido na leitura; não inclua segredos nele.

## Chaves e rotação
`getPrimary(purpose)` retorna `{ id, key }`; `getKey(purpose, id)` retorna bytes ou undefined. Os propósitos são `encryption` e `index`. Cada chave deve ter 32 bytes aleatórios independentes, persistidos fora do código. IDs públicos são estáveis e usam letras ASCII, números, `_` ou `-` (1 a 64 caracteres). Nunca reutilize um ID para outros bytes.
Na inicialização são validadas as duas primárias, sua separação e o lookup. Na rotação, mantenha chaves antigas disponíveis por ID até terminar a migração. Para índice, use `blindIndex(valor, dominio, idAntigo)` na busca de dados antigos; faça dual-write/busca e reindexação com validação antes do corte. A aplicação gerencia os IDs em uso.

## Contrato e limites
Entradas são strings UTF-8 bem formadas, incluindo string vazia; null/undefined são rejeitados. Valor limitado a 1 MiB; contexto e domínio obrigatórios, até 4096 bytes. Erros de decriptação são genéricos, sem plaintext ou chaves. O envelope contém versão, ID, nonce, ciphertext e tag; AAD vincula a versão, ID e contexto.
O índice é determinístico e revela igualdade e frequência; evite campos de baixa cardinalidade. Normalize de forma explícita, estável e versionada tanto na escrita quanto na busca. Compare candidatos após descriptografar, pois há possibilidade de colisão. O domínio deve separar campos e tenants conforme o modelo.
Use um secret manager, controle de acesso, backup e políticas de rotação. Uma aplicação comprometida pode expor chaves e dados; o pacote não substitui segurança operacional.

## Desenvolvimento
`npm run build` usa a API experimental de remoção de tipos do Node 24; não faz typecheck. `npm test` constrói e roda os testes nativos. O artefato gerado visa Node >=20, mas foi testado aqui apenas em Node 24. `npm run typecheck` requer instalar as devDependencies declaradas; o core foi verificado com TypeScript 5.9.3 e tipos já disponíveis em outro projeto. Nenhum pacote foi instalado automaticamente.
Próximas fases: CI em LTS, testes cruzados Java/Node com uma ponte explícita, extensão Prisma separada, migração com dry-run, backup e rollback, auditoria e validação de nome e licença antes da publicação.

Nonces GCM de 96 bits são aleatórios. Defina uma política global de contagem por chave e gire bem antes de 2^32 operações; a biblioteca não impõe esse limite. Avalie o risco de colisão e o volume combinado de todas as instâncias.
