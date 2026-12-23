# Publicação de cripta-node no npm

## Releases do GitHub

A partir da próxima publicação após a `0.1.3`, o workflow [github-packages.yml](../.github/workflows/github-packages.yml) cria uma Release para cada nova versão pública com tag correspondente. A mesma verificação que detecta a publicação no npm inicia a criação da Release e a cópia para o GitHub Packages em jobs separados. Não é necessário aprovar novamente no GitHub.

O sinal é a disponibilidade pública da versão no npm. Uma publicação direta também será detectada. A tag `vX.Y.Z` deve existir e o `package.json` dessa tag precisa indicar `cripta-node` e a versão exata. O workflow não cria tags, não modifica Releases existentes e deixa os rascunhos intactos. As versões até a `0.1.3` estão fora da automação, inclusive na execução manual.

As notas usam os títulos dos últimos 100 commits sem merge desde a tag ancestral publicada mais recentemente. Uma versão estável usa como referência a última ancestral estável. Escreva títulos claros com prefixos como `feat:`, `fix:`, `docs:`, `perf:` ou `ci:`. Um `!` antes dos dois-pontos destaca mudanças incompatíveis. Os títulos mantêm o idioma original. A Release inclui o comando de instalação, o link da versão no npm e a comparação completa entre tags.

Versões com sufixo como `-beta.1` são marcadas como pré-lançamento. Apenas a versão estável marcada como `latest` no npm é promovida a mais recente. Se faltar uma tag ou a criação falhar, corrija a causa e aguarde a próxima verificação. O modo `verify_only` não publica nada.

## Cópia no GitHub Packages

Após o envio para aprovação, o job `wait-for-approval` consulta a versão exata no npm a cada 30 segundos por até 30 minutos, sem credenciais. Quando a versão fica pública, a conclusão de **Prepare npm release** aciona automaticamente a sincronização pelo evento `workflow_run`. O job não aprova versões. Se a aprovação demorar mais, as verificações periódicas continuam. A conclusão bem-sucedida da CI de um push na `main` também recupera pendências.

Após sua aprovação no npm, o GitHub Actions consulta o registro público a cada dez minutos. O workflow **Mirror approved npm release to GitHub Packages** compara as versões publicadas após a 0.1.1 com todas as versões do GitHub Packages. Ele ignora o marcador de staging e as versões que já existem no destino. Se o envio falhar, a próxima execução tenta novamente. Uma publicação direta no npm também será copiada quando se tornar pública.

Apenas a versão marcada como `latest` no npm recebe essa tag no GitHub. Outras versões recebem a tag `mirror`. Cada arquivo é conferido pelo SHA-512 do npm antes da extração. A aprovação e o 2FA no npm continuam manuais.

O agendamento pode sofrer atrasos e o GitHub pode desativá-lo após 60 dias sem atividade no repositório público. Nesse caso, reative o workflow na aba Actions. Para diagnóstico ou recuperação, execute na `main` sem versão para sincronizar as pendências ou informe uma versão exata. Use `verify_only=true` para conferir sem publicar.

```sh
gh workflow run github-packages.yml --ref main -f version=0.1.1 -f verify_only=true
```

O fluxo baixa a versão exata do npm, confere a origem e preserva o conteúdo de `dist`. Para a 0.1.1 também compara o SHA-256 com o artefato aprovado pela CI. Apenas a cópia recebe o nome `@remix-pc/cripta-node`, o registro `https://npm.pkg.github.com` e um manifesto sem scripts de desenvolvimento. O vínculo com o repositório usa o campo `repository`. Confira a visibilidade nas configurações do pacote após a primeira publicação.

## Registro principal

O pacote é público e sem escopo. A primeira versão exige uma ação manual do mantenedor. O workflow **Prepare npm release** gera por padrão apenas um artefato do GitHub Actions. Nenhum workflow aprova uma publicação.

## Conferir o pacote

Use Node.js 24.8 ou superior, npm 11.15 ou superior, Java 21 e Maven. Parta de um checkout limpo e confira a versão e a URL do repositório em `package.json`.

```sh
npm ci
npm run typecheck
npm test
node interop/check.mjs
npm audit
npm pack --dry-run
npm pack
```

Confira se o arquivo contém apenas o manifesto, README, licença e as saídas ESM, CommonJS e declarações em `dist`. O script `prepack` recompila o pacote localmente. A CI testa os arquivos compilados, empacota sem recompilar e instala o arquivo em um diretório temporário.

## Primeira versão

1. Confirme a disponibilidade e a titularidade do nome no [registro npm](https://www.npmjs.com/package/cripta-node). Verifique se a versão ainda está livre. Um erro de rede ou de autenticação não confirma disponibilidade.
2. Configure a [autenticação de dois fatores](https://docs.npmjs.com/configuring-two-factor-authentication/). Confira o usuário com `npm login` e `npm whoami`.
3. Selecione a tag da versão no workflow **Prepare npm release** e mantenha `stage` desmarcado. Baixe o artefato `cripta-node`, extraia o ZIP e revise o conteúdo do arquivo `.tgz`.
4. Compare o SHA-256 com o registro do teste de instalação na CI. Após autorização para publicar, o mantenedor executa `npm publish ./cripta-node-0.1.0.tgz --access public` com 2FA, ajustando a versão. Essa ação torna o pacote público. Evite o staging de um nome inédito, que cria um marcador público antes da aprovação.
5. Confira a versão publicada em um consumidor limpo. Se houver falha, suspenda novas liberações e prepare uma nova versão para revisão.

## Próximas versões

Configure [Trusted Publishing](https://docs.npmjs.com/trusted-publishers/) no npm para o repositório indicado em `repository.url`, o arquivo `release.yml` e o ambiente GitHub `npm`. Autorize apenas a operação de staging. Proteja esse ambiente com revisores e restrinja as tags de release. O job usa OIDC sem token npm persistente.

Na `main`, aumente a versão em `package.json` e faça push. Para manter o lockfile sincronizado, use por exemplo

```sh
npm version patch --no-git-tag-version
git add package.json package-lock.json
git commit -m "chore: preparar próxima versão"
git push origin main
```

A [CI](../.github/workflows/ci.yml) compara as versões antes e depois do push inteiro. Se a versão aumentar e todos os testes passarem, o job `tag-and-stage` cria `vX.Y.Z` no commit testado e dispara **Prepare npm release** nessa tag com `stage=true`. O workflow testa o pacote e envia o arquivo para aprovação no npm. Pré-lançamentos usam `next` e versões estáveis usam `latest`. A aprovação permanece manual.

Pushes sem alteração de versão, pushes forçados e pull requests não iniciam envios. Versões inválidas ou regressivas falham na comparação. A automação ignora versões já públicas e nunca move tags existentes.

Se a CI falhar por um erro temporário, repita a execução original. Se o envio já tiver uma execução em **Prepare npm release**, confira `npm stage list cripta-node` antes de repetir o job que falhou. Se precisar corrigir o código em outro commit sem aumentar a versão, confira a CI desse commit e a ausência de uma tag anterior antes de criar a tag manualmente e executar **Prepare npm release** nela com `stage` marcado.

## Aprovação manual

No [fluxo de revisão do npm](https://docs.npmjs.com/staged-publishing/), localize o envio com `npm stage list cripta-node`. Use `npm stage view <id>` e `npm stage download <id>` para conferir a versão e comparar o SHA-512 com o arquivo da CI. Interrompa se houver divergência. Apenas o mantenedor autorizado deve executar `npm stage approve <id>` e confirmar com 2FA. Confira a versão e a integridade com `npm view cripta-node@0.1.0 version dist.integrity`, substituindo a versão publicada.
