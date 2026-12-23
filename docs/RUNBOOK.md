# Runbook

CI vermelho: ler o job, corrigir na mesma passada, reauditar. Pages fora: workflow pages e uptime. Bateria vencida: atualizar fonte e validade em `src/lib/ssrf.js` e `scripts/frescor-dados.json`.

## Subida da demonstração

Instalar com `npm ci`, gerar a página com `npm run build` e servir com
`node scripts/serve.mjs 4173`. O validador de destinos mora em
`src/lib/ssrf.js`; qualquer mudança nele exige `npm run test` verde e
a bateria de casos de redirecionamento e DNS rebinding revisada antes
de publicar no Pages pelo workflow do repositório.

## Saúde e sinais

Saúde é a demonstração abrindo sem erro de console, o workflow de
uptime verde e a suíte completa passando: `npm run console-check` e
`npm run test:coverage`. Frescor vencido em
`scripts/frescor-dados.json` reprova de propósito e pede reconferência
da fonte citada, nunca só esticar a validade.

## Diagnóstico de falha

CI vermelho: ler o job, reproduzir local com o mesmo comando e
corrigir na mesma passada. Destino que deveria bloquear e passou:
adicionar o caso à bateria de testes de `src/lib/ssrf.js` antes da
correção, com o sintoma exato, para a trava nascer provada. Pages fora
do ar: conferir o workflow pages e o uptime antes de mexer no código.

## Rollback

Reverter o commit no GitHub e republicar o Pages pelo workflow; a CLI
volta junto com o código-fonte. Sem banco nem migração, nada de dado do
usuário é tocado. Depois do retorno, confirmar demonstração abrindo,
console limpo e suíte verde no commit restaurado, registrando causa e
correção no CHANGELOG antes de nova publicação.

## Escalação e papéis

Quem mantém é o dono do repositório. Dúvida e defeito comum vão para
issue com o template; falha de segurança nunca em issue pública, segue
o canal privado do SECURITY.md. Incidente relevante fechado ganha
postmortem sem culpa com dono e prazo no CHANGELOG.
