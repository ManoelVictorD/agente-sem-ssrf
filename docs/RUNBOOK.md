# Runbook do agente-sem-ssrf

Aqui se audita para onde a ferramenta de um agente está ligando: o JSON
das chamadas declaradas é analisado localmente, sem acessar URL alguma,
e cada destino recebe veredito pelas regras R01 a R12. Metadata de
nuvem, loopback, rede privada, DNS rebinding e redirect para dentro são
os sintomas que este runbook trata.

## Subida e publicação

Instale com `npm ci`, gere a página com `npm run build` e sirva com
`node scripts/serve.mjs 4173` para conferir antes de publicar. O
validador de destinos vive em `src/lib/ssrf.js`; mexer nele pede
`npm run test` verde e a bateria de redirecionamento e rebinding
revisada caso a caso. A publicação sai pelo workflow de Pages do repo.

## Saúde do serviço

Três sinais dizem se está tudo de pé: a demonstração abre sem erro de
console (`npm run console-check`), a suíte completa passa
(`npm run test:coverage`) e o workflow de uptime segue verde. A bateria
versionada tem validade de 30 dias registrada em
`scripts/frescor-dados.json`; vencida, ela reprova no CI até a fonte
dos casos ser reconferida e a validade renovada com data nova.

## Diagnóstico de destino que vazou

Destino interno que deveria bloquear e passou é o incidente central
deste projeto. Reproduza com o JSON exato da chamada, anote qual regra
de R01 a R12 deveria ter pegado e adicione o caso à bateria de testes
de `src/lib/ssrf.js` antes de corrigir o validador. Pages fora do ar se
diagnostica pelo workflow pages e pelo uptime, sem tocar no validador.
CI vermelho: leia o job, rode o mesmo comando local e corrija na
mesma passada, reauditando o que o job apontou.

## Rollback

Reverta o commit no GitHub e republique o Pages pelo workflow; a CLI
volta junto com o código-fonte, porque não há banco nem migração e
nenhum dado do visitante é guardado. No estado restaurado, confirme a
demonstração abrindo, o console limpo e a suíte verde, e registre
causa e correção no CHANGELOG antes de publicar de novo.

## Escalação

Quem responde pelo repo é o seu dono. Defeito comum e dúvida de
veredito vão para issue com o template, com o JSON da chamada mascarado.
Destino interno liberado, credencial em URL aceita ou argument
injection que passou são falha de segurança: relato privado pelo
SECURITY.md, nunca issue pública. Fechado um incidente relevante, o
postmortem sem culpa fica no CHANGELOG, com dono e prazo nomeados.
