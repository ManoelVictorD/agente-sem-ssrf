# Especialistas por disciplina: ESP-01 a ESP-21

Vereditos de nascimento registrados em 19/12/2026, amarrados ao HEAD
auditado `fe747ebdc3859ff2e38695988bc29aba3cb5f0c1` (main). Cada
disciplina segue a cadeia referência, decisão e evidência: a referência
é a prática ou fonte adotada, a decisão é o que foi aplicado neste
repositório e a evidência é o arquivo, teste ou workflow que prova a
aplicação nesse HEAD. N/A só por superfície inexistente, com o motivo
na própria linha. Este registro foi completado após a auditoria
recorrente apontar a ausência da cadeia referência, decisão e evidência
neste documento; nenhuma outra alteração de código acompanha a
correção, e a reauditoria no HEAD resultante confere o fechamento.

| ESP | Disciplina | Veredito | Referência | Decisão | Evidência |
|---|---|---|---|---|---|
| ESP-01 | Produto | PASSA | CVE-2026-115499 (MCP remoto, 16/12/2026) | Auditar egress e argumentos declarados antes da execução, dor real de quem expõe ferramenta de agente | `docs/PRODUTO.md`, regras R01 a R12 em `src/lib/ssrf.js`, 8 casos embutidos |
| ESP-02 | Arquitetura | PASSA | Núcleo puro compartilhado (ADR 0001) | Mesmo núcleo determinístico para CLI e demonstração, sem rede e sem execução | `docs/architecture.md`, `docs/adr/0001-registro-de-decisoes.md`, `bin/agente-sem-ssrf.mjs` |
| ESP-03 | UX/UI | PASSA | Identidade própria com design system | Posto de fronteira de rede, tokens próprios, hierarquia e respiro, sem paleta Armadaine | `docs/DESIGN.md`, tokens em `src/styles.css`, `tests/design-personalidade.test.js` |
| ESP-04 | Front-end | PASSA | Render seguro e console silencioso | Render só com textContent, CSP com connect-src none, gate de console zero | `src/main.js`, `scripts/console-check.mjs`, workflow de CI |
| ESP-05 | Back-end/API | N/A | Superfície inexistente: sem servidor nem API própria | Nada a auditar em back-end; a entrada é JSON declarado processado localmente | `docs/architecture.md`, `docs/SLO.md` |
| ESP-06 | Dados/BI | N/A | Superfície inexistente: sem dados de usuário nem banco | Bateria de regras versionada com frescor de 30 dias no lugar de pipeline de dados | `scripts/frescor-dados.json`, `scripts/check-frescor.mjs`, `docs/DICIONARIO-DE-DADOS.md` |
| ESP-07 | Mobile | PASSA | Responsivo com baseline visual | Layout até 390x844, alvos de 44px, safe-area, sem overflow horizontal | `docs/MOBILE.md`, baseline `tests/visual/baselines/mobile-390x844.png` |
| ESP-08 | Desktop | PASSA | CLI Node 24 como superfície desktop | Binário local com códigos de saída 0/1/2/3 e relatórios JSON e Markdown | `bin/agente-sem-ssrf.mjs`, campo bin do `package.json`, `examples/` |
| ESP-09 | IoT | N/A | Superfície inexistente: sem hardware nem firmware | Nenhum dispositivo envolvido; auditoria é de software local | `docs/architecture.md` |
| ESP-10 | Cloud/DevOps | PASSA | GitHub Pages e workflows mínimos com permissão mínima | Deploy por workflow, actions fixadas por SHA, timeouts e permissions por job | `.github/workflows/pages.yml`, `.github/workflows/actions.lock`, `.github/workflows/ci.yml` |
| ESP-11 | Segurança ofensiva | PASSA | OWASP SSRF Prevention, CWE-918 e CWE-88 | Regras adversariais contra metadata, loopback, rede privada, rebinding, redirect interno e argument injection | `docs/ARSENAL-2026-12-19.md`, `docs/TESTE-ADVERSARIO.md`, `tests/ssrf.test.js` |
| ESP-12 | AppSec defensiva | PASSA | Defesa em profundidade no cliente | CSP restritiva, máscara de credencial em URL, trava anti-execução e anti-rede provada em teste | `index.html`, `THREAT-MODEL.md`, `tests/design-personalidade.test.js` |
| ESP-13 | LGPD/governança de IA Aplicada | PASSA | LGPD e minimização de dados | Processamento 100% local, sem coleta, sem envio, sem modelo próprio decidindo veredito | `PRIVACY.md`, `docs/ADVERSARIAL-IA.md`, `docs/TESTES-ADVERSARIAIS-IA.md` |
| ESP-14 | QA | PASSA | Matriz de camadas com ferramenta real | Unidade, cobertura com limiar, mutação com break, fuzz, axe, regressão visual e console, cada um com comando | `docs/MATRIZ-TESTES.md`, scripts em `package.json`, `tests/` |
| ESP-15 | Performance | PASSA | Orçamento de performance medido | Budget de bytes executável no gate, sem regressão silenciosa | `scripts/perf-budget.mjs`, `scripts/perf-budget.json`, `lighthouserc.json` |
| ESP-16 | Acessibilidade | PASSA | WCAG AA com axe nos três viewports | Contraste AA, foco visível, alvos de 44px, axe sem critical nem serious | `scripts/visual-check.mjs`, `docs/DESIGN.md`, baselines em `tests/visual/baselines/` |
| ESP-17 | Código limpo | PASSA | Lint e tipos como gate | Lint próprio, typecheck estrito e formatação verificados em CI | `scripts/lint-real.mjs`, `tsconfig.json`, `scripts/format-check.mjs` |
| ESP-18 | Docs/DX | PASSA | Documentação executável e exemplos reais | README com uso, exemplos que rodam na CLI e guias de operação | `README.md`, `examples/exposto.json`, `examples/fechado.json`, `docs/RUNBOOK.md` |
| ESP-19 | Supply chain | PASSA | Lockfile, SHA pinning e SBOM | Dependências travadas, actions por SHA, SBOM CycloneDX e SPDX, Dependabot com cooldown | `package-lock.json`, `.github/dependabot.yml`, jobs de SBOM em `ci.yml` e `release.yml` |
| ESP-20 | Observabilidade | PASSA | Trilha verificável e uptime | Auditoria com trilha por hash na CLI e uptime horário que abre issue | `bin/agente-sem-ssrf.mjs`, `.github/workflows/uptime.yml`, `docs/SLO.md` |
| ESP-21 | ML/IA Aplicada | PASSA | Auditoria de agente sem modelo próprio | O produto audita ferramentas de agente com regras determinísticas; nenhum modelo gera o veredito | `docs/ADVERSARIAL-IA.md`, `.github/workflows/adversarial-ia.yml`, `tests/fixtures-adversarial-ia.json` |

## Re-verificação

Departamento reprovado corrige na mesma frente até aprovar: a falha
apontada foi só a ausência da cadeia referência, decisão e evidência
amarrada ao HEAD neste documento (os 21 vereditos já existiam). A
correção é este registro; o fechamento se prova com a auditoria
recorrente restrita a este repositório retornando zero NAO_PASSA no
HEAD resultante, CI verde nesse HEAD e Pages respondendo 200.

## ESP-16 Acessibilidade: cores forçadas (2026-12-22)

- Veredito: PASSA. Suporte real a `@media (forced-colors: active)` em
  `elevacao-a11y.css`, folha que a interface já carrega, sem redesenho e sem tocar
  na identidade fora desse modo.
- Critério: borda em `CanvasText`, fundo `Canvas`, link `LinkText`,
  botão `ButtonFace`/`ButtonText`, campo `Field`/`FieldText`, foco
  `:focus-visible` com contorno de 3px em `Highlight`, estado atual e
  selecionado com contorno `Highlight`, desabilitado em `GrayText`,
  selo/status/alerta com borda própria para nenhuma informação depender
  só de cor de fundo, e `canvas`/`svg`/`img` com
  `forced-color-adjust: auto`. Nenhum `forced-color-adjust: none`: a
  paleta escolhida pela pessoa nunca é anulada.
- Gate executável: `tests/forced-colors-esp16.test.js` cobra a media query, o foco visível em
  `Highlight`, as cores do sistema e a ligação da folha na página, na
  suíte de testes que o CI já executa. Remover o bloco reprova o CI.
- Prova de render: Chromium headless local com emulação
  `forced-colors: active` via CDP sobre a página real do repositório,
  com `matchMedia` ativo e estilos computados conferidos; números e
  HEAD final no relatório da passada de 2026-12-22 16:30, frente B.

## ESP-17 Código limpo: knip como gate (2026-12-23)

- Veredito: PASSA. Código morto e dependência sem uso viraram gate
  executável: knip 6.57.0 fixado em devDependencies, configuração em
  `knip.json` com as entradas reais do projeto, script `npm run knip` e
  passo próprio no CI (`.github/workflows/ci.yml`) que reprova em
  qualquer achado. Gate rodado localmente com dependências instaladas
  antes do commit.
- Achados da primeira rodada e destino de cada um: 1 dependência apontada, axe-core, carregada fora de import em scripts/visual-check.mjs, exceção nomeada em ignoreDependencies. 1 export morto, CASOS em src/lib/ssrf.js, com uso interno mantido e export removido.
- Exceção nomeada na configuração, quando existe, é só para dependência
  carregada fora de import (leitura do arquivo em `node_modules` ou
  `requireTools`), uso real que o knip não enxerga. Nenhum achado foi
  silenciado sem justificativa e o gate não foi enfraquecido.

## ESP-20, runbook no detector endurecido (2026-12-23)

Veredito: aprovado após correção. O `docs/RUNBOOK.md` foi completado
na passada especialistas ESP-15 a ESP-21 de 2026-12-23 com os cinco
temas de operação, subida, saúde, diagnóstico, rollback e escalação,
com comandos e caminhos reais desta stack, preservando o conteúdo
válido anterior. Verificação local pela função `runbook_operacao_ok`
do detector endurecido antes do push, sem tema faltante.
