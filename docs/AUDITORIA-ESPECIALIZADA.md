# Auditoria especializada: AUD-01 a AUD-09

Vereditos de nascimento (19/12/2026), amarrados ao HEAD publicado.

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 Design/personalidade | PASSA | Posto de fronteira, papel quadriculado, verde terminal, lima, vermelho de bloqueio; sem Armadaine; teste trava |
| AUD-02 Layout visual | PASSA | Screenshots 1440/768/390 olhados, zero sobreposição/corte/overflow, baselines versionadas |
| AUD-03 UX/navegação | PASSA | Colar, auditar, corrigir, baixar; exemplos de um clique; casos embutidos |
| AUD-04 Acessibilidade/performance | PASSA | Axe 0 critical/serious, foco visível, budget verde |
| AUD-05 Front-end | PASSA | textContent, console zero, sem monolito |
| AUD-06 Back-end/API/dados/segurança | PASSA | Sem servidor; parser com limite, máscara de credencial, trava anti-execução e anti-rede |
| AUD-07 Full-stack | PASSA | Mesmo núcleo CLI e demo, exemplos com mesmo veredito |
| AUD-08 Arsenal/referências | PASSA | `docs/ARSENAL-2026-12-19.md` |
| AUD-09 Cético independente | PASSA | `docs/TESTE-ADVERSARIO.md`: metadata codificado, rebinding, prompt no nome, nada executa nem acessa |

## Matriz A108
Baseline aplicável conforme superfície; N/A só sem superfície (back-end, banco, container, ML). Nenhum item aplicável fora.

## Auditoria especializada — 2026-12-21 (AUD-04, CLS)

- Erro confirmado servindo a interface local (1440/768/390): CLS 0,141 / 0,148 / 0,297 — `#app` nascia vazio e o rodapé visível saltava quando o JS montava o estado inicial.
- Correção na mesma passada: reserva de uma tela inteira para `#app` (`min-height:100vh/100svh`) em `src/styles.css`; rodapé fica fora da primeira tela até o conteúdo real ocupar o espaço, sem esconder conteúdo. Identidade e interação preservadas.
- Re-medição local pós-correção (1440/768/390, mesma rota): CLS 0,000 / 0,000 / 0,000, overflow horizontal 0, nenhum erro de console novo, screenshots nos 3 tamanhos olhados.
- Regressão nomeada pelo erro: `tests/regressao-cls-rodape-2026-12-21.test.js`. Suíte: vitest local 63/63; CI do HEAD resultante é o gate final.

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 Design/personalidade | Mantido (base 04:40 de 2026-12-21) | Sem mudança de identidade nesta correção |
| AUD-02 Layout visual | Mantido (base 04:40 de 2026-12-21) | Screenshots 1440/768/390 pós-correção olhados, overflow 0 |
| AUD-03 UX/navegação | Mantido (base 04:40 de 2026-12-21) | Interação inalterada |
| AUD-04 Acessibilidade/performance | PASSA | CLS 0,000/0,000/0,000 pós-correção (antes 0,141 / 0,148 / 0,297), regressão `tests/regressao-cls-rodape-2026-12-21.test.js` |
| AUD-05 Front-end/console | Mantido (base 04:40 de 2026-12-21) | Nenhum erro de console novo na re-medição |
| AUD-06 Back-end/dados/segurança | Mantido (base 04:40 de 2026-12-21) | Sem mudança de contrato/dado |
| AUD-07 Full-stack | Mantido (base 04:40 de 2026-12-21) | Fluxo principal inalterado |
| AUD-08 Arsenal aplicado | Mantido (base 04:40 de 2026-12-21) | Correção segue a causa provada de CLS (reserva/pré-renderização) |
| AUD-09 Cético independente | Mantido (base 04:40 de 2026-12-21) | Re-medição independente pós-correção contra o erro nomeado |
