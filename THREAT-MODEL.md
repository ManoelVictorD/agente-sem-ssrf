# Modelo de ameaças: Agente Sem SSRF

## Ativo e fronteira
A ferramenta lê chamadas declaradas de ferramentas de agente (texto não
confiável: pode vir de repo clonado, issue ou página) e confere egress e
argumentos. O ativo é a rede interna e as credenciais da nuvem do dono
do agente; a fronteira é: **nada do texto auditado é executado, avaliado
ou acessado**. Demonstração no navegador com CSP restritiva e
`connect-src 'none'`; CLI só lê arquivos indicados.

## Ameaças tratadas
| Ameaça | Controle | Evidência |
|---|---|---|
| SSRF para metadata/loopback/privado (classe CVE-2026-115499) | Regras R01 a R03 com classificação de IP e nome | `src/lib/ssrf.js`, testes por faixa |
| DNS rebinding e IP codificado | R04: DNS declarado conferido, decimal/hex/octal normalizados | testes de decodificação |
| Redirect para dentro | R05 revalida cada salto declarado | teste de redirect |
| Argument injection e shell | R08/R09: hífen, metacaractere, separador `--` | testes de argumentos |
| Credencial vazando no laudo | R06 mascara senha e token em evidência e relatório | teste de máscara |
| Entrada hostil quebrando o parser | Limite 256 KB, JSON estrito, fuzz 2000 iterações | `scripts/fuzz.mjs` |
| Payload HTML virando marcação | Render só com textContent/createElement, zero innerHTML dinâmico | guarda em teste |
| Bateria desatualizada | Versão, fonte CVE e validade 30 dias com workflow de frescor | `scripts/check-frescor.mjs` |
| Supply chain | Lockfile, Actions por SHA + actions.lock, Dependabot, CodeQL, TruffleHog, Scorecard, zizmor | `.github/workflows/` |
| Clique/acesso indevido ao repositório (detecção) | Canário A49 abaixo | canary-trava |

## N/A por superfície inexistente
Sem back-end, contas, banco, container, modelo de ML ou dados de
usuário: autenticação, RLS, criptografia em repouso e trilhas de
servidor são N/A por superfície inexistente. A trilha opcional da CLI
grava só hash e veredito.

## Cobertura por catálogo (A57 a A64)
- **A57 catálogo de ameaças:** superfície é CLI local somente leitura e
  demonstração estática; linhas de servidor/API/banco são N/A por
  superfície inexistente. Cobertura absoluta não é declarada.
- **A58 ASVS:** L1 aplicável (validação de entrada, limites, saída
  escapada, máscara de credencial); L2/L3 N/A sem sessão ou servidor.
- **A59 LLM/agente/MCP:** núcleo do produto. Audita egress e argumentos
  de ferramentas de agente e MCP remoto (SSRF, rebinding, redirect,
  argument injection) sem executar comando nem acessar URL; veredito é
  regra determinística auditável em `src/lib/ssrf.js`.
- **A60 KEV e inventário:** SBOM CycloneDX no CI, Dependabot, Trivy e
  npm audit cobrem dependências.
- **A61 SLSA/proveniência:** sem release binária pública; SBOM como
  artefato do CI e Actions pinadas por SHA com actions.lock.
- **A62 cloud/K8s/IoT/mobile/desktop:** N/A, só CLI local e web estática.
- **A63 humano:** pessoa sob pressão colando chamadas sem revisar; a
  ferramenta nunca pede senha, explica achado e correção em pt-BR e
  entrega allowlist + validação pós-resolução como correção.
- **A64 detecção/resposta:** `docs/INCIDENT-RESPONSE.md`, uptime horário
  abre issue, canário A49 plantado em 19/12/2026 com trava; cenário
  exercitado número 1 é chamada declarada apontando para metadata,
  coberto por casos embutidos e fuzz, nunca acessado.

## Matriz de testes por camada (A65)
Completa em `docs/MATRIZ-TESTES.md`, com ferramenta real e comando por
camada. Back-end/banco/container/mobile nativo/HIL são N/A por
superfície inexistente.

## Canário A49
Tripwire de detecção plantado em 19/12/2026 (canarytokens.org, sem
navegador): https://vat3zhd34mla3iejwu8xhvhdc.canarytokens.com/ . Qualquer acesso a essa URL alerta o dono. Não acesse
para testar.
