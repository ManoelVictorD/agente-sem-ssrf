# Matriz de testes e camadas

Ferramenta real com comando, nunca menção. N/A só por superfície inexistente.

| Camada | Ferramenta/comando | Estado |
|---|---|---|
| Unidade e adversarial SSRF/injection/prompt | `npm run test` (Vitest) | verde |
| Cobertura com limiar ratchet | `npm run test:coverage` limiar 95/90/85/90 | verde |
| Mutação dirigida com break 100% | `npm run mutation` | verde |
| Fuzz entrada hostil 2000 | `npm run fuzz` | verde |
| Lint + tipos | `npm run lint`, `npm run typecheck` | verde |
| Build | `npm run build` | verde |
| Axe 0 critical/serious 3 viewports | `npm run axe-check` | verde |
| Regressão visual baselines versionadas | `npm run visual-check` | verde, olhado |
| Console silencioso | `scripts/console-check.mjs` + gate visual | verde |
| Performance budget | `npm run perf-budget` | verde |
| Frescor CVE/bateria 30 dias | `npm run check:frescor` | verde |
| innerHTML seguro e UI sem monolito | guarda em teste | verde |
| Estados extremos UI | `tests/estados-ui.test.js` | verde |
| Trava anti-execução e anti-rede | teste de personalidade | verde |
| Segurança CI | CodeQL, Semgrep, Trivy, Gitleaks, TruffleHog, Scorecard, zizmor, SBOM, ZAP, uptime | workflows |
| Canário A49 | canary-trava confere URL em README e THREAT-MODEL | verde |
| Back-end/banco/container/mobile/HIL | N/A superfície inexistente | registrado |
