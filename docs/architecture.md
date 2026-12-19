# Arquitetura

- `src/lib/ssrf.js`: núcleo puro (classificação de host/IP, regras R01 a R12, leitura de entrada, auditoria, casos, relatório). Sem rede, sem execução.
- `src/main.js`: interface, render só com textContent.
- `bin/agente-sem-ssrf.mjs`: CLI sobre o mesmo núcleo, códigos 0/1/2/3.
- `scripts/`: gates (fuzz, mutação, visual/axe/console, frescor, performance).
