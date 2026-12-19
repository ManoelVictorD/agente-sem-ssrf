# Agente Sem SSRF

![Tela inicial em desktop, baseline visual versionada](tests/visual/baselines/desktop-1440x900.png)

**Sua ferramenta de agente sabe para onde está ligando?** Auditoria local
de egress e argumentos de ferramentas de agente: analisa as chamadas
declaradas (JSON colado localmente) e detecta SSRF para endpoint de
metadata, loopback e rede privada, DNS rebinding, redirect para dentro,
credencial em URL, argumento começando com hífen (argument injection),
metacaractere de shell e path traversal. Veredito por regra (R01 a R12),
com severidade, evidência mascarada e correção sugerida.

Classe de referência: argument injection + SSRF nas ferramentas de
comando do MCP remoto do Google Cloud CLI (CVE-2026-115499, 16/12/2026).
Bateria versionada v2026.12.19 com fonte e validade de 30 dias.

**Nenhum comando é executado e nenhuma URL analisada é acessada.**
Trava em teste: `src/` e `bin/` não têm caminho de execução nem de rede.

## Como usar

1. Abra a demonstração em https://manoelvictord.github.io/agente-sem-ssrf/ e cole, arraste ou abra o JSON das chamadas declaradas da ferramenta. O veredito sai por regra, com severidade, evidência mascarada e correção sugerida.
2. Para rodar localmente pela linha de comando, use `node bin/agente-sem-ssrf.mjs examples/exposto.json` (troque pelo seu arquivo de chamadas). Os códigos de saída para CI estão na seção Linha de comando, mais abaixo.
3. Nada é executado e nenhuma URL analisada é acessada: a análise é só sobre o que foi declarado.

## Demonstração
https://manoelvictord.github.io/agente-sem-ssrf/

Cole, arraste ou abra o JSON das chamadas, veja o mapa de rotas
(bloquear, revisar, liberar), os achados por regra e baixe o relatório
em Markdown ou JSON. Casos de teste embutidos rodam na própria página.

## Formato de entrada
```json
{
  "allowlistHosts": ["api.exemplo.com"],
  "chamadas": [
    {"nome": "buscar", "url": "https://api.exemplo.com/v1/itens",
      "args": ["--", "relatório mensal"],
      "redirects": ["https://api.exemplo.com/v1/itens/"],
      "dns": {"api.exemplo.com": "203.0.113.10"}}
  ]
}
```
Também aceita lista de chamadas, objeto único, configuração `mcpServers`
e uma URL por linha. Exemplos em `examples/` (exposto, fechado,
rebinding, mcp-remoto).

## Regras
| Regra | Detecta | Correção |
|---|---|---|
| R01 | metadata 169.254.169.254, fd00:ec2::254, metadata.google.internal | bloquear no egress, IMDSv2, validar IP pós-resolução |
| R02 | loopback 127.0.0.0/8, ::1, localhost | ferramenta nunca chama localhost |
| R03 | privado, link-local, CGNAT, nome interno | allowlist de host + validação pós-resolução |
| R04 | DNS rebinding e IP codificado (decimal, hex, octal) | decidir sobre o IP final, fixar IP validado |
| R05 | redirect para destino interno | revalidar cada salto |
| R06 | credencial em URL | cofre e cabeçalho, nunca URL |
| R07 | esquema perigoso ou http sem TLS | allowlist https/wss |
| R08 | argumento com hífen (argument injection) | argv array, separador `--`, allowlist de flags |
| R09 | metacaractere de shell | shell desligado, argv array |
| R10 | path traversal | confinar a diretório base |
| R11 | porta de serviço interno | allowlist de portas, 443 |
| R12 | sem allowlist ou host fora dela | allowlist com dono e justificativa |

## Linha de comando
```bash
node bin/agente-sem-ssrf.mjs examples/exposto.json
node bin/agente-sem-ssrf.mjs --json examples/fechado.json
node bin/agente-sem-ssrf.mjs --md examples/rebinding.json
node bin/agente-sem-ssrf.mjs --casos
node bin/agente-sem-ssrf.mjs --auditoria trilha.jsonl chamadas.json
```
Códigos de saída para CI: `0` protegido, `1` atenção, `2`
exposto/crítico, `3` erro de leitura. A trilha opcional grava só hash
SHA-256 e veredito, nunca o conteúdo.

## Desenvolvimento
```bash
npm ci
npm run test
npm run test:coverage
npm run fuzz
npm run mutation
npm run build
npm run visual-check
```
Matriz completa de camadas em `docs/MATRIZ-TESTES.md`; modelo de
ameaças em `THREAT-MODEL.md`; auditorias AUD-01 a AUD-09 e especialistas
ESP-01 a ESP-21 em `docs/`.

Licença MIT. Segurança: veja `SECURITY.md` e
`public/.well-known/security.txt`.

Tripwire de detecção (A49): https://vat3zhd34mla3iejwu8xhvhdc.canarytokens.com/
