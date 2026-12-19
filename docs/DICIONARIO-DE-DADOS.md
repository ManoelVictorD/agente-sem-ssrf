# Dicionário de dados

| Campo | Tipo | Regra |
|---|---|---|
| allowlistHosts | lista de hosts | únicos destinos públicos permitidos |
| chamadas[].nome | texto | identificação da ferramenta |
| chamadas[].url | texto | destino declarado, nunca acessado |
| chamadas[].args | lista | argv declarado, primeiro item é o subcomando |
| chamadas[].redirects | lista de URLs | saltos declarados, revalidados |
| chamadas[].dns | mapa host para IP | resolução declarada, conferida contra faixas internas |
| veredito | protegido/atencao/exposto/critico | pior severidade manda |
| nota | 0 a 100 | 100 menos peso dos achados |
