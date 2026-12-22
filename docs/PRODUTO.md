# Produto

Auditoria local de egress e argumentos de ferramentas de agente (SSRF e argument injection, classe CVE-2026-115499). Entrada: JSON de chamadas declaradas. Saída: veredito por regra R01 a R12, nota, mapa de rotas, correção sugerida e relatório exportável. Nunca executa comando nem acessa a URL analisada.

## Árvore de oportunidade e solução (OST)

Método de Teresa Torres (Product Talk), baseline A131, registrado em
2026-12-22 na passada ESP-01. Este documento ainda não nomeava North
Star; ela fica registrada aqui a partir da tarefa declarada acima,
como definição registrada e sem telemetria: auditorias locais
concluídas com veredito por regra lido até a correção sugerida, sem
executar comando e sem acessar URL analisada. Resultado buscado:
quem expõe ferramenta de agente descobre, antes de publicar, se uma
chamada declarada alcança metadata, loopback ou rede privada, ou se
um argumento vira injeção, com evidência mascarada e correção.

Oportunidades do cliente, derivadas da dor documentada:

1. A ferramenta declara uma URL inocente, mas redirect ou DNS
   rebinding leva a chamada para dentro da rede.
2. Argumento começando com hífen, metacaractere de shell ou path
   traversal transforma parâmetro do modelo em comando.
3. Testar de verdade executando a chamada é justamente o risco: a
   auditoria não pode virar o ataque que ela procura.

Soluções comparadas para a oportunidade principal (a primeira):

| Solução | Como atacaria | Decisão e motivo |
|---|---|---|
| Auditoria local sobre o JSON declarado, com regras R01 a R12, mapa de rotas e correção sugerida (adotada) | Analisa allowlist, URL, redirects, DNS declarado e argumentos sem rede e sem execução, com trava em teste | Adotada: encontra o egress perigoso antes da publicação sem criar superfície nova |
| Scanner ativo que chama as URLs e roda os comandos em sandbox | Executar cada chamada e observar para onde ela vai | Descartada: exige executar entrada não confiável, o oposto da promessa; sandbox mal configurada vira o incidente |
| Checklist manual de revisão de ferramentas MCP | Lista de perguntas para a pessoa conferir cada ferramenta | Descartada como solução única: depende de atenção e não enxerga redirect encadeado nem argumento injetado em JSON grande; continua como complemento |

Teste de suposição antes da próxima evolução: a suposição mais
arriscada é que o mapa de rotas (bloquear, revisar, liberar) faz a
pessoa corrigir a chamada em vez de só olhar a nota. Antes de ampliar
a bateria de regras, testar com o exemplo exposto já embutido em
sessões acompanhadas. Limiar declarado como hipótese, antes do
teste: pelo menos 8 de 10 participantes apontam a chamada que deve
ser bloqueada e a correção correspondente sem ajuda. Abaixo disso,
corrige-se a explicação do veredito antes de adicionar regra nova.

## Classificação de Kano das funcionalidades

Método de Kano e outros (1984), baseline A158. Origem desta
classificação: hipótese registrada com evidência do README e do
código, sem amostra de usuários; nenhum coeficiente de satisfação ou
de insatisfação é afirmado, e coeficientes só entram quando houver
amostra com o par de perguntas funcional e disfuncional. Regra de
decisão: funcionalidade obrigatória incompleta reprova o lançamento;
indiferente e reversa não entram sem justificativa registrada neste
documento.

| Funcionalidade | Classe | Justificativa |
|---|---|---|
| Nunca executar comando nem acessar a URL analisada, com trava em teste | Obrigatória | Se a auditoria executa, ela é o vetor; sem isso não há produto |
| Veredito por regra R01 a R12 com severidade e evidência mascarada | Obrigatória | Nota sem regra e sem evidência não sustenta bloquear uma ferramenta |
| Detecção de metadata, loopback, rede privada, DNS rebinding e redirect para dentro | Obrigatória | É o SSRF da classe de referência; faltar um caminho deixa o egress aberto |
| Correção sugerida por achado e mapa de rotas bloquear, revisar, liberar | Desempenho | Quanto mais acionável a saída, mais rápido a chamada é consertada |
| Linha de comando com códigos de saída para CI | Desempenho | Quem integra no pipeline barra a regressão sem abrir a página |
| Casos de teste embutidos rodando na própria página | Atrativa | Mostra o veredito em segundos, antes de a pessoa montar o próprio JSON |
| Relatório exportável em Markdown ou JSON | Atrativa | Vira evidência anexável à revisão da ferramenta sem trabalho manual |
| Modo ativo que testa a URL de verdade para confirmar | Reversa | Acessar a URL analisada quebra a promessa central e pode disparar o ataque; fora, sem justificativa que supere esse custo |
| Conta com histórico de auditorias na nuvem | Indiferente | Guardar JSON de chamadas fora da máquina não melhora o veredito e ainda concentra dado sensível; fora até haver evidência de demanda |
