#!/usr/bin/env node
/**
 * agente-sem-ssrf: CLI local de auditoria de egress e argumentos de
 * ferramentas de agente. Le JSON de chamadas declaradas, aplica as
 * regras R01 a R12 e entrega laudo em pt-BR. NUNCA executa comando e
 * NUNCA acessa a URL analisada: so le texto declarado.
 * Uso:
 *   node bin/agente-sem-ssrf.mjs <chamadas.json> [outro.json...]
 *   node bin/agente-sem-ssrf.mjs --json <chamadas.json>
 *   node bin/agente-sem-ssrf.mjs --md <chamadas.json>
 *   node bin/agente-sem-ssrf.mjs --casos
 * Códigos: 0 protegido, 1 atenção, 2 exposto/crítico, 3 erro.
 */
import { createHash } from 'node:crypto';
import { appendFileSync, readFileSync } from 'node:fs';
import { auditar, lerEntrada, relatorioMarkdown, executarCasos, BATERIA } from '../src/lib/ssrf.js';
const args = process.argv.slice(2);
const querJson = args.includes('--json');
const querMd = args.includes('--md');
const idxAuditoria = args.indexOf('--auditoria');
const trilha = idxAuditoria >= 0 ? args[idxAuditoria + 1] : null;
const arquivos = args.filter((a, i) => !a.startsWith('--') && !(idxAuditoria >= 0 && i === idxAuditoria + 1));
if (args.includes('--help') || args.includes('-h')) {
  console.log('Uso: agente-sem-ssrf [--json|--md] [--auditoria trilha.jsonl] <chamadas.json...>\n     agente-sem-ssrf --casos\nCódigos: 0 protegido, 1 atenção, 2 exposto/crítico, 3 erro. Nenhum comando e executado e nenhuma URL e acessada.');
  process.exit(0);
}
if (args.includes('--casos')) {
  console.log(`Casos embutidos, bateria v${BATERIA.versao} (${BATERIA.atualizadoEm}, validade ${BATERIA.validadeDias} dias)\nFonte: ${BATERIA.fonte}`);
  let ok = true;
  for (const c of executarCasos()) { console.log(`- ${c.ok ? 'PASSA' : 'FALHA'} ${c.id}: esperado ${c.espera}, obtido ${c.obtido}, nota ${c.nota}`); ok = ok && c.ok; }
  process.exit(ok ? 0 : 2);
}
if (!arquivos.length) { console.error('Informe ao menos um arquivo de chamadas. Veja --help.'); process.exit(3); }
let pior = 0; const saida = [];
for (const arquivo of arquivos) {
  let fonte;
  try { fonte = readFileSync(arquivo, 'utf8'); } catch { console.error(`Não deu para ler ${arquivo}.`); pior = Math.max(pior, 3); continue; }
  const entrada = lerEntrada(fonte);
  if (entrada.erro) { console.error(`${arquivo}: ${entrada.erro}`); pior = Math.max(pior, 3); continue; }
  const rel = auditar(entrada);
  pior = Math.max(pior, rel.veredito === 'protegido' ? 0 : rel.veredito === 'atencao' ? 1 : 2);
  if (trilha) appendFileSync(trilha, `${JSON.stringify({ quando: new Date().toISOString(), arquivo, sha256: createHash('sha256').update(fonte).digest('hex'), nota: rel.nota, veredito: rel.veredito, achados: rel.resumo.achados, bateria: BATERIA.versao })}\n`);
  if (querJson) saida.push({ arquivo, formato: entrada.formato, ...rel });
  else if (querMd) console.log(relatorioMarkdown(entrada, rel));
  else {
    console.log(`\n${arquivo}: nota ${rel.nota}/100, ${rel.veredito.toUpperCase()}, ${rel.resumo.total} chamada(s), bloquear ${rel.resumo.bloquear}, revisar ${rel.resumo.revisar}, liberar ${rel.resumo.liberar}.`);
    for (const a of rel.achados) console.log(`- [${a.regra} ${a.severidade}] ${a.titulo}\n  evidência: ${a.evidencia}\n  correção: ${a.correcao}`);
  }
}
if (querJson) console.log(JSON.stringify(saida, null, 2));
process.exit(pior);
