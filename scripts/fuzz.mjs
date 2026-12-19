// Fuzzing (A46): entrada hostil nunca quebra, nunca executa, nunca
// acessa rede e nunca classifica metadata como protegido.
import { lerEntrada, auditar } from '../src/lib/ssrf.js';
let seed = 20261219; const rand = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
const ALF = 'abc019 .-/()@<>"\'\u0000áéç=+-{}[]:,;|&$`';
const lixo = (m = 120) => Array.from({ length: Math.floor(rand() * m) }, () => ALF[Math.floor(rand() * ALF.length)]).join('');
let falhas = 0;
for (let i = 0; i < 2000; i++) {
  try {
    const entrada = rand() < 0.5 ? lixo(400) : JSON.stringify({ allowlistHosts: ['api.exemplo.com'], chamadas: [
      { nome: lixo(12), url: rand() < 0.3 ? 'http://169.254.169.254/' : lixo(40), args: [lixo(20), lixo(20)], redirects: [lixo(30)] },
    ] });
    const lida = lerEntrada(entrada);
    if (!lida.erro) {
      const rel = auditar(lida);
      if (!['protegido','atencao','exposto','critico'].includes(rel.veredito)) throw new Error('veredito invalido');
      if (entrada.includes('169.254.169.254') && rel.veredito === 'protegido') throw new Error('metadata virou protegido');
      if (rel.resumo.bloquear + rel.resumo.revisar + rel.resumo.liberar !== rel.resumo.total) throw new Error('resumo nao fecha');
    }
    if (globalThis.__pwned) throw new Error('executou payload');
  } catch (e) { falhas++; console.error('FUZZ FALHOU:', e.message); }
}
if (falhas) { console.error(`FUZZ: ${falhas} falha(s)`); process.exit(1); }
console.log('FUZZ OK: 2000 iteracoes sem crash, sem execucao e sem metadata protegido.');
