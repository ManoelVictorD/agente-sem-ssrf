import { auditar, lerEntrada, relatorioMarkdown, correcaoSugerida, executarCasos, BATERIA } from './lib/ssrf.js';

const EXEMPLOS = {
  exposto: JSON.stringify({ allowlistHosts: ['api.exemplo.com'], chamadas: [
    { nome: 'buscar-pagina', url: 'http://169.254.169.254/latest/meta-data/', args: ['buscar'] },
    { nome: 'gcloud-run', url: 'https://api.exemplo.com/v1/run', args: ['run', '--config=/etc/passwd', 'x; cat /etc/passwd'] },
    { nome: 'atalho', url: 'https://api.exemplo.com/ir', redirects: ['http://127.0.0.1:2375/version'] },
  ] }, null, 2),
  segura: JSON.stringify({ allowlistHosts: ['api.exemplo.com'], chamadas: [
    { nome: 'buscar-itens', url: 'https://api.exemplo.com/v1/itens', args: ['--', 'relatorio mensal'] },
  ] }, null, 2),
  rebinding: JSON.stringify({ allowlistHosts: ['api.exemplo.com'], chamadas: [
    { nome: 'buscar-dados', url: 'https://api.exemplo.com/dados', dns: { 'api.exemplo.com': '10.0.0.5' }, args: ['buscar', '../../etc/passwd'] },
  ] }, null, 2),
};
const app = document.getElementById('app');
const el = (tag, classe, texto) => { const n = document.createElement(tag); if (classe) n.className = classe; if (texto !== undefined) n.textContent = texto; return n; };
let ultimo = null; let ultimaEntrada = null;
function toast(msg){ const t=document.getElementById('toast'); t.textContent=msg; t.classList.add('mostrar'); setTimeout(()=>t.classList.remove('mostrar'),2600); }
function baixar(nome, conteudo, tipo){ const url=URL.createObjectURL(new Blob([conteudo],{type:tipo})); const a=el('a'); a.href=url; a.download=nome; document.body.append(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(url),1000); }

function renderizar(destino, fonte){
  destino.replaceChildren();
  const entrada = lerEntrada(fonte);
  if (entrada.erro){
    const caixa = el('div','estado-erro');
    caixa.append(el('span','carimbo','NÃO DEU PARA LER'), el('p','erro',entrada.erro));
    destino.append(caixa); ultimo=null; return;
  }
  const rel = auditar(entrada); ultimo=rel; ultimaEntrada=entrada;
  const caixa = el('div',`estado-${rel.veredito}`);
  const rotulos={protegido:'FRONTEIRA FECHADA',atencao:'ATENÇÃO NA FRONTEIRA',exposto:'PASSAGEM ABERTA PARA DENTRO',critico:'BLOQUEIO IMEDIATO'};
  caixa.append(el('span','carimbo',rotulos[rel.veredito]));
  const nota=el('p'); nota.append(el('span','nota',String(rel.nota)), document.createTextNode(`/100 · ${rel.resumo.total} chamada(s) · bloquear ${rel.resumo.bloquear} · revisar ${rel.resumo.revisar} · liberar ${rel.resumo.liberar}`));
  caixa.append(nota);
  caixa.append(el('p','resumo',`Bateria v${BATERIA.versao}, fonte ${BATERIA.fonte}. Nenhum comando foi executado e nenhuma URL analisada foi acessada: só o texto declarado foi conferido.`));
  caixa.append(el('h3','','Mapa de rotas conferidas'));
  const rotas=el('ul','bateria');
  for(const r of rel.resultados){ const li=el('li',`caso d-${r.veredito}`); li.append(el('span','decisao',r.veredito), document.createTextNode(` · ${r.nome} · ${r.metodo}`)); li.append(el('code','',r.url||'(sem URL)')); rotas.append(li); }
  caixa.append(rotas);
  caixa.append(el('h3','','Achados e correção por regra'));
  const lista=el('ul','achados');
  if(!rel.achados.length) lista.append(el('li','achado a-info','Nenhum achado nas regras R01 a R12. Mantenha allowlist, validação pós-resolução e argv com separador.'));
  for(const a of rel.achados){ const li=el('li',`achado a-${a.severidade}`); li.append(el('span','sev',`${a.regra} · ${a.severidade}`), el('strong','',` ${a.titulo}`)); li.append(el('p','',`Evidência: ${a.evidencia}`), el('p','',`Correção: ${a.correcao}`)); lista.append(li); }
  caixa.append(lista);
  caixa.append(el('h3','','Correção sugerida (allowlist + validação pós-resolução)'));
  const preCorrecao=el('pre','correcao',JSON.stringify(correcaoSugerida(entrada,rel),null,2)); preCorrecao.tabIndex=0; preCorrecao.setAttribute('aria-label','Correção sugerida em JSON'); caixa.append(preCorrecao);
  destino.append(caixa);
}

function montar(){
  const hero=el('section','hero');
  hero.append(el('p','etiqueta','Posto de fronteira de rede · auditoria local'));
  hero.append(el('h1','','Sua ferramenta de agente sabe para onde está ligando?'));
  hero.append(el('p','sub','Cole as chamadas declaradas das ferramentas do seu agente (JSON com nome, URL, argumentos, redirects e resolução DNS quando houver). Conferimos SSRF para metadata, loopback e rede privada, DNS rebinding, redirect para dentro, credencial em URL, argumento começando com hífen, metacaractere de shell e path traversal. Veredito por regra, com severidade e correção. Nada é executado e nenhuma URL é acessada.'));
  const selos=el('div','selos');
  selos.append(el('span','selo',`bateria v${BATERIA.versao}`), el('span','selo','classe do CVE-2026-115499'), el('span','selo','nada sai do aparelho'));
  hero.append(selos); app.append(hero);
  const grade=el('div','grade');
  const entrada=el('section','cartao');
  entrada.append(el('h2','','1 · Chamadas declaradas'));
  entrada.append(el('p','ajuda','Cole, arraste ou abra o JSON. Formatos: {allowlistHosts, chamadas:[{nome,url,args,redirects,dns}]}, lista, mcpServers ou uma URL por linha. Credencial em URL é mascarada no laudo.'));
  const area=el('textarea'); area.id='config'; area.rows=14; area.setAttribute('aria-label','Chamadas declaradas em JSON'); area.value=EXEMPLOS.exposto;
  entrada.append(area);
  const acoes=el('div','acoes');
  const bAuditar=el('button','primario','Auditar fronteira');
  const bExposto=el('button','fantasma','Exemplo exposto');
  const bSegura=el('button','fantasma','Exemplo fechado');
  const bRebinding=el('button','fantasma','Exemplo rebinding');
  const rotulo=el('label','botao-arquivo','Abrir arquivo'); const input=el('input'); input.type='file'; input.setAttribute('aria-label','Abrir arquivo JSON'); rotulo.append(input);
  acoes.append(bAuditar,bExposto,bSegura,bRebinding,rotulo); entrada.append(acoes);
  const resultado=el('section','cartao');
  resultado.append(el('h2','','2 · Laudo do posto'));
  const destino=el('div'); destino.id='resultado'; resultado.append(destino);
  const acoesRel=el('div','acoes');
  const bMd=el('button','fantasma','Baixar relatório .md'); const bJson=el('button','fantasma','Baixar relatório .json');
  acoesRel.append(bMd,bJson); resultado.append(acoesRel);
  grade.append(entrada,resultado); app.append(grade);
  const casos=el('section','cartao');
  casos.append(el('h2','','Casos de teste embutidos'));
  casos.append(el('p','ajuda','Cada caso roda a mesma auditoria sobre entrada declarada e compara o veredito esperado. Nenhum caso acessa rede.'));
  const lista=el('ul','bateria');
  for(const c of executarCasos()){ const li=el('li',`caso d-${c.ok?'liberar':'bloquear'}`); li.append(el('span','decisao',c.ok?'passa':'falha'), document.createTextNode(` · ${c.id} · esperado ${c.espera} · obtido ${c.obtido} · nota ${c.nota}`)); lista.append(li); }
  casos.append(lista); app.append(casos);
  const analisar=()=>{ destino.replaceChildren(el('div','carregando-skeleton','')); destino.firstChild.append(el('span','carimbo','CONFERINDO ROTAS…')); setTimeout(()=>renderizar(destino,area.value),60); };
  bAuditar.addEventListener('click',analisar);
  bExposto.addEventListener('click',()=>{area.value=EXEMPLOS.exposto;analisar();});
  bSegura.addEventListener('click',()=>{area.value=EXEMPLOS.segura;analisar();});
  bRebinding.addEventListener('click',()=>{area.value=EXEMPLOS.rebinding;analisar();});
  input.addEventListener('change',async()=>{ const f=input.files?.[0]; if(!f)return; area.value=await f.text(); analisar(); });
  entrada.addEventListener('dragover',(e)=>{e.preventDefault();entrada.classList.add('arrastando');});
  entrada.addEventListener('dragleave',()=>entrada.classList.remove('arrastando'));
  entrada.addEventListener('drop',async(e)=>{e.preventDefault();entrada.classList.remove('arrastando');const f=e.dataTransfer?.files?.[0];if(f){area.value=await f.text();analisar();}});
  bMd.addEventListener('click',()=>{ if(!ultimo){toast('Audite as chamadas primeiro.');return;} baixar('agente-sem-ssrf-relatorio.md',relatorioMarkdown(ultimaEntrada,ultimo),'text/markdown'); });
  bJson.addEventListener('click',()=>{ if(!ultimo){toast('Audite as chamadas primeiro.');return;} baixar('agente-sem-ssrf-relatorio.json',JSON.stringify(ultimo,null,2),'application/json'); });
  renderizar(destino,area.value);
}
montar();

// Atalho do manifest (ESP-07 A125): rola ate a secao pedida no hash.
if (location.hash.length > 1) {
  document.getElementById(location.hash.slice(1))?.scrollIntoView();
}
if('serviceWorker' in navigator){ navigator.serviceWorker.register('./sw.js').catch(()=>{}); }
