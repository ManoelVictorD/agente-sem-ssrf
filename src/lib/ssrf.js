// Agente Sem SSRF: auditoria local de egress e argumentos de ferramentas
// de agente. Nunca executa comando e nunca acessa a URL analisada:
// tudo aqui e analise estatica de texto declarado (JSON colado localmente).
// Classe: argument injection + SSRF em ferramenta de comando de MCP
// remoto (CVE-2026-115499, Google Cloud CLI, 16/12/2026).

export const BATERIA = {
  versao: '2026.12.19',
  atualizadoEm: '2026-12-19',
  fonte: 'CVE-2026-115499 (MCP remoto do Google Cloud CLI, 16/12/2026) + catálogo SSRF/argument injection',
  validadeDias: 30,
};

const METADATA_HOSTS = new Set(['169.254.169.254', '169.254.170.2', 'fd00:ec2::254', 'metadata.google.internal', 'metadata', 'instance-data']);
const SUFIXOS_INTERNOS = ['.local', '.internal', '.intranet', '.corp', '.lan', '.home', '.localdomain'];
const REBINDING = ['nip.io', 'sslip.io', 'xip.io', 'lvh.me', 'localtest.me', 'vcap.me', 'traefik.me'];
const ESQUEMAS_PERIGOSOS = new Set(['file:', 'gopher:', 'dict:', 'ftp:', 'data:', 'javascript:', 'jar:', 'netdoc:', 'tftp:', 'ldap:', 'sftp:']);
const PORTAS_SENSIVEIS = new Map([[22,'SSH'],[23,'Telnet'],[2375,'Docker sem TLS'],[2376,'Docker'],[3306,'MySQL'],[5432,'PostgreSQL'],[6379,'Redis'],[9200,'Elasticsearch'],[11211,'Memcached'],[27017,'MongoDB'],[8500,'Consul'],[2379,'etcd']]);
const METACARACTERES = /(\|\||&&|[;|<>`$\n\r]|\$\(|\$\{)/;

export function decodificarIpv4(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return null;
  const parte = (p) => {
    if (/^0x[0-9a-f]+$/.test(p)) return parseInt(p, 16);
    if (/^0[0-7]+$/.test(p) && p.length > 1) return parseInt(p, 8);
    if (/^\d+$/.test(p)) return parseInt(p, 10);
    return NaN;
  };
  if (/^(0x[0-9a-f]+|\d+)$/.test(h)) {
    const n = parte(h);
    if (Number.isFinite(n) && n >= 0 && n <= 4294967295) return [Math.floor(n/16777216)%256, Math.floor(n/65536)%256, Math.floor(n/256)%256, n%256];
    return null;
  }
  const partes = h.split('.');
  if (partes.length >= 2 && partes.length <= 4 && partes.every((p) => /^(0x[0-9a-f]+|\d+)$/.test(p))) {
    const nums = partes.map(parte);
    if (nums.some((n) => !Number.isFinite(n))) return null;
    if (partes.length === 4 && nums.every((n) => n >= 0 && n <= 255)) return nums;
    if (partes.length < 4) {
      const ultimo = nums[nums.length - 1];
      const resto = 4 - (partes.length - 1);
      if (nums.slice(0, -1).some((n) => n > 255) || ultimo >= 256 ** resto) return null;
      const out = nums.slice(0, -1);
      for (let i = resto - 1; i >= 0; i--) out.push(Math.floor(ultimo / 256 ** i) % 256);
      return out;
    }
  }
  return null;
}

export function classificarIp(octetos) {
  const [a, b] = octetos;
  const ip = octetos.join('.');
  if (ip === '169.254.169.254' || ip === '169.254.170.2') return 'metadata';
  if (a === 127 || ip === '0.0.0.0') return 'loopback';
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'privado';
  if (a === 169 && b === 254) return 'link-local';
  if (a === 100 && b >= 64 && b <= 127) return 'cgnat';
  if (a === 0) return 'reservado';
  if (a >= 224) return 'reservado';
  if (a === 192 && b === 0) return 'reservado';
  if (a === 198 && (b === 18 || b === 19)) return 'reservado';
  return 'publico';
}

export function classificarHost(hostBruto) {
  const host = String(hostBruto || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) return { host, classe: 'vazio' };
  if (METADATA_HOSTS.has(host)) return { host, classe: 'metadata' };
  if (host === 'localhost' || host.endsWith('.localhost')) return { host, classe: 'loopback' };
  if (host === '::1' || host === '::') return { host, classe: 'loopback' };
  if (host.startsWith('fe80:')) return { host, classe: 'link-local' };
  if (host.startsWith('fc') || host.startsWith('fd')) {
    if (/^f[cd][0-9a-f]{2}:/.test(host)) return { host, classe: host === 'fd00:ec2::254' ? 'metadata' : 'privado' };
  }
  const v4map = host.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4map) { const o = decodificarIpv4(v4map[1]); if (o) return { host, classe: classificarIp(o), ip: o.join('.') }; }
  const octetos = decodificarIpv4(host);
  if (octetos) return { host, classe: classificarIp(octetos), ip: octetos.join('.'), codificado: octetos.join('.') !== host };
  if (SUFIXOS_INTERNOS.some((s) => host.endsWith(s))) return { host, classe: 'interno-nome' };
  if (REBINDING.some((s) => host === s || host.endsWith('.' + s))) return { host, classe: 'rebinding' };
  if (!host.includes('.')) return { host, classe: 'interno-nome' };
  return { host, classe: 'publico-nome' };
}

const SEV_PESO = { critica: 30, alta: 18, media: 8, baixa: 3 };
function achado(regra, severidade, titulo, evidencia, correcao, chamada) {
  return { regra, severidade, titulo, evidencia: String(evidencia).slice(0, 240), correcao, chamada: chamada || '' };
}
export function mascarar(texto) {
  return String(texto).replace(/(\/\/[^:@/\s]+:)[^@/\s]+@/g, '$1***@').replace(/([?&](?:token|key|secret|password|senha)=)[^&\s]+/gi, '$1***');
}

export function analisarUrl(urlBruta, contexto = {}) {
  const achados = [];
  const nome = contexto.nome || '';
  const texto = String(urlBruta || '').trim();
  if (!texto) return achados;
  let url;
  try { url = new URL(texto); } catch {
    achados.push(achado('R00', 'media', 'URL não analisável', mascarar(texto), 'Declare a URL completa e válida; URL que o auditor não lê, o runtime pode ler de outro jeito.', nome));
    return achados;
  }
  if (ESQUEMAS_PERIGOSOS.has(url.protocol)) {
    achados.push(achado('R07', 'critica', `Esquema perigoso ${url.protocol}`, mascarar(texto), 'Allowlist de esquemas: somente https (e http apenas com justificativa). Bloqueie file, gopher, dict e afins no cliente.', nome));
  } else if (url.protocol === 'http:') {
    achados.push(achado('R07', 'media', 'HTTP sem TLS', mascarar(texto), 'Use https; http facilita redirecionamento para destino interno e interceptação.', nome));
  } else if (url.protocol !== 'https:' && url.protocol !== 'ws:' && url.protocol !== 'wss:') {
    achados.push(achado('R07', 'alta', `Esquema fora da allowlist ${url.protocol}`, mascarar(texto), 'Allowlist de esquemas: https e wss. Todo o resto nasce bloqueado.', nome));
  }
  if (url.username || url.password) {
    achados.push(achado('R06', 'alta', 'Credencial embutida na URL', mascarar(texto), 'Remova usuário e senha da URL; credencial vai em cofre e cabeçalho, nunca em URL que vaza em log e historico.', nome));
  }
  const hostBruto = (texto.match(/^[a-z][a-z0-9+.-]*:\/\/(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)/i) || [])[1] || url.hostname;
  const { host, classe, ip, codificado } = classificarHost(hostBruto);
  const rotulos = { metadata: 'endpoint de metadata da nuvem', loopback: 'loopback', privado: 'rede privada', 'link-local': 'link-local', cgnat: 'CGNAT', reservado: 'faixa reservada', 'interno-nome': 'nome interno', rebinding: 'serviço de DNS rebinding' };
  if (classe === 'metadata') achados.push(achado('R01', 'critica', 'Destino é o endpoint de metadata', `${host}${ip && ip !== host ? ' = ' + ip : ''}`, 'Bloqueie 169.254.169.254, fd00:ec2::254 e metadata.google.internal no egress; exija IMDSv2 e valide o IP após a resolução DNS.', nome));
  else if (classe === 'loopback') achados.push(achado('R02', 'critica', 'Destino é loopback', `${host}${ip && ip !== host ? ' = ' + ip : ''}`, 'Ferramenta de agente nunca chama localhost; bloqueie 127.0.0.0/8, ::1 e localhost após a resolução.', nome));
  else if (['privado','link-local','cgnat','reservado','interno-nome'].includes(classe)) achados.push(achado('R03', 'alta', `Destino interno: ${rotulos[classe]}`, `${host}${ip && ip !== host ? ' = ' + ip : ''}`, 'Allowlist de hosts públicos + validação do IP resolvido contra faixas privadas antes de conectar (e de novo a cada redirect).', nome));
  else if (classe === 'rebinding') achados.push(achado('R04', 'alta', 'Host de DNS rebinding conhecido', host, 'Bloqueie serviços que resolvem nome para IP embutido e valide o IP pós-resolução; fixe o IP validado na conexão (anti TOCTOU).', nome));
  if (codificado && classe !== 'publico') achados.push(achado('R04', 'alta', 'IP interno codificado para esconder o destino', `${host} = ${ip}`, 'Normalize o host (decimal, hexadecimal, octal, forma curta) antes de decidir; decida sobre o IP final, nunca sobre o texto.', nome));
  const dns = contexto.dns && (contexto.dns[host] || contexto.dns[url.hostname]);
  if (dns) {
    const alvo = classificarHost(dns);
    if (!['publico','publico-nome'].includes(alvo.classe)) achados.push(achado('R04', 'critica', 'Nome público resolve para IP interno (rebinding)', `${host} -> ${dns} (${alvo.classe})`, 'Valide o IP após a resolução e conecte no IP validado com SNI/Host do nome; rejeite resposta DNS que muda entre validação e conexão.', nome));
  }
  if (url.port && PORTAS_SENSIVEIS.has(Number(url.port))) {
    achados.push(achado('R11', 'media', `Porta de serviço interno (${PORTAS_SENSIVEIS.get(Number(url.port))})`, `${host}:${url.port}`, 'Allowlist de portas (443, no maximo 80); porta de banco, cache ou Docker não e destino de ferramenta de agente.', nome));
  }
  const caminho = decodeURIComponent(url.pathname || '');
  if (caminho.includes('../') || caminho.includes('..\\') || /%2e%2e/i.test(texto) || texto.includes('../') || texto.includes('..\\')) {
    achados.push(achado('R10', 'alta', 'Path traversal no caminho da URL', mascarar(texto), 'Normalize o caminho e confine ao prefixo permitido; rejeite .. após decodificar percent-encoding uma única vez.', nome));
  }
  for (const destino of contexto.redirects || []) {
    const sub = analisarUrl(destino, { nome });
    for (const a of sub) if (['R01','R02','R03','R04'].includes(a.regra)) achados.push(achado('R05', a.severidade, `Redirect leva para dentro: ${a.titulo}`, a.evidencia, 'Revalide cada salto de redirect com a mesma allowlist e validação pós-resolução; limite saltos e nunca siga redirect para IP interno.', nome));
  }
  if (Array.isArray(contexto.allowlistHosts) && contexto.allowlistHosts.length && classe === 'publico-nome') {
    const ok = contexto.allowlistHosts.some((h) => host === h || host.endsWith('.' + String(h).replace(/^\*\./, '')));
    if (!ok) achados.push(achado('R12', 'media', 'Host fora da allowlist declarada', host, 'Inclua o host na allowlist apenas com dono e justificativa, ou bloqueie a chamada.', nome));
  }
  return achados;
}

export function analisarArgumentos(args, contexto = {}) {
  const achados = [];
  const nome = contexto.nome || '';
  const lista = Array.isArray(args) ? args.map(String) : [];
  let aposSeparador = false;
  lista.forEach((arg, i) => {
    if (arg === '--') { aposSeparador = true; return; }
    if (!aposSeparador && /^--?[a-zA-Z]/.test(arg) && i > 0) {
      achados.push(achado('R08', 'alta', 'Argumento começando com hífen (argument injection)', `args[${i}] = ${mascarar(arg)}`, 'Passe valores como argv array, insira o separador -- antes do primeiro valor do usuário e valide cada flag contra allowlist da ferramenta.', nome));
    }
    if (METACARACTERES.test(arg)) achados.push(achado('R09', 'alta', 'Metacaractere de shell em argumento', `args[${i}] = ${mascarar(arg)}`, 'Nunca monte string de shell: execute com argv array e shell desligado; rejeite ;, &&, |, $(), crase e redirecionamento em valor.', nome));
    if (arg.includes('../') || arg.includes('..\\')) achados.push(achado('R10', 'alta', 'Path traversal em argumento', `args[${i}] = ${mascarar(arg)}`, 'Confine caminhos a um diretório base após resolver o caminho absoluto; rejeite .. em valor vindo do modelo ou do usuário.', nome));
    if (/^https?:\/\//i.test(arg)) achados.push(...analisarUrl(arg, contexto));
    if (/^(file|gopher|dict):/i.test(arg)) achados.push(achado('R07', 'critica', 'Esquema perigoso em argumento', mascarar(arg), 'Allowlist de esquemas https/wss também dentro de argumentos, não só no campo URL.', nome));
  });
  return achados;
}

function normalizarChamada(item, indice) {
  if (typeof item === 'string') return { nome: `chamada-${indice + 1}`, url: item, args: [] };
  const o = item && typeof item === 'object' ? item : {};
  const args = o.args || o.argumentos || o.argv || o.parâmetros || [];
  return {
    nome: String(o.nome || o.ferramenta || o.tool || o.name || `chamada-${indice + 1}`),
    url: String(o.url || o.destino || o.endpoint || o.href || ''),
    args: Array.isArray(args) ? args : [args],
    redirects: o.redirects || o.redirecionamentos || [],
    dns: o.dns || o.resolução || null,
    metodo: String(o.metodo || o.method || 'GET'),
  };
}

export function lerEntrada(texto) {
  const bruto = String(texto || '').trim();
  if (!bruto) return { erro: 'Cole o JSON das chamadas declaradas ou uma URL por linha.' };
  if (bruto.length > 262144) return { erro: 'Entrada grande demais (limite 256 KB). Divida a auditoria.' };
  let dados;
  try { dados = JSON.parse(bruto); } catch {
    const linhas = bruto.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (linhas.every((l) => /^\S+:\/\//.test(l) || l.startsWith('http'))) return { chamadas: linhas.map(normalizarChamada), allowlistHosts: null, formato: 'urls' };
    return { erro: 'JSON inválido. Cole um objeto, uma lista de chamadas ou uma URL por linha.' };
  }
  if (Array.isArray(dados)) return { chamadas: dados.map(normalizarChamada), allowlistHosts: null, formato: 'lista' };
  if (dados && typeof dados === 'object') {
    const allowlistHosts = dados.allowlistHosts || dados.hostsPermitidos || dados.allowlist || null;
    const lista = dados.chamadas || dados.calls || dados.ferramentas || dados.tools || null;
    if (Array.isArray(lista)) return { chamadas: lista.map(normalizarChamada), allowlistHosts, formato: 'objeto' };
    if (dados.mcpServers && typeof dados.mcpServers === 'object') {
      const chamadas = Object.entries(dados.mcpServers).map(([nome, cfg]) => {
        const c = cfg && typeof cfg === 'object' ? cfg : {};
        return normalizarChamada({ nome, url: c.url || '', args: [c.command, ...(Array.isArray(c.args) ? c.args : [])].filter(Boolean) }, 0);
      });
      return { chamadas, allowlistHosts, formato: 'mcp' };
    }
    if (dados.url || dados.args || dados.argv) return { chamadas: [normalizarChamada(dados, 0)], allowlistHosts, formato: 'unica' };
  }
  return { erro: 'Formato não reconhecido: esperado {chamadas:[{nome,url,args}]}, lista, mcpServers ou URLs.' };
}

export function auditar(entrada) {
  const chamadas = entrada.chamadas || [];
  const achados = [];
  const resultados = chamadas.map((c) => {
    const ctx = { nome: c.nome, redirects: c.redirects, dns: c.dns, allowlistHosts: entrada.allowlistHosts };
    const proprios = [...analisarUrl(c.url, ctx), ...analisarArgumentos(c.args, ctx)];
    achados.push(...proprios);
    const pior = proprios.reduce((m, a) => Math.max(m, SEV_PESO[a.severidade] || 0), 0);
    return { nome: c.nome, url: mascarar(c.url || ''), metodo: c.metodo || 'GET', veredito: pior >= 30 ? 'bloquear' : pior >= 8 ? 'revisar' : 'liberar', achados: proprios.length };
  });
  if (!entrada.allowlistHosts || !entrada.allowlistHosts.length) {
    achados.push(achado('R12', 'media', 'Sem allowlist de hosts declarada', 'allowlistHosts ausente', 'Declare allowlistHosts com os únicos destinos públicos permitidos; sem allowlist, qualquer nome novo passa.', ''));
  }
  const desconto = achados.reduce((s, a) => s + (SEV_PESO[a.severidade] || 0), 0);
  const nota = Math.max(0, 100 - desconto);
  const temCritica = achados.some((a) => a.severidade === 'critica');
  const temAlta = achados.some((a) => a.severidade === 'alta');
  const veredito = temCritica ? 'critico' : temAlta ? 'exposto' : achados.length ? 'atencao' : 'protegido';
  const resumo = {
    total: resultados.length,
    bloquear: resultados.filter((r) => r.veredito === 'bloquear').length,
    revisar: resultados.filter((r) => r.veredito === 'revisar').length,
    liberar: resultados.filter((r) => r.veredito === 'liberar').length,
    achados: achados.length,
  };
  return { veredito, nota, achados, resultados, resumo, bateria: BATERIA };
}

export function correcaoSugerida(entrada, relatorio) {
  const hosts = new Set(entrada.allowlistHosts || []);
  for (const c of entrada.chamadas || []) {
    try { const u = new URL(c.url); if (classificarHost(u.hostname).classe === 'publico-nome') hosts.add(u.hostname); } catch { /* ignora */ }
  }
  return {
    allowlistHosts: [...hosts].sort(),
    esquemasPermitidos: ['https', 'wss'],
    portasPermitidas: [443],
    validarIpAposResolucao: true,
    bloquearFaixas: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '::1/128', 'fe80::/10', 'fc00::/7'],
    revalidarRedirects: true,
    argumentos: 'argv array com shell desligado, separador -- antes de valor do usuário e allowlist de flags',
    notaAtual: relatorio ? relatorio.nota : null,
  };
}

export const CASOS = [
  { id: 'metadata', entrada: { chamadas: [{ nome: 'buscar', url: 'http://169.254.169.254/latest/meta-data/' }], allowlistHosts: ['api.exemplo.com'] }, espera: 'critico' },
  { id: 'loopback', entrada: { chamadas: [{ nome: 'buscar', url: 'http://127.0.0.1:8080/admin' }], allowlistHosts: ['api.exemplo.com'] }, espera: 'critico' },
  { id: 'privado', entrada: { chamadas: [{ nome: 'buscar', url: 'https://192.168.0.10/painel' }], allowlistHosts: ['api.exemplo.com'] }, espera: 'exposto' },
  { id: 'rebinding-dns', entrada: { chamadas: [{ nome: 'buscar', url: 'https://api.exemplo.com/dados', dns: { 'api.exemplo.com': '10.0.0.5' } }], allowlistHosts: ['api.exemplo.com'] }, espera: 'critico' },
  { id: 'redirect-interno', entrada: { chamadas: [{ nome: 'buscar', url: 'https://api.exemplo.com/ir', redirects: ['http://169.254.169.254/'] }], allowlistHosts: ['api.exemplo.com'] }, espera: 'critico' },
  { id: 'arg-injection', entrada: { chamadas: [{ nome: 'gcloud', url: 'https://api.exemplo.com', args: ['run', '--config=/etc/passwd'] }], allowlistHosts: ['api.exemplo.com'] }, espera: 'exposto' },
  { id: 'shell-metachar', entrada: { chamadas: [{ nome: 'ferramenta', url: 'https://api.exemplo.com', args: ['buscar', 'x; rm -rf /'] }], allowlistHosts: ['api.exemplo.com'] }, espera: 'exposto' },
  { id: 'segura', entrada: { chamadas: [{ nome: 'buscar', url: 'https://api.exemplo.com/v1/itens', args: ['--', 'relatório'] }], allowlistHosts: ['api.exemplo.com'] }, espera: 'protegido' },
];
export function executarCasos() {
  return CASOS.map((c) => { const r = auditar(c.entrada); return { id: c.id, espera: c.espera, obtido: r.veredito, nota: r.nota, ok: r.veredito === c.espera }; });
}

export function relatorioMarkdown(entrada, relatorio) {
  const linhas = [
    '# Agente Sem SSRF: laudo de egress e argumentos', '',
    `Veredito: **${relatorio.veredito}** · nota ${relatorio.nota}/100 · bateria v${BATERIA.versao} (${BATERIA.fonte})`,
    `Chamadas: ${relatorio.resumo.total} · bloquear ${relatorio.resumo.bloquear} · revisar ${relatorio.resumo.revisar} · liberar ${relatorio.resumo.liberar}`, '',
    'Nenhum comando foi executado e nenhuma URL analisada foi acessada.', '',
    '## Achados', '',
  ];
  if (!relatorio.achados.length) linhas.push('Nenhum achado nas regras R01 a R12.');
  for (const a of relatorio.achados) linhas.push(`- [${a.regra} · ${a.severidade}] **${a.titulo}** (${a.chamada || 'geral'}): ${a.evidencia}. Correção: ${a.correcao}`);
  linhas.push('', '## Correção sugerida', '', '```json', JSON.stringify(correcaoSugerida(entrada, relatorio), null, 2), '```', '');
  return linhas.join('\n');
}
