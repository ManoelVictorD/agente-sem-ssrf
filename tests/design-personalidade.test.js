import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
const css = readFileSync('src/styles.css', 'utf8');
const main = readFileSync('src/main.js', 'utf8');
describe('personalidade posto de fronteira de rede', () => {
  it('papel quadriculado, verde terminal, lima e vermelho de bloqueio; sem paleta Armadaine', () => {
    expect(css).toContain('--papel:#eef2f0');
    expect(css).toContain('--verde:#123f2e');
    expect(css).toContain('--lima:#7fb069');
    expect(css).toContain('--bloqueio:#c0392b');
    expect(main).toContain('Posto de fronteira de rede');
    expect(css.toLowerCase()).not.toContain('#0a1628');
    expect(css.toLowerCase()).not.toContain('#00d4b8');
    expect(css.toLowerCase()).not.toContain('#ffb020');
    expect(css).not.toContain('#141210');
  });
  it('nenhum caminho de execucao nem de rede em src/bin (trava)', () => {
    for (const f of ['src/main.js', 'src/lib/ssrf.js', 'bin/agente-sem-ssrf.mjs']) {
      const codigo = readFileSync(f, 'utf8');
      expect(codigo, f).not.toMatch(/child_process|execSync|spawnSync|\beval\s*\(/);
      expect(codigo, f).not.toMatch(/\bfetch\s*\(|XMLHttpRequest|new WebSocket/);
    }
  });
  it('sem travessao no texto publico principal', () => {
    for (const f of ['index.html', 'src/main.js']) expect(readFileSync(f, 'utf8'), f).not.toContain('\u2014');
  });
});
