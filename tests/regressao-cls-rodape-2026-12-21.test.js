// Regressão 2026-12-21 (AUD-04): CLS 0,141/0,148/0,297 porque #app
// nascia vazio e o rodapé visível saltava quando o JS montava o estado
// inicial. A reserva de uma tela para #app não pode sair.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const css = readFileSync(new URL('../src/styles.css', import.meta.url), 'utf8');
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

describe('regressão CLS rodapé 2026-12-21', () => {
  it('#app reserva uma tela inteira antes do JS montar', () => {
    expect(css).toMatch(/#app\{min-height:100vh;min-height:100svh\}/);
  });
  it('rodapé continua depois de #app no HTML', () => {
    expect(html.indexOf('id="app"')).toBeLessThan(html.indexOf('class="rodape"'));
  });
});
