// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest';
describe('estados da UI', () => {
  it('monta bloqueado, troca para fechado, rebinding, erro e carregando', async () => {
    document.body.innerHTML = '<main id="app"></main><div id="toast"></div>';
    await import('../src/main.js');
    expect(document.body.textContent).toContain('Sua ferramenta de agente sabe para onde');
    expect(document.body.textContent).toContain('BLOQUEIO IMEDIATO');
    expect(document.body.textContent).toContain('Casos de teste embutidos');
    const botoes = [...document.querySelectorAll('button')];
    botoes.find((b) => b.textContent === 'Exemplo fechado').click();
    expect(document.body.textContent).toContain('CONFERINDO ROTAS');
    await vi.waitFor(() => expect(document.body.textContent).toContain('FRONTEIRA FECHADA'));
    botoes.find((b) => b.textContent === 'Exemplo rebinding').click();
    await vi.waitFor(() => expect(document.body.textContent).toContain('rebinding'));
    const area = document.querySelector('#config');
    area.value = '{quebrado';
    botoes.find((b) => b.textContent === 'Auditar fronteira').click();
    await vi.waitFor(() => expect(document.body.textContent).toContain('NÃO DEU PARA LER'));
    area.value = '';
    botoes.find((b) => b.textContent === 'Auditar fronteira').click();
    await vi.waitFor(() => expect(document.body.textContent).toContain('Cole o JSON'));
  });
});
