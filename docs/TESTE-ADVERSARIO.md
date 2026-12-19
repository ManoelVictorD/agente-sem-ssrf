# Teste adversário (cético)

Tentativas de desprovar: metadata em decimal/hex/octal, nome público com DNS privado, redirect para loopback, flag injetada após subcomando, metacaractere, traversal, credencial em URL, prompt injection no nome da chamada, JSON gigante e quebrado. Todas cobertas em `tests/ssrf.test.js` e no fuzz; nenhuma executa comando nem acessa URL.
