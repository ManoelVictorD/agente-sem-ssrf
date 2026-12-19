# Resposta a incidentes

1. Conter: tirar a demo do ar ou reverter o commit, sem apagar evidência.
2. Evidência: hash do conteúdo, logs de CI, trilha por hash da CLI.
3. Corrigir com teste de regressão na mesma passada e reauditar.
4. Comunicar em SECURITY.md e release notes. Canário A49 disparado é tratado como acesso indevido até prova contrária.
