# V18 — DDD Config Provenance Closure Audit

## Objetivo
Investigar estaticamente a proveniência da configuração `SERVER_URL` e do campo `client+0x18` no fluxo DDD, ampliando a auditoria V17 sem alterar o comportamento do console.

## Arquivos
- Script: [Export_DDD_CONFIG_PROVENANCE_CLOSURE_AUDIT_V18.java](../tools/Export_DDD_CONFIG_PROVENANCE_CLOSURE_AUDIT_V18.java)

## Execução
1. Salve o script em `C:\Users\<usuario>\ghidra_scripts`.
2. No Ghidra, abra o programa `SceShellCore.elf`.
3. Execute o script pelo Script Manager.
4. O relatório será salvo na Área de Trabalho; se ela não existir, será salvo na pasta home do usuário.

## O que a auditoria coleta
- Decompilação e desmontagem das funções centrais do fluxo DDD.
- XREFs de `DAT_020a4d60` e `DAT_020a4d68`.
- Referências às strings `SERVER_URL`, `NET_FILE_PATH`, `m_config.SERVER_URL`, `ServerRequest` e endpoint já identificado.
- XREFs para funções de inicialização, cópia, singleton, execução e cleanup.
- Chamadores diretos das funções centrais.
- Contextos de callsite e varredura limitada de instruções candidatas a acessar campos em offsets relevantes.

## Limitações
A auditoria não realiza análise completa de aliases/ponteiros, symbolic execution, points-to analysis, nem cobre de forma exaustiva chamadas indiretas, callbacks, vtables, código externo ou funções resolvidas dinamicamente. A ausência de um candidato no relatório não prova ausência de escritores em todo o programa. Referências HID são apresentadas separadamente e não são presumidas como parte da estrutura DDD.

## Segurança / escopo
Somente leitura estática do banco Ghidra. Não executa código do alvo, não faz rede, não emite IOCTL, não modifica firmware, memória, estado de pareamento ou autenticação.
