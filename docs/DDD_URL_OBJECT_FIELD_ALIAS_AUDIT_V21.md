# V21 — DDD URL Object/Field Alias Audit

## Objetivo

Investigar de forma estática e read-only se existe alguma escrita demonstrável no objeto `std::string` que representa a URL do cliente DDD, no endereço lógico `singleton + 0x18`. A análise separa o objeto string, seus metadados internos, o buffer curto embutido e eventual buffer alocado no heap.

## Hipóteses a testar

1. O singleton DDD é publicado em `DAT_020a4d60`.
2. O getter `FUN_003c65a0` devolve esse singleton.
3. O fluxo de pairing passa o ponteiro obtido ao `FUN_003c6e90`.
4. O consumidor HTTP usa o objeto string em `this_ptr + 0x18`.
5. Um writer só será classificado como confirmado se o destino do STORE for demonstravelmente derivado do mesmo objeto singleton e do deslocamento exato `+0x18`.

## O que o script exporta

- Decompilação e disassembly das funções centrais do fluxo DDD.
- XREFs para singleton, lock e literais/endpoints relevantes.
- Chamadores diretos das funções-alvo.
- P-code de `STORE`, `CALL`, `CALLIND`, `PTRADD`, `PTRSUB`, `INT_ADD`, `INT_SUB`, `COPY` e `MULTIEQUAL` em funções-alvo e chamadoras.
- Contexto de disassembly dos callsites conhecidos, incluindo `0x003c799c`.
- Varredura sintática program-wide por referências ao singleton e candidatos de offsets, limitada a 25.000 linhas.

## Como executar

1. Salve `Export_DDD_URL_OBJECT_FIELD_ALIAS_AUDIT_V21.java` em `C:\\Users\\<usuário>\\ghidra_scripts`.
2. Abra o projeto e o programa `SceShellCore.elf` no Ghidra.
3. Execute o script pelo Script Manager.
4. Aguarde a conclusão e envie o TXT completo criado na Área de Trabalho.

## Classificação exigida na revisão

- **CONFIRMED** — destino efetivo demonstravelmente derivado do singleton exato mais `0x18`, com identidade do objeto preservada.
- **PLAUSIBLE** — há aritmética de ponteiro/STORE candidato, mas a identidade do objeto não está provada.
- **UNRESOLVED** — destino, origem do ponteiro ou chamada indireta não resolvidos.
- **UNRELATED** — mesmo offset em outro objeto/serviço, variável local ou serviço HID/Ps4SisrCtl sem alias DDD comprovado.

## Limitações

Este script não implementa SSA points-to analysis completa, alias analysis interprocedural completa, symbolic execution, nem validação dinâmica. STORE e CALLIND são candidatos, não conclusões. A varredura program-wide é sintática e limitada. Ausência de candidato não prova ausência global de writers.

## Segurança e escopo

Somente análise estática do arquivo já aberto no Ghidra. Não executa o firmware, não acessa rede, não invoca IOCTLs, não altera firmware/memória, não modifica autenticação, estado de pareamento, DRM ou endpoints. Não cria funções nem altera o programa Ghidra.
