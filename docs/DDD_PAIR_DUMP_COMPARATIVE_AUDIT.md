# DDD Reader — auditoria de evidências e comparação externa

Data da revisão: 2026-12-19

## Correção de escopo e proveniência

**Correção importante:** a análise anterior deste documento afirmou que os arquivos `main.c`, `Makefile` e `README.md` do repositório `earthonion/ddd_pair_dump` haviam sido fornecidos e inspecionados. Isso não ocorreu. O que havia sido compartilhado era apenas uma URL; o conteúdo-fonte desse repositório não foi recuperado nem validado nesta revisão.

Consequentemente, todas as descrições atribuídas diretamente ao código `ddd_pair_dump` nas seções antigas — incluindo chamadas `cam_fill_csio()`, sequência A3/A4, comprimentos, lógica de registro, alterações de credenciais e gravação de arquivos — ficam **não verificadas** e não devem ser usadas como evidência técnica. Esta revisão não afirma que tais detalhes correspondam ao código externo.

Fontes efetivamente verificadas nesta linha de trabalho:

- Fonte atual de `src/ddd_reader_v112.c` na branch indicada.
- Headers CAM do PS5 Payload SDK v0.50, incluindo `cam_ccb.h`, `cam.h` e `scsi_pass.h`.
- Auditoria estática Ghidra do ShellCore contida em `docs/DDD_STATUS_FLOW_FINDINGS.md` e no relatório `DDD_CAM_PATH_V2.txt` recuperado da biblioteca de arquivos da conversa.
- Logs e artefatos do GitHub Actions. Nenhum desses itens equivale a execução do payload no console.

## Conclusões válidas mantidas

O addendum CAM v0x19 abaixo registra a comparação entre o SDK v0.50 e os offsets de CCB usados pela rotina ShellCore. Essa parte é sustentada pelos headers do SDK e pela auditoria estática disponível.

Os offsets antigos `+0x1E0`, `+0x1F0`, `+0x1F8` e `+0x20A` foram incorretamente tratados em versões anteriores como campos de CDB. A implementação atual usa CDB embutido em `+0x100` e comprimento em `+0xF7`, conforme o layout do SDK v0.50.

O relatório ShellCore também sustenta a descoberta de `/dev/xpt0`, o uso de `CAMGETPASSTHRU` com `XPT_GDEVLIST`, e a formação posterior do caminho `/dev/<periph_name><unit_number>`. A chamada subsequente a `FUN_0159bb10` ainda precisa de exportação específica para fechar a inicialização do CCB e os campos de caminho/dispositivo.

## Limites

- Não foi feita inspeção direta do código-fonte externo `ddd_pair_dump`.
- A compatibilidade nominal CAM v0x19 não comprova identidade completa do ABI do kernel PS5 com todos os detalhes do header upstream.
- Nenhum IOCTL, CCB, comando SCSI ou operação de pairing foi executado durante esta revisão.
- Não há validação física de reconhecimento do leitor ou leitura de disco.

## Addendum — confirmação do CAM v0x19 do SDK e correção do CDB (2026-12-19)

Foi inspecionado o SDK efetivamente usado pelo workflow: `ps5-payload-dev/sdk`, release `v0.50`, arquivo `include/freebsd/cam/cam_ccb.h` e `include/freebsd/cam/scsi/scsi_pass.h`.

Confirmações diretas dos headers:

- `CAM_VERSION = 0x19`.
- `CAMIOCOMMAND = _IOWR(CAM_VERSION, 2, union ccb)`.
- `CAM_CDB_POINTER = 0x1`.
- `CAM_DIR_IN = 0x40`, `CAM_DIR_OUT = 0x80`.
- `CAM_DEV_QFRZDIS = 0x400`.
- `CAM_PASS_ERR_RECOVER = 0x10000`.
- `scsiio_cdb_ptr()` escolhe `cdb_io.cdb_ptr` quando CAM_CDB_POINTER está ligado; caso contrário, usa `cdb_io.cdb_bytes`.

A estrutura `ccb_hdr` do SDK coloca `func_code` em `+0x50), `status` em `+0x54), `flags` em `+0x70) e `timeout` em `+0xB0). A estrutura `ccb_scsiio` coloca `data_ptr` em `+0xD8), `dxfer_len` em `+0xE0), `cdb_len` em `+0xF7) e a união `cdb_io` em `+0x100). Isso corresponde aos campos relevantes do CAM v0x19 e aos offsets de cabeçalho/transferência já observados no ShellCore.

### Defeito confirmado na v1.1.2 anterior

A v1.1.2 anterior gravava o ponteiro CDB em `+0x1F0), comprimento em `+0x1F8), um valor de 16 bits em `+0x1E0) e outro byte em `+0x20A). Esses locais não correspondem aos membros `cdb_io` e `cdb_len` de `ccb_scsiio` do SDK v0.50. A alocação de CCB de 0x4E0 bytes não tornava esses offsets corretos; os stores estavam fora dos campos CAM que pretendiam configurar.

### Correção aplicada em fonte

O bloco de SCSI INQUIRY em `src/ddd_reader_v112.c` foi corrigido para:

- usar o CDB embutido em `frame+0x100`;
- gravar `cdb_len=6` em `frame+0xF7`;
- manter `data_ptr=+0xD8), `dxfer_len=+0xE0), `timeout=+0xB0);
- não definir `CAM_CDB_POINTER`, em linha com o uso de CDB embutido identificado na rotina ShellCore;
- remover os stores sem correspondência em `+0x1E0), `+0x1F0), `+0x1F8) e `+0x20A`;
- manter `CAM_DIR_IN | CAM_DEV_QFRZDIS | CAM_PASS_ERR_RECOVER`.

A direção IN é coerente com a leitura do buffer de resposta de INQUIRY. O código ainda é uma montagem manual de CCB; não foi convertido para `cam_fill_csio()` nesta revisão. A razão é preservar controle explícito sobre o layout até a validação de tamanho/alinhamento do CCB em compilação.

### Limite da conclusão

Os headers v0.50 são a fonte do SDK que o workflow instala e declaram CAM v0x19, o mesmo número observado na rotina ShellCore. Isso confirma a compatibilidade nominal da versão e os offsets descritos acima. Ainda não demonstra que todos os detalhes internos do kernel PS5 correspondem byte a byte ao SDK, nem valida runtime. A alteração precisa passar pelo build CI; nenhum ELF CAM deve ser executado no console até revisão do resultado e avaliação de estabilidade.
