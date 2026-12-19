# DDD Reader — comparação com ddd_pair_dump

Data da análise: 2026-12-19

## Escopo e fontes

Comparação estática entre:

- Código fornecido pelo usuário do repositório `earthonion/ddd_pair_dump`: `main.c`, `Makefile` e `README.md`.
- Implementação local `src/ddd_reader_v112.c` na branch `work/ddd-reader-v1.1.1-cam-inquiry`.
- Evidências estáticas já registradas em `docs/DDD_STATUS_FLOW_FINDINGS.md`, referentes ao ShellCore do firmware investigado.

Nenhum dos dois ELFs foi executado nesta análise. Esta nota não afirma que o transporte CAM ou a leitura do drive funcionem no console.

## Resumo executivo

O `ddd_pair_dump` é uma referência útil porque usa as estruturas CAM tipadas do SDK (`union ccb`, `ccb.csio` e `cam_fill_csio()`) em vez de construir todo o CCB por offsets. Seu fluxo de certificado também fornece uma implementação legível dos comandos SCSI `0xA3` e `0xA4`.

A principal diferença técnica é que o `ddd_pair_dump` configura um CCB SCSI com `cam_fill_csio()` e copia o CDB para `ccb.csio.cdb_io.cdb_bytes` (CDB embutido). A v1.1.2 atual constrói um buffer de 0x4E0 bytes por offsets e configura um ponteiro externo de CDB em `+0x1F0`, além de preencher manualmente campos e flags. Essa diferença deve ser resolvida por comparação com o CAM v0x19 do alvo antes de qualquer nova tentativa CAM.

## Comparação por subsistema

| Área | ddd_pair_dump | DDD Reader v1.1.2 | Avaliação |
|---|---|---|---|
| CCB | `union ccb` tipado | buffer bruto de `0x4E0` bytes | Preferir ABI tipada se os headers forem comprovadamente compatíveis com CAM v0x19 do alvo. |
| Inicialização SCSI | `cam_fill_csio()` | stores manuais em offsets | O helper do SDK reduz erros de layout, mas não prova compatibilidade do SDK com o kernel PS5. |
| CDB | Copiado para `cdb_io.cdb_bytes` | ponteiro externo em `+0x1F0`, comprimento em `+0x1F8` | Divergência crítica: ShellCore foi observado copiando o CDB para a área embutida; o modo ponteiro da v1.1.2 ainda não está validado. |
| Direção | `CAM_DIR_OUT` para A3 e `CAM_DIR_IN` para A4 | `CAM_DIR_IN` para INQUIRY | Os valores devem seguir os headers do CAM v0x19. A3/A4 do dump corroboram a semântica de direção encontrada na auditoria ShellCore. |
| Flags | `cam_fill_csio()` recebe `cam_dir | CAM_DEV_QFRZDIS` | v1.1.2 grava `0x80 | 0x10400 | 0x1` | Não transplantar o conjunto de flags sem mapear cada bit e o campo correto. |
| Timeout | 10.000 ms passado ao helper | 10.000 ms em `+0xB0` | Valor coincide com a observação estática do ShellCore. |
| Tamanho CCB | Definido pelo header/SDK | `CAM_FRAME_SIZE=0x4E0` | Tamanho coincide com a alocação observada no ShellCore; tamanho igual não valida os offsets. |
| Descoberta CAM | Procura `/dev/pass0..9` | consulta `/dev/xpt0` com `CAMGETPASSTHRU` e abre caminho retornado | A v1.1.2 segue o fluxo de descoberta identificado no ShellCore. O dump oferece uma alternativa simplificada, não prova que os nós sejam equivalentes em todos os consoles. |
| DDD ioctl | estrutura de 0x28 bytes, zera tudo | estrutura de 0x28 bytes, zera tudo | Layout declarado é compatível em tamanho e offsets observados; o primeiro dword permanece sem semântica confirmada. |
| Certificado | executa A3/A4 e extrai 224 bytes | não executa A3/A4 | A rotina do dump é referência para etapa futura, após ABI CAM validada. |
| Registro | tenta `GEN_REGISTER` com 224 e 240 bytes | não chama registro | Manter fora dos testes de diagnóstico; os dois formatos são tentativas do próprio projeto, não um contrato comprovado. |

## Achados detalhados

### 1. Estrutura CAM tipada versus offsets manuais

O código externo declara:

```c
union ccb ccb;
memset(&ccb, 0, sizeof(ccb));

cam_fill_csio(&ccb.csio, 0, NULL,
              cam_dir | CAM_DEV_QFRZDIS,
              CAM_TAG_ACTION_NONE,
              data, data_len,
              sizeof(ccb.csio.sense_data),
              cdb_len, 10000);

memcpy(ccb.csio.cdb_io.cdb_bytes, cdb, cdb_len);
ioctl(fd, CAMIOCOMMAND, &ccb);
```

A v1.1.2, por sua vez, escreve diretamente em `frame+0x50`, `+0x70`, `+0xB0`, `+0xD8`, `+0xE0`, `+0x1E0`, `+0x1F0`, `+0x1F8` e `+0x20A`.

A auditoria ShellCore já mapeou parte desses campos e observou que o helper interno configura um CDB de 12 bytes na área embutida. Isso torna necessário verificar, no header exato CAM v0x19 usado pelo SDK, a posição e o significado de cada membro de `ccb_scsiio`, incluindo o union do CDB e os flags de CDB pointer. Não se deve assumir que um header de versão CAM diferente mantém offsets idênticos.

### 2. Direção dos dados e comandos A3/A4

O código externo chama:

- A3 com `CAM_DIR_OUT` e buffer de 20 bytes, enviando dados ao drive.
- A4 com `CAM_DIR_IN` e buffer de 228 bytes, recebendo a resposta.

A auditoria estática do ShellCore também identificou A3 como transferência data-out de 20 bytes e A4 como data-in de 0xE4 bytes, com marcador de resposta e certificado de 0xE0 bytes.

Essa concordância é forte evidência de que a sequência e os comprimentos foram reproduzidos de forma coerente. Ainda não é evidência de que o código externo seja seguro ou compatível para execução no firmware do usuário.

### 3. Envelope DDD de 0x28 bytes

O código externo define:

```c
struct ddd_ioctl {
    uint8_t  pad[4];
    int32_t  in_size;
    uint8_t *in_buf;
    int32_t  out_size;
    uint8_t *out_buf;
    uint32_t status;
    uint32_t pad2;
};
```

Em x86-64, o tamanho esperado é 0x28 bytes, com o alinhamento do ponteiro após o campo de 32 bits em `+0x10`. Isso corresponde ao envelope observado na auditoria ShellCore:

- `+0x00`: primeiro dword sem significado/valor confirmado;
- `+0x04`: tamanho de entrada;
- `+0x08`: ponteiro de entrada;
- `+0x10`: tamanho de saída;
- `+0x14`: padding de alinhamento;
- `+0x18`: ponteiro de saída;
- `+0x20`: resultado do driver;
- `+0x24`: padding final.

Ambos os códigos zeram a estrutura inteira. Isso demonstra uma escolha comum de implementação, não que o primeiro dword deva ser zero. A evidência de call-sites do ShellCore mostra que esse primeiro dword não é explicitamente atribuído nos pontos auditados. A semântica deve continuar marcada como desconhecida.

### 4. Fluxo DDD implementado pelo dump

O programa externo:

1. obtém nonce com `0xC0284401`;
2. envia nonce ao drive por A3 e recebe certificado por A4;
3. tenta `0xC0284402` com certificado de 224 bytes e, em caso de falha, certificado+nonce de 240 bytes;
4. consulta `0xC0284406` primeiro sem certificado e depois com certificado+nonce.

A auditoria ShellCore confirma a existência das quatro operações relevantes no fluxo de pairing, mas também indica que a consulta básica de status pode seguir com certificado NULL e comprimento zero quando a extração falha. Portanto, CAM não precisa ser a primeira etapa de um diagnóstico isolado do status.

O dump também define `DDD_CHECK_REGISTER` (`0xC0284403`), mas não chama essa constante no código fornecido. Não há implementação de restauração de dados de pairing.

### 5. Alterações de credenciais no programa externo

Antes de abrir `/dev/ddd`, o programa chama `kernel_set_ucred_authid()`, `kernel_get_ucred_caps()`, `kernel_set_ucred_caps()` e `setuid(0)`. Isso faz parte do comportamento do código externo e não deve ser copiado para a v1.1.2 sem necessidade técnica comprovada e revisão separada.

## Problemas e riscos identificados no código externo

1. A estrutura DDD é zerada integralmente, inclusive o primeiro dword ainda não explicado pela análise do ShellCore.
2. `ddd_call()` considera qualquer retorno de `ioctl` diferente de zero como falha; isso é uma convenção de tratamento do programa, não documentação completa do contrato do driver.
3. O resultado de `write()` ao salvar dumps não é validado quanto a escrita parcial ou erro.
4. A rotina tenta dois formatos diferentes de entrada para `GEN_REGISTER`; isso deve ser tratado como experimentação, não como especificação.
5. O código altera credenciais/capacidades do processo.
6. O programa salva nonce, certificado e requisição em arquivos locais. Esses artefatos podem conter material sensível de pairing.

## Decisões para o DDD Reader

### Fazer agora — somente análise e documentação

- Usar os headers CAM v0x19 do SDK como referência e confrontá-los membro a membro com os offsets derivados do ShellCore.
- Identificar se o SDK incluído no workflow usa CAM v0x19 ou outra versão.
- Documentar a diferença entre CDB embutido e CDB por ponteiro.
- Preservar o probe v1.1.2-R separado: ele não executa operações de dispositivo e serve apenas para isolar a estabilidade básica do payload.

### Não fazer nesta revisão

- Não substituir os offsets da v1.1.2 por `cam_fill_csio()` sem confirmar a versão e layout dos headers.
- Não copiar a sequência A3/A4 para um ELF de teste.
- Não chamar `GEN_REGISTER`, `CHECK_REGISTER` ou operações de exclusão.
- Não executar o ELF do repositório externo.
- Não enviar novo payload CAM ao console nesta fase.

## Próxima porta de validação

Antes de qualquer alteração executável na CAM v1.1.2, obter e comparar:

1. `cam/cam.h`, `cam/cam_ccb.h` e `cam/scsi/scsi_pass.h` do SDK efetivamente usado no build;
2. a versão CAM declarada nesses headers;
3. `offsetof`/tamanhos dos membros relevantes de `union ccb` e `ccb_scsiio`;
4. o resultado dessa comparação com os offsets de ShellCore já documentados.

Somente após essa comparação será possível decidir se a implementação tipada pode substituir o CCB bruto. Mesmo com compilação bem-sucedida, a compatibilidade de runtime e o funcionamento físico do drive continuarão sem confirmação até testes controlados no hardware.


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
