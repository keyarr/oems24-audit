# Unlock SM-S928B (e3q) com toolsfv One UI 7

Estado: DESBLOQUEADO em 2026-12-27. Ensaio inofensivo com
`QET DOWNLOAD = 1` no DZDP, toggle de OEM ativado pela UI (byte
`0x7FFFF` de `persistent` em `01`), `toolsfv-byh2.bin` gravado
(741.376 bytes, hash `8ca8ccd5...`) e desbloqueio confirmado na tela
de aviso do loader BYH2. Pos-unlock medido: `flash.locked=0`,
`ulcnt=1`, `verifiedbootstate=orange`, `vbmeta.device_state=unlocked`,
`warranty_bit=0`, Android DZDP subindo sob o loader BYH2.

## Aparelho

- Modelo: SM-S928B (e3q), CSC ZTO.
- Build atual: S928BXXU5DZDP (One UI 8.5, patch 2026-04-05), bit 5.
- Root: KernelSU ativo (`su` -> `u:r:ksu:s0`).
- Bloqueado: `ro.boot.flash.locked=1`, `ro.boot.other.locked=1`,
  `ro.boot.ulcnt=0`, `ro.boot.warranty_bit=0`, `ro.boot.verifiedbootstate=green`.
- Knox Guard: `ro.boot.kg=0x4`, `knox.kg.state=Completed`, `ro.boot.kg.bit=00`.
- `ro.oem_unlock_supported` esta vazio/ausente no estado atual; sera definido
  para `1` via `resetprop`, como na issue.
- Particoes: `toolsfv` = `/dev/block/sda44` (2 MiB),
  `persistent` = `/dev/block/sda20` (512 KiB, ultimo byte `00`).

## Revisao independente

O subagente revisor nao encontrou bloqueantes no script nem nas imagens.
Confirmou de forma independente:

- Checksums de FV e FFS iguais aos validadores do QcomBds, FvDxe e DxeCore.
- Block map `1448 x 0x200` e conservador; o parser nao usa block length, so
  limita pelo `FvLength`. `181 x 0x1000` passaria igual, mas aumenta o diff.
- O QcomBds do DZDP tem o mesmo caminho vulneravel do DZG1: teste de magia ELF
  em `0x1806c`/`0x180ac` e, para nao ELF, salto para `0x18138` chamando
  `0x17f44` sem verificacao.
- O FV interno, o LZMA e o `LinuxLoader` do BYH2 estao intactos; o GUID novo
  nao colide com UEFI, ABLs, backups ou `persistent`.
- A escrita parcial de 741.376 bytes e suficiente; o iterador para em
  `FvHeader + FvLength` e ignora a cauda da particao.

A medicao real da issue foi feita em DZG1 (julho de 2026), nao em DZDP. O
codigo do DZDP tem o mesmo caminho, mas o boot real com o BYH2 ainda nao foi
testado neste aparelho.

## Arquivos gerados

Fonte escolhida: ABL One UI 7 BYH2 (mesmo build do relato da issue #10).

| Arquivo | Origem | SHA-256 |
|---|---|---|
| `unlock/byh2/abl.elf` | BL `S928BXXS4BYH2` (Portugal/EUR, multi-CSC) | `b9084659255cd7a3fc5f2fe423fd49984e43ae9c5d87254998f53fc9bbe04428` |
| `unlock/toolsfv-byh2.bin` | FV externo do BYH2 reempacotado | `8ca8ccd582d38fac4120811cd1d04fd61ba515729b0aacc1eaf0a1cee1a34744` |

Proveniencia do download: zip `BL_S928BXXS4BYH2_...zip`
SHA-256 `bf82f18312847c25e3275aec064b94431f773673a12eced84e6a80762a8089b8`;
tar interno `BL_S928BXXS4BYH2_...tar.md5`
SHA-256 `9bad47a42e29cdbf5af163b116f25871fd433b3d8a15f44bda3e084f11a67f5f`.
A assinatura Samsung do tar nao foi verificada localmente.

Alternativa disponivel: `unlock/toolsfv-byda.bin`
(`85aed2f2d4b8ccf977e23f0666c87516e384862e824ff3ad946ba2ea61cea49f`),
gerada do BYDA `S928BXXU4BYDA`. O BYH2 e preferivel por ser o build testado
no relato.

Backups locais das particoes atuais em `unlock/backup/`:

| Arquivo | SHA-256 |
|---|---|
| `toolsfv.orig.bin` | `f474462dfcb6b7b0e48213e87ce20805701615a4092970b2efd59dc6f878d03b` |
| `persistent.orig.bin` | `066f72695e6b8c0e7771774e2665540b7c2f35d9674361d34eaee03792144fb6` |
| `abl.orig.img` | `49ff63c8b82e1513ea6c41cd5229fa088eee272e238419a8f3067b1abcb9d7eb` |

A cauda atual de `toolsfv` depois de `0xB5000` tem zeros e logs antigos em
`0x10A000..0x14E807`; o signer antigo fica em `0x90000..0x91000`, dentro dos
741.376 bytes que serao sobrescritos.

## Montagem do toolsfv

Script: `unlock/build_toolsfv.py` (perfis `byh2` e `byda`, SHA do ABL fixado).
Testes offline: `unlock/test_build_toolsfv.py`.

O FV externo do ABL tem 0x252000 bytes (maior que a particao de 2 MiB).
Alteracoes em relacao ao FV da Samsung:

- `FvLength` em 0x20: 0x252000 -> 0xB5000 (741.376 bytes).
- Block map em 0x38: 4752 x 0x200 -> 1448 x 0x200.
- Checksum do cabecalho do FV em 0x32.
- GUID do FFS compactado em 0x48: `9e21fd93-...` -> GUID novo
  `1be3d2e3-26a3-5a04-a7a1-1a32db4a9f75`, sem colisao no `uefioneui8.5.img`,
  nos ABLs, nos backups e no `persistent`.
- Checksum do cabecalho do FFS em 0x58.

O payload LZMA, o FV interno `046fae99-cf2e-49ed-a6a8-a1488b7e80d3` e o
`LinuxLoader` do BYH2 ficam byte a byte iguais aos da Samsung. Validado com
parser proprio, `uefi_firmware` e teste de regressao: 23 bytes alterados,
tamanho de 181 blocos de 4096 bytes, checksums e padding 0xFF corretos.

## Riscos e recuperacao

- O desbloqueio faz factory reset e apaga todos os dados.
- Um `toolsfv` invalido pode deixar o aparelho sem Android e sem Download
  mode, restando apenas assistencia Samsung.
- Restaurar `toolsfv.orig.bin` por `dd` exige Android e root funcionando. O
  plano B medido na issue e restaurar o `quest.fv` assinado da Samsung por
  Odin/odin4 com o Download mode ativo, ou gravar firmware completo; esse
  caminho tambem pode falhar se o bootloader nao iniciar.
- Guardar `toolsfv-byh2.bin` e os backups em mais de um lugar.
- Nao instalar atualizacoes depois do desbloqueio. Atualizacoes podem fechar
  a falha no boot code/uefi ou substituir o `toolsfv`; o LinuxLoader antigo do
  BYH2 precisa continuar em `toolsfv`. Se o loader original voltar a rodar,
  o portao novo sempre nega o desbloqueio e pode reaplicar o lock com wipe.
- O desbloqueio so dura enquanto a copia BYH2 permanecer em `toolsfv` e o
  aparelho nao receber um bootloader/boot chain corrigido.

## Pendencias antes de qualquer escrita

1. Usuario confirmar que o backup dos dados pessoais terminou. FEITO
   em 2026-12-27.
2. Ensaio inofensivo de volume no DZDP: FEITO em 2026-12-27.
   `QET DOWNLOAD = 1` confirmado na tela azul do Odin e
   `toolsfv.orig.bin` restaurado com hash conferido. Para chegar ao
   Download Mode no DZDP foi preciso ativar o Modo de manutencao com
   "criar log" desligado; sem isso aparece a tela azul
   `[Reboot Device - D145]`, sem USB e sem a linha QET.
3. Autorizar a escrita no aparelho. FEITO em 2026-12-27: toggle ativado,
   `toolsfv-byh2.bin` gravado com hash conferido e desbloqueio feito
   na sequencia de teclas do item 5 em diante.

## Procedimento previsto (somente apos aprovacao)

1. Rodar `unlock/precheck.sh`, somente leitura, e exigir todos os checks PASS:
   build/modelo, root, estado bloqueado inicial, Knox Guard `Completed`,
   hashes das particoes e dos arquivos locais, ultimo byte do `persistent`
   igual a `00`, bateria >= 50 por cento e nenhuma atualizacao pendente em
   `/data/ota_package`.
2. Expor o toggle "OEM unlocking" com `resetprop` em memoria:
   `ro.boot.other.locked=0` e `ro.oem_unlock_supported=1` (medido vazio no
   estado atual, por isso os dois props precisam ser definidos). No DZDP o
   `resetprop` simples nao pega no segundo prop, que ja existe vazio como
   `ro.*`; la funcionou `resetprop -n ro.oem_unlock_supported 1`.
   Ativar o toggle na UI (caminho medido na issue), conferir o byte 524287
   (`0x7FFFF`) do `persistent` igual a `01` e comparar o restante com o
   backup. Escrita direta em `persistent` fica so como alternativa se a UI
   falhar, tambem com backup e releitura.
3. Desligar o aparelho ou seguir para a gravacao via root. Gravar exatamente
   741.376 bytes no inicio de `toolsfv`:
   `dd if=toolsfv-byh2.bin of=/dev/block/by-name/toolsfv bs=4096 count=181 conv=fsync`
   seguido de `sync`.
4. Reler: os primeiros 741.376 bytes devem ter SHA-256
   `8ca8ccd582d38fac4120811cd1d04fd61ba515729b0aacc1eaf0a1cee1a34744`;
   a cauda `0xB5000..0x1FFFFF` deve continuar igual a `toolsfv.orig.bin`.
5. Com o Modo de manutencao ativo e "criar log" desligado, desligar dentro
   dele, segurar volume+ e volume- e conectar o cabo. Sem o Modo de
   manutencao o DZDP mostra `[Reboot Device - D145]` em vez da tela de aviso.
6. Na tela de aviso: segurar volume+ (`Device unlock mode`), confirmar
   `Unlock bootloader?` com volume+. O aparelho apaga os dados e reinicia.
   A issue observou tres inicializacoes: duas curtas e a terceira estavel.
7. Conferir pos-unlock: `ro.boot.ulcnt=1`, `ro.boot.verifiedbootstate` em
   laranja/Unverified, `ro.boot.warranty_bit` observado e sistema iniciando.
   Nao aceitar atualizacoes e manter o `toolsfv-byh2.bin` no lugar.
