# GS Boost — otimizador de PC

Protótipo feito para o PC do Gabriel (Ryzen 7 5700X + RTX 4060 Ti 8 GB +
32 GB DDR4-3200 + NVMe), inspirado nos apps de "boost" famosos, mas com
três diferenças importantes:

1. **Diagnóstico primeiro** — mostra CPU, GPU, RAM (velocidade real),
   placa-mãe, Windows, Hz do monitor e plano de energia.
2. **Tudo é reversível** — cada alteração guarda o valor anterior em
   `%LOCALAPPDATA%\GSBoost\backup.json (ou a pasta antiga `GabrielBoost`, se já existir — compatibilidade)` e o botão *Reverter tudo*
   restaura exatamente como estava.
3. **Sem promessa mágica** — cada tweak tem um selo de evidência
   (alta / média / experimental). Nada de "+200 FPS garantido".

## O que ele NÃO faz (de propósito)

- Não abre, lê nem injeta código no processo de jogos/aplicativos
  (zero risco de anticheat por isso).
- Não desativa Windows Defender/antivírus, Secure Boot, TPM ou anticheat.
- Não faz "limpeza de registro" nem "limpeza de RAM" (placebo clássico).
- Não mexe na BIOS sozinho. XMP/DOCP, PBO e Curve Optimizer são guiados
  manualmente, porque um valor errado pode travar o PC.

## Como usar (Windows)

Requer Python 3.10+ instalado (python.org, marcando "Add to PATH") —
ou gere o `.exe` com `build_exe.bat`.

```bat
python gabriel_boost.py              :: abre a interface
python gabriel_boost.py --scan       :: só diagnóstico (não altera nada)
python gabriel_boost.py --apply-safe --dry-run   :: simula
python gabriel_boost.py --apply-safe             :: aplica os seguros
python gabriel_boost.py --restore                :: desfaz tudo
```

Ordem recomendada: **diagnosticar → simular → aplicar → benchmark →
comparar**. Se piorar, reverta.

## Tweaks incluídos

| Tweak | Evidência | Padrão |
|---|---|---|
| Plano de energia Desempenho Máximo | média | ligado |
| Windows Game Mode | média | ligado |
| Game DVR (gravação em fundo) desligado | média | ligado |
| Aceleração do mouse desligada | alta p/ consistência | ligado |
| Jogo escolhido na GPU dedicada (alto desempenho) | média | ligado |
| HAGS (agendamento de GPU por hardware) | experimental | desligado |
| Desativar otimizações de tela cheia | experimental | desligado |
| Limpeza de temporários > 7 dias (com prévia) | organização | manual |

## Como medir de verdade (antes/depois)

FPS médio sozinho engana. O que importa em jogo é **1% low** e
**frametime** (stutter). Protocolo:

1. Use o benchmark interno do jogo (ou uma cena repetível) e o
   CapFrameX ou PresentMon para capturar.
2. Rode o benchmark **3 vezes** antes de aplicar qualquer coisa;
   anote média, 1% low e 0.1% low (use a mediana das 3).
3. Aplique os tweaks, reinicie se pedido, rode **3 vezes** de novo
   nas mesmas condições (mesma resolução/config, mesmos apps abertos).
4. Só considere ganho se a mediana melhorar além da variação entre
   rodadas. Diferença de 1–2% é ruído.

## Checklist manual que costuma valer mais que qualquer tweak

- [ ] **XMP/DOCP ligado na BIOS** — RAM a 3200 MHz de verdade
      (o diagnóstico mostra a velocidade real; se aparecer 2133/2400,
      esse é provavelmente o maior ganho disponível).
- [ ] **Monitor no Hz máximo** no Windows (o diagnóstico mostra o Hz atual).
- [ ] **Reflex/low latency** ligado no jogo (testar "Ativado" vs o modo reforçado).
- [ ] **Driver NVIDIA atualizado** e, no painel, modo de energia
      "Preferir desempenho máximo" só para o jogo.
- [ ] **Temperaturas**: CPU/GPU durante a partida (HWMonitor). 5700X
      quente = boost menor. PBO + Curve Optimizer negativo leve
      (ex.: −15) pode ajudar se a refrigeração aguentar — testar estabilidade.
- [ ] **Resolução/config**: sombras e shader detail são os maiores
      custos em jogos competitivos; resolução menor = mais FPS.
- [ ] Fechar overlay/gravadores que você não usa (Discord, GeForce overlay)
      durante o benchmark para comparar limpo.

## Expectativa realista para esse PC

Com 5700X + 4060 Ti em 1080p baixo/competitivo, referências públicas
ficam aproximadamente entre **360–470 FPS médios** dependendo de jogo, config e
benchmark, com 1% lows bem abaixo disso. Se o seu PC já está nessa
faixa com XMP ligado e monitor no Hz certo, um otimizador honesto
entrega poucos % e menos stutter — não +45%. Ganhos gigantes nos
vídeos geralmente vêm de PC desconfigurado (RAM sem XMP, monitor em
60 Hz, plano de energia econômico, gravação em fundo) ou de comparações
em cenas diferentes.

## Próximos passos do projeto

- v0.2: leitura de frametime integrada (PresentMon) com gráfico antes/depois.
- v0.3: guia de BIOS por fabricante da placa-mãe (XMP/PBO/ReBAR) com fotos.
- v1.0: instalador `.exe` assinado, página do produto e — se fizer
  sentido — licença paga. Sem vender promessa que o benchmark não sustenta.

## Novidades da v0.2

- **Área de input lag**: botão/CLI `--input-lag` com Hz do monitor, ms por
  quadro, estado da aceleração do mouse e do Game DVR, ping/jitter e
  recomendações (Reflex, V-Sync/G-Sync, polling rate, cabo vs Wi-Fi).
- **Experimentos de registro reversíveis** (desligados por padrão, exigem
  admin e reinício): suspensão seletiva de USB e o clássico
  NetworkThrottlingIndex/SystemResponsiveness — este último rotulado como
  "placebo provável", incluído só para teste A/B com benchmark.

## A linha que não cruzamos

Mesmo com backup e por conta e risco do usuário, o GS Boost não inclui:
desativar Defender/antivírus, alterações em nível de kernel, contorno de
anticheat nem qualquer alteração/injeção no processo de jogos. Motivos
práticos: risco de ban (VAC/FACEIT/GamersClub), PC desprotegido e ganho de
FPS não comprovado. Se um dia o app virar produto, essas funções também
destruiriam a confiança que é o diferencial dele. O caminho "admin" do app
é: tweaks de registro documentados, reversíveis, um de cada vez, com
benchmark antes/depois registrado.

## Novidades da v0.3

- **Layout em guias**: Visão geral · Windows · Registro · Mouse ·
  Input Lag · Administrador.
- **Visão geral só informativa**: tipo de conexão atual (cabo/Wi-Fi),
  Hz atual do monitor (com ms por quadro).
- **Guia Administrador com log**: todo comando/ação executado pelo app é
  registrado com data/hora em `%LOCALAPPDATA%\GSBoost\admin.log (idem, pasta antiga é reaproveitada)`
  (também via CLI `--admin-log`), junto do ponto de restauração e do
  botão de reverter tudo.

## Novidades da v0.4 — .exe + atualização por comando

Sim: dá para compilar, publicar e atualizar igual a um programa normal.

**Como funciona o ciclo completo**

1. O código fica num repositório GitHub `gabrielboost`.
2. Ao criar uma tag `v0.4.0`, o GitHub Actions
   (`.github/workflows/build-windows.yml`) compila o `GSBoost.exe`
   numa máquina Windows, roda os testes, gera o `update.json` com o
   SHA256 do executável e publica tudo numa *release*.
3. No PC do usuário, o app consulta
   `https://github.com/gwsouza/gabrielboost/releases/latest/download/update.json`,
   compara a versão, baixa o novo `.exe`, **confere o SHA256** e só então
   troca o executável (guardando `.bak` da versão anterior) e reabre.

**Comandos**

```bat
GSBoost.exe --version
GSBoost.exe --check-update
GSBoost.exe --update
GSBoost.exe --gerar-key-admin
```

> O `.exe` publicado é *windowed* (sem console): comandos que produzem
> saída (`--gerar-key-admin`, `--gerar-key`, `--gerar-segredo`,
> `--licenca`, `--version` etc.) mostram o resultado numa **caixa de
> diálogo com botão Copiar** — redirecionar para arquivo
> (`> key-admin.txt`) não funciona nesse tipo de executável. Rodando
> pelo Python (`python gabriel_boost.py --gerar-key-admin`), a saída
> vai para o console normalmente.

Na interface, os botões ficam na guia **Administrador**.

**Para publicar uma nova versão**

```bash
# 1) subir VERSION em gabriel_boost.py, commitar
git tag v0.5.1
git push origin main --tags
# 2) o Actions compila e publica a release sozinho
```

**Observações honestas**

- A compilação precisa rodar no Windows (aqui o ambiente é Linux), por
  isso usamos o GitHub Actions como "fábrica" do .exe.
- Sem certificado de assinatura de código, o Windows SmartScreen pode
  mostrar "editor desconhecido" nas primeiras versões. Assinar é o passo
  natural quando virar produto.
- Antes da primeira release, troque `gwsouza` em
  `DEFAULT_UPDATE_MANIFEST_URL` pelo usuário real do GitHub.


## Novidades da v0.5 — layout novo, toggles, keys e temas

- **Layout tecnológico**: tema escuro premium, barra lateral de navegação
  com hover/estado ativo, cards arredondados, destaque **vermelho neon sobre preto** e
  cabeçalho com nome, versão e status. As guias viraram páginas na sidebar:
  Visão geral · Windows · Registro · Mouse · Input Lag · Administrador.
- **Botões liga/desliga (toggles animados)** para cada modificação,
  refletindo o estado real detectado no PC. Ao alternar, o app aplica ou
  reverte **aquele tweak** individualmente, com backup prévio dos valores
  originais e registro no log do Administrador. Simulação e "Reverter
  tudo" continuam acessíveis em cada página.
- **Ativação por key (sem login/senha)**: ao abrir sem ativação válida,
  o app abre uma **janelinha compacta de ativação** (420×470, centralizada,
  estilo tela de login) pedindo uma **key** no formato
  `GSB-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX` (payload assinado com
  HMAC-SHA256: tipo cliente/admin, duração, emissão e id). Key válida
  fica registrada neste PC (`licenca.json`, só o hash da key) e não é
  pedida de novo enquanto estiver válida; expirada, o app pede uma nova.
  A validade conta a partir da **ativação**. O cabeçalho mostra o status
  (ex.: "Cliente · 23 dias restantes" ou "Admin · permanente").
  Ao clicar em Ativar, a janelinha mostra **carregamento animado**
  (spinner + barra, "Validando key..." → "Ativando..." → "Carregando
  GS Boost...") com campo/botão desabilitados; erro para o loading e
  mostra a mensagem sem fechar. Já ativado, a abertura mostra uma
  **splash compacta** com logo e barra enquanto lê licença/preferências.
  CLI: `--ativar KEY` e `--licenca`.
- **Painel de Administrador só com key admin** (permanente): para
  clientes a página nem aparece na sidebar. No painel, gerador de keys
  de **1, 7, 30 e 365 dias** (e key admin, com confirmação), botão
  copiar e histórico local das keys geradas (id/tipo/validade — a key
  em si não fica guardada).
- **Botão "Solicite sua key"** na tela de ativação (abaixo do Ativar):
  abre no navegador o link do servidor de Discord. Para configurar:
  no painel **Administrador** → "Link do Discord para solicitar key" →
  cole o convite (ex.: `https://discord.gg/seu-servidor`) → **Salvar
  link** (fica em `preferencias.json`, neste PC). Para os clientes
  verem o link na instalação deles, defina também a constante
  `DISCORD_INVITE_URL` em `gabriel_boost.py` antes de compilar/publicar
  a release. Sem link configurado, o botão mostra o aviso "Link do
  Discord ainda não configurado" em vez de abrir algo quebrado.
- **Tema dark/white**: chave deslizante na barra superior (bolinha à
  esquerda com meia-lua = dark, à direita com sol = white, desliza
  animada ao clicar), preferência salva em
  `preferencias.json` e aplicada na hora (padrão dark, vermelho neon
  como destaque nos dois temas).
- **Sem janela de console/PowerShell**: todos os comandos internos
  (PowerShell, `powercfg`, `ping`, `reg`) rodam ocultos via
  `CREATE_NO_WINDOW` + `STARTUPINFO` oculto, por um helper central.
- **Ícone e informações de versão** embutidos no `.exe`
  (`assets/make_icon.py` gera o monograma GS vermelho neon em `assets/gsboost.ico`, múltiplos tamanhos, na fábrica; `version_info.txt`
  traz CompanyName/ProductName/FileVersion).

### SmartScreen: o que dá e o que não dá para fazer

O aviso azul "O Windows protegeu seu PC / editor desconhecido" **não some
sem certificado de assinatura de código** — nenhum ajuste de código muda
isso, e desconfie de quem promete o contrário. O que a v0.5 faz é
mitigar: ícone próprio, informações de versão completas e o executável
sempre baixado da release oficial. A reputação do SmartScreen também
melhora com o tempo/downloads do mesmo arquivo assinado.

Caminhos reais para eliminar o aviso, quando fizer sentido:

1. **Azure Trusted Signing** (Microsoft): assinatura em nuvem, mais
   barata, integrada ao GitHub Actions; exige conta Azure e validação de
   identidade/empresa.
2. **Certificado OV** (Organization Validation): mais acessível, mas a
   reputação é construída aos poucos com downloads.
3. **Certificado EV** (Extended Validation): reputação imediata no
   SmartScreen, porém o mais caro e com token físico/nuvem HSM.

Enquanto isso, o caminho para o usuário é o de sempre: **Mais
informações → Executar assim mesmo** — só para o `.exe` baixado da
release oficial do repositório.

### Como testar a v0.5

1. Publique a release `v0.5.0` (antes, aplique a alteração do workflow em
   `docs/workflow-v0.5.md` para o `.exe` sair com ícone/versão).
2. No app antigo, Administrador → **Baixar e instalar atualização** e
   confirme que ele reabre já na v0.5.0 (o atualizador compara a versão
   do código, que subiu para `0.5.0`).
3. Confira a sidebar e os cards; ligue/desligue um tweak seguro (ex.:
   Game Mode) e veja o log na página Administrador.
4. Ative com a key admin, gere uma key de 1 dia no painel e
   confira o histórico; feche e reabra o app (não deve pedir
   key de novo). Alterne o tema dark/white na barra superior.
5. Observe que nenhuma janela de PowerShell/console abre durante o uso.


### Rebrand v0.5: GabrielBoost → GS Boost

O app passa a se chamar **GS Boost**, tema **vermelho neon + preto**, e o
executável publicado passa a ser **`GSBoost.exe`**. O repositório continua
`gwsouza/gabrielboost` (a URL do manifesto `update.json` não muda). Dados
existentes são preservados: se a pasta antiga
`%LOCALAPPDATA%\GabrielBoost` existir, ela continua sendo usada para
backup, log e ativação; instalações novas usam
`%LOCALAPPDATA%\GSBoost`.

**Impacto no atualizador:** o `update.json` gerado pela fábrica aponta
para `.../releases/latest/download/GSBoost.exe` (nome novo do asset).
Quem atualizar a partir do `GabrielBoost.exe` antigo recebe o arquivo
novo e a troca acontece **no lugar** (o executável atual é substituído,
mantendo o nome antigo no disco, com `.bak` de segurança) — funciona,
mas para ficar com o nome novo basta baixar o `GSBoost.exe` da release
uma vez. Daí em diante, atualizações seguem automáticas.

### Página Rede e página inicial com checklist (v0.5)

- **Nova página Rede** na sidebar, separando as funções de rede:
  - *Diagnóstico da internet* (somente leitura): tipo de conexão
    (cabo/Wi-Fi), adaptador, IP local, gateway, DNS e velocidade do link.
  - *Teste de ping sob demanda* (20 amostras, em thread, comandos
    ocultos): alvo editável (o diagnóstico preenche o gateway) e botões
    rápidos para 1.1.1.1 e 8.8.8.8, com latência mín/média/máx,
    **jitter** (variação média entre respostas seguidas), **perda de
    pacotes %** e interpretação simples (ex.: jitter alto = instabilidade).
  - *Teste de MTU* (somente diagnóstico): busca binária do maior payload
    sem fragmentação (`ping -f -l`) e MTU recomendado (payload + 28).
    **O app não altera o MTU** — mexer nisso só com teste A/B e reversão.
  - O tweak experimental NetworkThrottlingIndex/SystemResponsiveness
    mudou da página Registro para a página Rede; a página Input Lag
    ficou focada em monitor, mouse e Reflex (sem ping/rede).
  - Resultados registrados no log do Administrador.
  - CLI: `--rede` (diagnóstico + ping) e `--mtu`.
- **Página inicial (Visão geral) como dashboard de hardware + checklist**:
  no topo, cards de **uso ao vivo** (CPU %, GPU %, memória %,
  armazenamento %, com barra e atualização a cada 2 s só com a página
  visível) e grade de cards do hardware — CPU (núcleos/threads), GPU
  (VRAM/driver), memória (tipo DDR4/DDR5 e velocidade real), disco do
  sistema (modelo, NVMe/SSD/HDD, capacidade), sistema, placa-mãe,
  monitor (resolução/Hz/ms por quadro) e rede. Fontes sem
  dependências: CPU por delta de `GetSystemTimes`, memória por
  `GlobalMemoryStatusEx`, disco por `disk_usage` + `Get-PhysicalDisk`,
  GPU por `nvidia-smi` quando existe (uso, temperatura e VRAM; sem
  ele — AMD/Intel — o card mostra "—", sem inventar; temperatura de
  CPU não é exibida por não haver fonte confiável no Windows). VRAM
  vem do `nvidia-smi` ou do registro (`qwMemorySize`), nunca do
  `AdapterRAM` do WMI, que estoura em placas de 4 GB+. Tudo somente
  leitura. Ao lado de cada função, **✓ verde** se já está otimizada,
  **✗ vermelho** se não está (estado real detectado, o mesmo dos
  toggles) ou **?** quando não dá para detectar (sem chute). Itens
  informativos incluídos: RAM na velocidade nominal (XMP/DOCP), monitor
  no Hz máximo detectado e conexão por cabo. No topo, o resumo
  **"X de Y otimizações ativas"** com barra de progresso; clicar num
  item leva à página correspondente. CLI: `--checklist`.

### Modo máxima performance, Benchmark, Input Lag novo e avisos (v0.5)

- **Modo máxima performance sempre ligado** (premissa do otimizador —
  consumo de energia não é critério para jogar): a cada abertura do app
  (após a ativação), o perfil é garantido automaticamente — plano de
  energia Desempenho Máximo, Game Mode ligado, Game DVR desligado,
  aceleração do mouse desligada, jogo escolhido na GPU dedicada,
  otimizações de
  tela cheia desativadas e suspensão seletiva de USB desligada — sempre
  pelos mesmos caminhos reversíveis dos toggles, com backup. Se algo
  tiver sido alterado fora do app (ou desligado num toggle para teste),
  a próxima abertura reaplica; os toggles individuais continuam
  existindo para teste A/B dentro da sessão. Experimentais/placebo de
  registro (HAGS, NetworkThrottlingIndex) **não** entram no automático.
  Item que exigir administrador e falhar vira aviso de "ativo parcial"
  na Visão geral (status **"Modo máxima performance: ATIVO"**), sem
  travar a abertura; tudo fica registrado no log do Administrador.
- **Página Input Lag reformulada**: reúne as funções que reduzem
  latência (Game DVR, aceleração do mouse, otimizações de tela cheia,
  suspensão USB e plano de energia) — são os **mesmos toggles** das
  outras páginas, com estado sincronizado entre elas —, um **gráfico
  de barras empilhadas** com a **estimativa** de latência por etapa
  (mouse/polling, jogo/quadro, monitor e margem das otimizações
  pendentes), comparando o atual com o cenário recomendado, e um
  **relatório limpo** (Hz/ms por quadro, itens ✓/✗/? e no máximo 3
  recomendações práticas). A estimativa usa o Hz detectado, o FPS médio
  informado (vazio = Hz do monitor) e o polling do mouse; **não é
  medição** — input lag de ponta a ponta (clique→pixel) só se mede com
  hardware (ex.: LDAT), e o gráfico diz isso. CLI `--input-lag` imprime
  o mesmo relatório limpo.
- **Página Benchmark** (logo após a Visão geral, na área de
  diagnóstico): registro de rodadas com FPS médio, 1% low e 0.1% low —
  entrada manual ou **importação de CSV do CapFrameX/PresentMon** (sem
  dependências; aceita frametimes por quadro ou CSV de resumo, decimal
  com vírgula) —, com rótulo da rodada ("antes", "depois", nome do
  tweak), histórico salvo localmente (`benchmarks.json`), **gráfico de
  barras** comparando FPS médio e 1% low por rodada e **variação %**
  entre a primeira e a última rodada (ou entre duas selecionadas), com
  o aviso honesto de ruído: diferença menor que ~2% pode ser variação
  normal; o protocolo é 3 rodadas de cada lado e mediana. Botões para
  adicionar/remover rodada e limpar o histórico (com confirmação).
- **Avisos e recomendações** no fim da Visão geral (depois das infos e
  do checklist): dicas discretas, sem pop-up nem tom alarmante, a
  partir do diagnóstico real — RAM abaixo da velocidade nominal
  (sugerir XMP/DOCP na BIOS), monitor abaixo do Hz máximo detectado,
  conexão Wi-Fi (sugerir cabo) e driver de vídeo
  antigo quando a data é detectável. Se estiver tudo certo, uma linha
  positiva: "Nenhum aviso — seu PC está bem configurado."
- **Painel tipo "cmd" só onde há teste/diagnóstico**: a caixa de saída
  fica apenas em **Benchmark**, **Rede**, **Input Lag** e
  **Administrador** (log).
  Visão geral, Windows, Registro, Mouse e Jogos não têm mais a caixa —
  aplicar/reverter/simular mostra uma **mensagem curta de status na
  própria página** e o detalhe completo vai para o log do
  Administrador.

### Keys: bootstrap da key admin e o segredo de assinatura

O segredo que assina as keys **nunca vai para o repositório**. Ele vive
em três lugares que precisam ter o **mesmo valor**: seu PC
(`~/.gsboost-secret` ou variável `GSBOOST_SECRET`), o secret
`GSBOOST_SIGNING_SECRET` do GitHub (injetado no `.exe` pela fábrica —
ver `docs/workflow-v0.5.md`) e o seu cofre de senhas.

Primeira vez (Gabriel):

1. `GSBoost.exe --gerar-segredo` (ou `python gabriel_boost.py
   --gerar-segredo`) — cria `~/.gsboost-secret` e mostra o valor.
2. Cadastre esse valor no GitHub: repositório → Settings → Secrets and
   variables → Actions → New repository secret →
   `GSBOOST_SIGNING_SECRET`.
3. `GSBoost.exe --gerar-key-admin` — mostra a sua key admin permanente numa caixa com botão **Copiar** (o `.exe` é windowed, sem console).
   Guarde a key e o segredo; sem o segredo não dá para gerar keys novas
   que o `.exe` publicado reconheça (trocar o segredo invalida as keys
   já emitidas).
4. Ative o app com a key admin e gere as keys dos clientes pelo painel.

**Limitação honesta do licenciamento offline:** a validação é 100%
offline (assinatura HMAC dentro da key). Quem extrair o segredo de
dentro do `.exe` consegue forjar keys, e "uso único" de verdade —
impedir a mesma key em vários PCs, revogar, transferir — exige um
**servidor de licenças**. O código já tem a camada `LicenseProvider`
para plugar a validação online depois (rumo à 1.0) sem reescrever a
interface. Até lá, trate a key como um código de acesso com validade,
não como DRM inviolável.

### Correção visual v0.5.1 — barra de título e ícone

A barra branca nativa do Windows e o ícone de pena padrão do Tkinter
saíram: ativação, splash e janela principal usam **barra de título
própria mesclada com o tema** (dark/white), com ícone GS, switch de
tema e botões minimizar/maximizar/fechar; dá para arrastar pela barra
e redimensionar a janela principal pelas bordas. O ícone GS vai
embutido no código (PNGs em base64 + `.ico` gerado na pasta de dados
para a barra de tarefas/Alt+Tab), sem depender de arquivo externo.
Se algo falhar, o app volta à moldura nativa com o ícone correto;
`GSBOOST_NATIVE_CHROME=1` força a moldura nativa.

### Polimento visual v0.5.2 + ping/MTU ao vivo

Design system consistente nos temas dark e white, sem mudar
comportamento: cards compactos com borda neutra sutil e elevação
discreta (sem contorno vermelho em tudo), selos de evidência/admin/
reiniciar como chips pequenos arredondados, toggle menor com trilho
arredondado (ON vermelho neon com leve brilho, OFF cinza, bolinha com
sombra/anel e animação suave — mesmo padrão no switch lua/sol),
botões primário/secundário/ghost arredondados com hover/pressed/
disabled claros, sidebar com ícones de linha por página e item ativo
elegante, espaçamento em grade 4/8, coluna de conteúdo com largura
máxima (sem espaço morto em tela larga) e inputs/progresso/gráficos/
caixas no mesmo sistema.

Na página Rede, o teste de ping agora mostra **cada disparo ao vivo**
na caixinha tipo CMD (`[3/20] Resposta de 1.1.1.1: tempo=11ms`,
timeouts também), com contador, rolagem automática e o resumo
(média/mín/máx/jitter/perda) ao final. Há timeout por amostra e
timeout total (o teste nunca fica parado indefinidamente) e botão
**Cancelar teste**. O teste de MTU mostra cada tamanho testado ao
vivo, com o veredito (passou/fragmentaria/sem resposta) e o mesmo
cancelamento.

### Desvinculação de jogo específico (v0.5.2)

O GS Boost é um **otimizador de PC em geral**, não de um jogo só. A
antiga página específica virou **Jogos**: você escolhe o executável
(.exe) de qualquer jogo/aplicativo e os ajustes por aplicativo (GPU
dedicada, desativar otimizações de tela cheia) valem para ele, junto
da limpeza de temporários com prévia. Sem jogo escolhido, esses
ajustes simplesmente não aparecem — o resto do app funciona igual.

### Reinicialização pendente (v0.5.2)

Ajustes que só valem após reiniciar (HAGS, suspensão seletiva de USB,
tweak de rede) **não pedem reinício a cada mudança**: a alteração é
aplicada, o card mostra o chip "vale após reiniciar" e um aviso
discreto no topo da janela acumula tudo — "⟳ Reinicialização pendente
— reinicie o PC para aplicar todas as mudanças". Você configura tudo
e reinicia uma vez no final. A pendência persiste entre aberturas e
some sozinha quando o app detecta que o PC reiniciou (horário de
boot novo). Fechar o app com pendência mostra um único aviso gentil,
com opção de fechar mesmo assim.

### Keys geradas e validade (v0.5.2)

No painel Administrador, **"Ver keys geradas"** lista as keys já
geradas neste PC (tipo, duração, data de geração e a key completa),
com **Copiar** por item para reenviar ao cliente, **Excluir** por item
e **Limpar tudo** com confirmação. Para isso o histórico local
(`keys_geradas.json` na pasta de dados) passou a guardar a key
completa — **só no PC do admin e nunca no log**. Cuidado: esse
arquivo contém keys válidas; quem tiver acesso a ele pode usar as
keys. Keys geradas em versões antigas aparecem como "não registrada".
Excluir/limpar o histórico não invalida as keys, só apaga o registro
local.

A **validade só começa na ativação**, não na geração: uma key de 30
dias gerada hoje e ativada daqui a 30 dias vale por 30 dias inteiros
a partir da ativação.

### Dashboard de hardware, BIOS, novas funções e Limpeza (v0.5.2)

- **Visão geral como dashboard**: cards de uso ao vivo (CPU/GPU/
  memória/armazenamento, a cada 2 s com a página visível) e grade de
  hardware (CPU, GPU/VRAM, RAM DDR4/DDR5, disco NVMe/SSD/HDD, sistema,
  placa-mãe, monitor, rede), mantendo modo máxima performance,
  checklist (só itens principais) e avisos. Sem fonte confiável, o
  card mostra "—" (ex.: GPU AMD/Intel sem `nvidia-smi`, temperatura
  de CPU).
- **Página BIOS (somente leitura + guia)**: hero de análise, checklist
  ✓/✗/? do que o Windows expõe (versão/data da BIOS, placa-mãe, UEFI
  vs Legacy/CSM, Secure Boot, TPM 2.0, XMP/DOCP inferido, virtualização,
  Resizable BAR via BAR1 do `nvidia-smi`, Above 4G e PBO como "?") e,
  para cada item, onde mexer no setup conforme o fabricante detectado
  (Gigabyte/ASUS/MSI/ASRock) + avisos de segurança. O app **não escreve
  variáveis UEFI nem altera a BIOS**; o botão **Reiniciar para a BIOS**
  usa o recurso oficial do Windows (`shutdown /r /fw`, só UEFI, com
  confirmação). CLI: `--bios`.
- **Mais funções de PC em geral** (todas reversíveis com backup e selo
  de evidência; experimentais fora do modo automático): efeitos visuais
  para desempenho, transparência e animações desligadas, apps em
  segundo plano, Delivery Optimization sem upload P2P, não perturbar,
  Widgets e Copilot desligados, busca da web no Iniciar desligada,
  telemetria no mínimo, Fast Startup, repetição de teclado rápida,
  Sticky/Filter Keys desligados, Power Throttling e MPO desligados
  (experimentais), VRR, Nagle por interface (experimental/placebo
  provável) e **DNS rápido** com escolha Automático/1.1.1.1/8.8.8.8
  salvando o anterior.
- **Página Inicialização**: apps que abrem com o Windows (Run keys +
  pasta Startup) com toggle por app via chave oficial
  `StartupApproved`, igual ao Gerenciador de Tarefas.
- **Perfil League of Legends** na página Jogos: detecta a instalação e
  edita só os arquivos de configuração oficiais (`game.cfg`,
  `LeagueClientSettings.yaml`) com backup `.bak` — LowSpecMode, fechar
  cliente durante a partida, V-Sync desligado e sombras no mínimo.
  Chave não encontrada = "?" e nada é editado. Sem tocar em processo,
  sem overlay.
- **Página Limpeza** com botão circular **SCAN → LIMPAR**: análise por
  categoria com checkbox, quantidade e tamanho (temporários do usuário
  e do Windows só com mais de 24h, Prefetch com aviso honesto de que
  limpar não acelera, cache de shaders, miniaturas, logs antigos,
  dumps, cache do Windows Update, lixeira e pastas vazias só nas áreas
  de temp). LIMPAR apaga só o marcado, ignora arquivo em uso/recente
  contando no relatório final, e registra no log. Nunca toca em
  documentos/downloads/área de trabalho e **não tem limpador de
  registro**. Categorias admin vêm com chip e ficam desmarcadas sem
  elevação. CLI: `--limpeza-scan` (só analisa).

### Correção v0.5.3 — testes no Windows (CI)

A release v0.5.2 falhou no passo de testes do GitHub Actions
(windows-latest): o teste dos tweaks dinâmicos assumia lista vazia
sem jogo escolhido, mas no Windows real o tweak experimental do
Nagle entra na lista a partir das interfaces de rede da máquina.
O teste agora controla as GUIDs (isolamento de ambiente) e cobre
explicitamente a inclusão do Nagle; o SCAN da Limpeza com `roots`
analisa só as categorias pedidas, sem varrer pastas reais do
sistema em teste. Sem mudança de comportamento no app.

### Correção v0.5.4 — atualizador + aviso na tela inicial

Bug real ao atualizar pelo app (0.5.1 → 0.5.3): abriam **dois
programas, ambos na versão antiga**. Causa: o `.bat` de troca esperava
só 2 segundos, copiava por cima do executável ainda em uso (falha
silenciosa, sem checar erro), relançava o `.exe` antigo — e o app
nunca fechava. Correção:

- Download para `GSBoost.exe.new` **ao lado do executável**, com
  conferência de SHA256 antes de qualquer troca.
- Helper PowerShell destacado que **espera o PID atual encerrar**
  (timeout de 120s), move o atual para `.bak`, move o `.new` para o
  lugar com retries, relança o novo e se encerra — caminhos com
  espaços citados corretamente e cada passo registrado no log do
  Administrador. Se a troca falhar, restaura o `.bak`, relança a
  versão anterior e deixa um aviso claro na próxima abertura. Se o
  app não fechar a tempo, a troca é cancelada sem abrir uma segunda
  instância.
- O app **fecha de verdade** ao aplicar a atualização e tem **trava
  de instância única** (mutex nomeado): abrir de novo foca a janela
  existente e sai. O relançamento pós-update não é bloqueado porque
  o helper só relança depois que o processo antigo encerrou.
- **Aviso de atualização na tela inicial**: ao abrir, o app verifica
  silenciosamente (erro de rede = só log, sem pop-up) e, havendo
  versão nova, mostra um banner discreto no topo da Visão geral —
  "Nova versão disponível … Atualizar agora / Depois" — com progresso
  do download no próprio banner e ponto de notificação no chip de
  versão. Vale para cliente e admin; "Depois" dispensa só aquela
  versão. Os controles continuam também no Administrador.
- **Hover da sidebar corrigido**: passar o mouse pelo menu lateral
  deixava todos os itens "acesos" (o evento Leave do canvas se perdia
  ao redesenhar os itens sob o ponteiro). Agora o hover é um estado
  único dirigido pela posição do mouse: só o item sob o ponteiro
  acende, apaga ao sair — inclusive passando rápido entre itens ou
  saindo da sidebar — e o item ativo continua destacado de forma
  distinta. Botões ganharam a mesma varredura anti-hover-preso.
- **Rodinha do mouse em qualquer região do conteúdo**: cada página
  fazia `bind_all("<MouseWheel>")` sem `add="+"`, então cada página
  nova substituía o bind da anterior e só a última rolava com a
  rodinha — nas outras, só arrastando a barra. Agora há um roteador
  único: caixa interna sob o ponteiro (log/cmd/lista) rola ela,
  senão a página ativa (3 linhas por notch, resto fracionário de
  trackpad acumulado); diálogo modal aberto não deixa a página
  atrás rolar.
- **Scrollbar customizada** no design system, nas páginas e nas
  caixas internas: fina, trilho discreto, thumb pill cinza que
  acende em vermelho neon no hover/arrastar, sem setinhas; some
  quando o conteúdo cabe na página. Arrastar o thumb e clique no
  trilho (salta uma página) funcionam.

### Correção v0.5.5 — Limpeza: categoria vazia é "✓ limpo"

Na página Limpeza, categoria com 0 arquivos aparecia com um checkbox
desmarcado impossível de marcar — parecia bug. Agora categoria vazia
não tem checkbox: o card fica mais apagado, com selo verde
"✓ limpo" no lugar do checkbox e o texto "Nada encontrado — já está
limpo". Clicar nela não faz nada (cursor de seta) e o chip `admin`
some quando a categoria está vazia. Categorias com arquivos seguem
marcáveis/desmarcáveis normalmente, e **Marcar tudo** só marca as
que têm conteúdo.

### Correção v0.5.5 — card de tweak: altura dinâmica + toggle que assenta

Dois bugs reais no card "Atalhos de acessibilidade desligados
(Shift 5x)": o chip de evidência sobrepunha a segunda linha da
descrição (card de altura fixa, chips em posição fixa) e o toggle
travava no meio, nem ON nem OFF (animações concorrentes com alvos
opostos se anulavam). Agora todo card de tweak mede título e
descrição na largura real e cresce conforme as linhas, com os chips
sempre abaixo do texto (quebrando de linha se preciso); e o toggle
tem uma animação só, com cancelamento da anterior — redesenho,
refresh ou troca de página/tema assentam a bolinha no estado real,
nunca no meio.

### Correção v0.5.6 — atualizador sem PowerShell no caminho

No Windows real, atualizar da v0.5.4 para a v0.5.5 fechava o app e
ele não reabria: o log mostrava download e SHA256 ok, mas nenhuma
linha do helper — o script `.ps1` nunca executou. A causa: o helper
era lançado com `DETACHED_PROCESS`, e o Windows PowerShell 5.1 sem
console nenhum sai antes de ler o `-File` (mesmo com
`-ExecutionPolicy Bypass`, que já estava lá).

Agora quem aplica a atualização é o próprio executável novo: ele é
copiado para `updates/GSBoost-updater-<versão>.exe` e roda com
`--apply-update`, esperando o app antigo encerrar, trocando o
executável com retries longos (cobre bootloader do PyInstaller,
Defender e sincronização do OneDrive travando o arquivo) e
relançando — inclusive em rollback. Cada passo vai para
`%LOCALAPPDATA%\GSBoost\update.log` (e para o log do Administrador).
O script PowerShell virou apenas reserva, lançado com
`CREATE_NO_WINDOW` (console oculto funcional), nunca
`DETACHED_PROCESS`. Quem está na v0.5.4/v0.5.5 precisa baixar a
v0.5.6 manualmente uma vez, porque o lançador quebrado está na
versão antiga; da v0.5.6 em diante o banner atualiza sozinho.

### Correção v0.5.7 — plano de energia sem duplicar

Cada abertura do app criava uma cópia nova do plano Desempenho
Máximo (`powercfg -duplicatescheme` sem checar os existentes), e a
lista de planos acumulava dezenas de cópias iguais. Agora o app lê
`powercfg /list`, reutiliza um plano Desempenho Máximo já existente
(o ativo, se houver), apaga as cópias duplicadas inativas criadas
pelas versões antigas e só duplica o modelo do Windows se não
existir nenhum plano. A quantidade removida aparece no log.

### Auditoria v0.5.7 — acumulação e duplicação (mesma família do plano)

Revisão de todas as opções procurando o padrão do bug do plano de
energia (aplicar várias vezes acumulando lixo). Correções:

- **Logs com teto**: `admin.log`/`update.log` param em ~512 KB
  (fica a metade mais nova); a leitura do log lê só o rabo.
- **Valores compostos de registro** (VRR, GPU do jogo, tela cheia,
  Shift 5x): ligar/desligar mexe só no ajuste do GS Boost,
  preservando os vizinhos (ex.: `AutoHDREnable`, `RUNASADMIN`,
  outros bits de acessibilidade). "Alto desempenho" não conta mais
  como Desempenho Máximo ativo.
- **Backup fiel**: aplicar o que já está aplicado não registra o
  estado aplicado como "original"; reverter cobre entradas
  dinâmicas antigas (jogo/interface que sumiram), o DNS anterior e
  o StartupApproved binário real; plano original que não existe
  mais cai no Equilibrado com aviso; entrada revertida/desligada
  sai do backup (reaplicar registra o original fresco).
- **Trocar de jogo** remove os ajustes do jogo anterior; Nagle sem
  GUID repetido; DNS automático limpa o backup do DNS antigo.
- **Limpeza**: caminho sobreposto conta uma vez e link/junction
  dentro do cache não é seguido.
- **LoL**: config editada preservando bytes fora do UTF-8 e todas
  as ocorrências da chave.
- **Licença**: reativar a mesma key não renova a validade; excluir
  do histórico remove um item só.
- **Atualizador**: aplicadores/downloads de versões antigas em
  `updates/` são podados (não acumula ~11 MB por versão).
- **Interface**: toggles de página reconstruída (Jogos) e caixas de
  rolagem de diálogo são podados; imagens da janela anterior são
  liberadas na troca de tema; cliques repetidos não disparam
  threads duplicadas (home, startup, BIOS, DNS, update, ativação).

### Correção v0.5.8 — nome do plano quebrado pela codificação

A limpeza de planos duplicados da v0.5.7 não funcionou no Windows
real: o `powercfg` escreve na página de código OEM (cp850) e o
Python lê como cp1252, então "Desempenho Máximo" chegava como
"Desempenho M␣ximo" e nenhum plano existente era reconhecido — cada
abertura criava outra cópia. Agora o nome é normalizado (sem
acento, espaço ou caractere quebrado) antes de comparar, tanto na
lista de planos quanto na detecção do plano ativo.

### Correção v0.5.9 — abertura nunca trava em silêncio

A v0.5.8 atualizou pelo banner (troca perfeita, registrada no
update.log), mas a janela principal ficou preta e nenhum plano
duplicado foi apagado. Agora: cada etapa da abertura é registrada
no log (ABERTURA), o modo máxima performance aplica em segundo
plano sem segurar a tela, cada comando de plano de energia tem
timeout curto de 5s com falha registrada, e a limpeza de planos
duplicados roda mesmo quando o plano já está ativo.

### Correção v0.5.10 — splash com rede de segurança

O log da v0.5.9 mostrou o travamento na splash (`ABERTURA ::
splash` e nada depois): qualquer erro num passo do carregamento
matava a sequência e a janela ficava preta para sempre, com o erro
invisível no stderr do exe windowed. Agora a splash tem limite de
4s que força a abertura da janela principal, cada passo é
protegido com registro do erro, e erros de callback da interface
vão para o log (`ERRO_GUI`).

### v0.5.11 — ordenação na Inicialização

Botão no canto superior direito da página Inicialização alterna a
lista entre "ativados primeiro" (alfabético dentro de cada grupo) e
"ordem alfabética". A escolha fica salva nas preferências.

### v0.5.11 — sem aba Jogos, foco em otimização geral

A página Jogos saiu: perfil League of Legends (dá para fazer pelo
próprio client) e ajustes por executável escolhido (GPU dedicada /
tela cheia) foram removidos, junto das referências no checklist,
Input Lag e modo máxima performance. O GS Boost fica só com
otimização geral do PC. Entradas antigas no backup continuam
reversíveis pelo "Reverter tudo".

Suavidade da janela (v0.5.11): maximizar/restaurar animado com
ease-out (~140ms), minimizar pela animação nativa do Windows
(ShowWindow SW_MINIMIZE) e redimensionar arrastando com coalescência
de ~16ms — sem o salto seco que redesenhava tudo e bugava o visual.

Discrição do admin (v0.5.11): cliente não vê menção à página de
Administrador nem ao log dela — mensagens das páginas não citam o
log, elevação do Windows virou "permissão do Windows" (chip,
confirmações e textos), "Solicite sua key" fala em suporte, e os
comandos de admin da CLI (--gerar-key*, --admin-log) saíram da
ajuda (--help). Funções de admin seguem só na página Administrador.

Sem botão Simular (v0.5.11): toggle liga/desliga com backup e
reversão; simulação era resquício do MVP. O --dry-run da CLI
continua existindo para diagnóstico.

Benchmark simplificado (v0.5.11): antes x depois guiado em 3
passos, só FPS médio obrigatório (1% low opcional), botão
"Comparar antes x depois" registra as duas rodadas e mostra a
variação com o aviso de ruído. CSV virou opção avançada e o
comparador de rodadas numeradas saiu.

Guia Histórico (v0.5.11): alterações em linguagem simples para o
usuário final (ligado/desligado, limpeza, DNS, inicialização,
benchmark, atualização), mais recentes primeiro, sem eventos
internos. O botão "Diagnóstico completo do PC" saiu da Visão
geral — dashboard/checklist/avisos já mostram o estado, e o
diagnóstico detalhado continua na CLI (--scan).

Medição durante a partida (v0.5.11, Benchmark): botão Iniciar
detecta o jogo em primeiro plano (lista de jogos conhecidos ou o
próprio .exe) e mede ping a cada ~2s em segundo plano; Finalizar
mostra resumo com sinalização (estável/oscilações/instável) e
registra no Histórico. FPS automático via PresentMon fica para
uma próxima etapa.

### v0.5.12 — troca de tema sem reiniciar

Alternar dark/white reabre a janela no mesmo lugar e na mesma
página, sem splash: visualmente só a cor muda.

Auditoria pré-0.5.12: troca de tema bloqueada durante download de
update; medição com geração de sessão (sem threads vazadas);
Inicialização atualiza estado/chip após toggle; reversão de
legados por aplicativo no caminho certo; backup salvo antes das
gravações e mantido em falha; DNS/plano verificados relendo o
estado; benchmark compara o último par e sanitiza histórico;
versão do manifesto validada por formato.

### v0.5.13 — update aparece com o app aberto

Checagem silenciosa a cada 15 minutos (manifesto no GitHub, sem
servidor próprio): publicou release nova, o banner surge sozinho.
Splash removida: travava intermitente no Windows real mesmo com
watchdog; o app abre direto na janela principal.

### v0.5.14 — tema no lugar, janela leve

Trocar dark/white remapeia as cores sem fechar a janela.
Maximizar/restaurar direto (sem animação que redesenhava tudo).

### v0.5.15 — medição sem fechar o app

Detecção do jogo com tipos Windows declarados (HANDLE 64 bits),
crash.log via faulthandler e log de início da medição.

### v0.5.16 — tema no lugar sem sobras

Variáveis locais da paleta atualizadas na troca (hover não
repinta cor antiga); paleta copiada, sem corromper THEMES.
Botão SCAN com disco antialiasing (supersampling), gradiente
radial e brilho — sem serrilhado.

### v0.5.17 — suavização geral, sem .bak no Desktop

Botões, toggles e anel do SCAN com antialiasing; ícones
redesenhados na troca de tema; backup da atualização na pasta
de dados (nada ao lado do executável do cliente).

### v0.5.19 — tema reconstrói a janela

Qualidade acima de leveza: trocar dark/white reconstrói a
janela inteira na mesma página/posição/tamanho (maximizado
preservado), sem splash e sem resíduo de cor.
Temperatura da CPU na Visão geral via LibreHardwareMonitor/
OpenHardwareMonitor (WMI) quando presentes; GPU via nvidia-smi.
