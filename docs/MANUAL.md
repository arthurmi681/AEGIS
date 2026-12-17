# AEGIS — Tor transparente (exit na Suíça) + firewall fechado

Pacote pronto para o seu Kali (`eth0`, rede `192.168.100.0/24`).

> **Versão beta (`1.0.0-beta`).** O núcleo (Tor transparente + firewall
> fail-closed + painel com login/Duo) está fechado para teste. O instalador
> gráfico em `instalador/` é só uma prévia de interface: ainda não executa o
> `install.sh`. Veja o `CHANGELOG.md`.

## O que o `install.sh` faz

1. Instala `tor`, `tor-geoipdb` e `nftables`.
2. Configura o Tor para **só** usar relays de saída na Suíça (`ExitNodes {ch}` + `StrictNodes 1`).
3. Sobe um **proxy transparente**: todo TCP e todo DNS do sistema é redirecionado para o Tor via `nftables` (sem precisar configurar proxy em cada app).
4. **Desliga o IPv6** no kernel (evita vazamento por fora do Tor).
5. Fecha o firewall: `input` e `forward` com política **drop** — nenhuma porta aceita conexão vinda de fora. Só loopback e DHCP.
6. Mantém a **rede local direta** (roteador, impressora, DHCP) — isso não é internet, é LAN.

Regra de ouro do desenho: é **fail-closed**. Se o Tor cair, o TCP vai para uma porta local sem ninguém escutando → conexão recusada. Nada vaza pelo IP real.

## Instalar

```bash
cd "/caminho/do/AEGIS"
sudo ./install.sh
```

## Verificar

```bash
./verificar.sh
```

O esperado:
- `"IsTor":true`
- país `CH`
- `/proc/sys/net/ipv6/conf/all/disable_ipv6` = `1`
- nenhuma porta escutando fora de `127.0.0.1`

Teste de DNS sem vazamento:

```bash
dig +short example.com @192.168.100.1
```

Se responder, o DNS está sendo resolvido pelo Tor (o pacote foi redirecionado para a porta 5353).

## Desfazer (volta tudo ao normal)

```bash
cd "/caminho/para/AEGIS"
sudo ./desfazer.sh
```

Atalho de emergência só do firewall:

```bash
sudo systemctl stop nftables     # o ExecStop faz "nft flush ruleset"
```

## AEGIS — painel web com login (SQLite + Argon2id + Cisco Duo)

O painel em `127.0.0.1:8080` **não entrega mais nada sem login**. A página
inicial redireciona para `/Login/login.html`, as rotas `/api/*` respondem `401`
sem sessão válida e cada ação é autorizada por permissão do perfil.

### O que já está implementado

| Requisito | Como foi aplicado |
|---|---|
| Permissões Linux | `painel-web/data` em `0700`, banco/chave/backups em `0600`, `panel.env` em `0600` |
| Argon2id | `argon2-cffi`, 64 MiB, 3 iterações, 4 lanes, salt de 16 bytes |
| Prepared statements | todas as consultas usam `?`; nenhuma interpolação de valor |
| Transações | `BEGIN IMMEDIATE` + `COMMIT`/`ROLLBACK` nas operações compostas |
| Backup protegido | snapshot consistente + AES-256-GCM, chave separada em `0600` |
| WAL | `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=10000` |
| Login obrigatório | cookie `HttpOnly` + `SameSite=Strict`, CSRF e bloqueio por força bruta |
| Cisco Duo | segundo fator **obrigatório** no cadastro e no login; recuperação por código/push |
| 3 níveis de acesso | `admin` (principal), `operator` (mediano) e `viewer` (usuário), com permissões por rota e UI somente leitura quando falta permissão |
| Gestão de contas no painel | card **Usuários**: criar, ativar/desativar, trocar perfil, redefinir senha e gerar QR do Duo |

Arquivos principais em `painel-web/`:

- `db.py` — conexão, schema, WAL, transações, backup/restauração;
- `security.py` — Argon2id, política de senha, tokens, rate limit;
- `auth.py` — usuários, sessões, permissões, auditoria e recuperação Duo;
- `duo.py` — Auth API (código/push/QR), Admin API (usuários, telefones,
  política) e assinatura v2/v5;
- `panelenv.py` — carrega `panel.env` quando roda fora do systemd;
- `manage.py` — administração por linha de comando;
- `run_dev.py` — sobe o painel para teste local, sem root/systemd;
- `selftest.py` e `test_http.py` — testes automatizados.

Dependências: `python3-argon2` e `python3-cryptography` (o `install.sh` instala
via apt). Fora do Debian: `pip install -r requirements.txt`.

### Testar localmente (sem instalar nada)

O `run_dev.py` sobe o painel na mão, sem root e sem systemd — bom para ver as
telas, testar login e validar o Duo antes de instalar:

```bash
cd painel-web
python3 run_dev.py            # banco do projeto + Duo do panel.env
```

Ele carrega o `panel.env`, inicializa o banco em `painel-web/data/`, cria um
admin se não houver nenhuma conta e imprime a senha gerada:

```text
 URL ......... http://127.0.0.1:8080
 Banco ....... .../painel-web/data/panel.db
 Duo ......... configurado (api-XXXXXXXX.duosecurity.com)
 Exigir Duo .. sim

 ADMIN CRIADO: usuario 'admin'
 SENHA ....... <gerada aleatoriamente, mostrada uma vez>
```

Opções úteis:

| Comando | O que faz |
|---|---|
| `python3 run_dev.py` | usa o banco real do projeto e as chaves do `panel.env` |
| `python3 run_dev.py --temp` | banco descartável (não mexe no painel real) |
| `python3 run_dev.py --no-duo` | desliga a exigência do 2FA nesta execução |
| `python3 run_dev.py --port 9000` | troca a porta (padrão `8080`) |
| `python3 run_dev.py --password 'SuaSenha#123'` | define a senha do admin inicial |

Use `--temp --no-duo` para explorar a interface sem Duo; use sem flags para
testar o fluxo real (senha → desafio Duo → painel). O `run_dev.py` **não**
instala Tor/nftables: as ações de rede do painel vão falhar sem o
`install.sh` — o resto (login, cadastro, Duo, usuários, backup) funciona.

Se a porta `8080` já estiver ocupada (por exemplo, pelo serviço antigo
`tor-suica-panel`), ele avisa e usa a próxima livre (`8081`, `8082`, …).

> Para liberar a `8080`: `sudo systemctl stop tor-suica-panel` (ou rode o
> `install.sh` de novo para atualizar o serviço para esta versão).

### Primeiro acesso

O `install.sh` pergunta a senha do admin. Para criar depois:

```bash
sudo python3 /opt/tor-suica/painel-web/manage.py create-admin \
  --username admin --email admin@example.local
```

Depois abra `http://127.0.0.1:8080` e faça login. Se o usuário foi criado com
`must_change_password=1`, o painel obriga a troca antes de liberar as funções.
Se o Duo já estiver configurado, o primeiro acesso fica restrito à página
**Cisco Duo** (`/duo`) até a pessoa registrar o aparelho e confirmar o segundo
fator — depois o painel libera.
O primeiro admin nasce só pelo `install.sh`/`manage.py`; o painel web nunca
cria administradores.

Comandos úteis:

```bash
cd /opt/tor-suica/painel-web
sudo python3 manage.py list-users
sudo python3 manage.py create-user --username operador --email op@example.local --role operator
sudo python3 manage.py set-password operador
sudo python3 manage.py deactivate operador
sudo python3 manage.py activate candidato
sudo python3 manage.py mfa-exempt admin     # emergência: libera do segundo fator
sudo python3 manage.py mfa-require admin    # volta a exigir o Duo
sudo python3 manage.py audit --limit 50
```

Perfis (3 níveis):

| Nível | Perfil (`role`) | Como aparece no painel | Pode |
|---|---|---|---|
| 3 | `admin` | **Administrador principal** | tudo: rede, usuários, backup, Duo e auditoria |
| 2 | `operator` | **Administrador mediano** | opera Tor/DNS/MAC/bridges/LAN e vê auditoria; **não** mexe em contas nem em backup |
| 1 | `viewer` | **Usuário** | só consulta o status (somente leitura) |

Cada nível só administra contas de nível **estritamente menor**, e a API é
barrada por permissão (`panel.view`, `tor.control`, `dns.control`,
`mac.control`, `bridge.control`, `lan.control`, `firewall.control`,
`users.manage`, `backup.manage`, `audit.view`, `duo.manage`). Se o perfil não
tem a permissão, a seção do painel aparece como “somente leitura” e a chamada
de API devolve `403 forbidden`.

### Gerenciar contas pelo painel

Quem entra como **Administrador principal** vê o card **Usuários** no topo do
painel. Nele dá para:

- criar **Administrador mediano** ou **Usuário** (com senha inicial e troca
  obrigatória no primeiro login);
- trocar o perfil entre mediano e usuário;
- ativar/desativar a conta;
- redefinir a senha (encerra as sessões antigas daquela conta);
- gerar o **QR code** de registro do Duo para uma conta com MFA pendente
  (botão **QR Duo**, que mostra o código na tela para a pessoa escanear).

As contas do painel ficam na tabela `users` de `painel-web/data/panel.db`; o
card usa `GET /api/users`, `POST /api/users`, `PATCH /api/users/<id>` e
`POST /api/users/<id>/invite` (este último devolve o QR, não um e-mail).

> **Contas `admin` só existem pelo painel do sistema.** O painel web não cria,
> não ativa, não desativa e não promove ninguém a `admin` — essas operações
> são exclusivas do `manage.py` (root no servidor). Assim, mesmo que alguém
> consiga se cadastrar pela tela de login, nunca vira administrador principal.
> O primeiro admin é criado pelo `install.sh`; os demais com
> `manage.py create-admin`. Para mudar o perfil de alguém pelo servidor:
> `manage.py set-role <usuario> operator|viewer|admin`.

### Registro de contas pelo próprio usuário (Duo obrigatório)

Na tela de login existe **“Criar conta”**. O formulário pede **usuário, e-mail e
senha** e o fluxo só termina depois da **segunda etapa no Cisco Duo**:

1. o painel cria a conta **inativa** e um usuário no Duo, e mostra na hora um
   **QR code** (PNG embutido, sem link por e-mail);
2. a pessoa escaneia o QR com o **Duo Mobile** e informa o **código** (ou
   aprova o push) na mesma tela;
3. só então a conta fica com `mfa_state=active` — e, por padrão, **já é
   ativada automaticamente** (`is_active=1`), podendo entrar com usuário e
   senha.

Se quiser a política antiga (um admin precisa liberar cada conta), ligue a
aprovação manual no `panel.env`:

```ini
TOR_SUICA_APPROVAL=1
```

Aí a conta continua **inativa** depois do Duo e o admin libera:

```bash
sudo python3 /opt/tor-suica/painel-web/manage.py activate candidato
sudo python3 /opt/tor-suica/painel-web/manage.py list-users   # mostra a coluna MFA
```

A aprovação é recusada enquanto a pessoa não tiver concluído o Duo. Contas
criadas pelo admin entram direto na página `/duo`, onde geram o próprio QR.

### Página Cisco Duo (`/duo`)

O segundo fator tem uma página dedicada, fora do painel de configurações:

- situação do MFA e do registro local;
- diagnóstico do Duo (política, métodos permitidos, `preauth`, telefones);
- botão **Gerar QR code** e acompanhamento automático da leitura do QR;
- campo do **código de 6 dígitos**, botão **Enviar push**;
- **Sincronizar com o banco do Duo** (só para `users.manage`): lê
  `/admin/v1/users` e os telefones e atualiza `duo_enrollments`, ativando o MFA
  de quem já está registrado. Nada é apagado no painel.

Contas com MFA pendente entram numa **sessão restrita**: só a página `/duo`,
a troca de senha e o logout funcionam até a confirmação.

Comandos de manutenção:

```bash
sudo python3 manage.py duo-status --ping   # chaves e conectividade
sudo python3 manage.py duo-check fulano     # diagnostico de um usuario
sudo python3 manage.py duo-sync            # reconcilia com o banco do Duo
sudo python3 manage.py duo-qr fulano        # salva o PNG do QR em disco
sudo python3 manage.py duo-policy          # metodos permitidos/bloqueados
sudo python3 manage.py duo-policy --enable-passcode
```

> A política global do Duo **bloqueia `duo-passcode` por padrão** desde 2025.
> Se todos os códigos forem recusados, rode `duo-policy` e libere o método com
> `--enable-passcode` (ou faça isso no painel do Duo, em Policies →
> Authentication methods). O push continua funcionando sem essa mudança.

> Se alguém informar a senha certa numa conta inativa, o login responde
> `403 account_inactive` explicando que a conta está inativa/aguardando
> ativação — não “usuário ou senha inválidos”. Quem se cadastrou e confirmou o
> Duo entra direto com a política padrão; contas desativadas por um admin
> continuam bloqueadas até serem reativadas.

Com `TOR_SUICA_REQUIRE_DUO=1` (padrão), o autocadastro responde `503` enquanto
o Duo não estiver configurado no servidor — ninguém cria conta sem 2FA.

Para desligar o autocadastro, edite `painel-web/panel.env`:

```ini
TOR_SUICA_REGISTRATION=0
```

e reinicie o painel (`sudo systemctl restart tor-suica-panel`). O admin também
pode criar contas direto com `create-user`/`create-admin`, que já exigem e-mail.

### Backup e restauração

```bash
sudo python3 /opt/tor-suica/painel-web/manage.py backup
sudo python3 /opt/tor-suica/painel-web/manage.py list-backups
sudo python3 /opt/tor-suica/painel-web/manage.py backup --out /mnt/pen-drive --keep 30
```

Para restaurar (pare o painel antes, para ninguém escrever no banco):

```bash
sudo systemctl stop tor-suica-panel
sudo python3 /opt/tor-suica/painel-web/manage.py restore \
  /opt/tor-suica/painel-web/data/backups/panel-AAAAMMDD-HHMMSS.db.enc
sudo systemctl start tor-suica-panel
```

A chave fica em `painel-web/data/backup.key` (`0600`). **Sem essa chave, o
backup não abre** — guarde uma cópia dela separada dos backups.

### Onde fica cada coisa

Tudo do painel fica dentro da pasta do projeto (no install: `/opt/tor-suica`):

```
/opt/tor-suica/painel-web/
  panel.env          # 0600: chaves do Duo + caminhos
  tor-suica.conf     # config Tor/LAN, editada pelo painel
  data/              # 0700
    panel.db         # banco WAL (0600)
    backup.key       # 0600
    backups/         # .db.enc (0600)
```

O `desfazer.sh` não apaga essa pasta: dá para desligar o Tor e religar depois
sem perder contas. O que ele remove é só o `/etc/tor-suica` legado.

### Cisco Duo: como configurar (passo a passo)

O Duo tem **duas APIs** e o AEGIS usa as duas:

| API | Para que serve | Variáveis |
|---|---|---|
| **Auth API** | validar código/push no login e na recuperação | `DUO_IKEY`, `DUO_SKEY`, `DUO_HOST` |
| **Admin API** | usuários, telefones, QR de reativação e política | `DUO_ADMIN_IKEY`, `DUO_ADMIN_SKEY`, `DUO_ADMIN_HOST` |

São **aplicações diferentes** no painel do Duo, com chaves diferentes — mesmo
que o hostname seja o mesmo. O AEGIS assina as requisições com **v5**
(HMAC-SHA512 + JSON) e cai automaticamente para **v2** (HMAC-SHA1) se o Duo
recusar. A API de Políticas só aceita v5. O cabeçalho `Date` é corrigido pelo
horário do `/auth/v2/ping`, então um relógio local adiantado/atrasado não
quebra a integração.

#### 1. Criar as aplicações no Duo Admin Panel

1. Entre em <https://admin.duosecurity.com> com uma conta de administrador.
2. **Applications → Protect an Application**.
3. Procure **“Auth API”** → **Protect**.
   - Copie **Integration key**, **Secret key** e **API hostname**
     (`api-XXXXXXXX.duosecurity.com`).
4. Volte a **Protect an Application** e procure **“Admin API”** → **Protect**.
   - Copie as outras três credenciais.
   - Em **Settings → Permissions**, marque **Grant read** e **Grant write**
     para **Users** e **Grant read** para **Policy**. Sem isso todo
     `/admin/v1/*` responde `403 40301 Access forbidden` e o diagnóstico/QR
     não funciona.
5. O `username` do AEGIS é o mesmo que vai para o Duo. O QR de cadastro cria
   o usuário lá automaticamente.

#### 2. Preencher o `painel-web/panel.env`

O arquivo fica dentro do projeto, é `0600` e nunca vai para o git. As chaves
não entram no banco:

```ini
DUO_ENABLED=1
TOR_SUICA_REQUIRE_DUO=1

# Auth API (login + recuperação)
DUO_IKEY=DIXXXXXXXXXXXXXXXXXX
DUO_SKEY=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
DUO_HOST=api-12345678.duosecurity.com

# Admin API (usuarios, telefones e politica)
DUO_ADMIN_ENABLED=1
DUO_ADMIN_IKEY=DIYYYYYYYYYYYYYYYYYY
DUO_ADMIN_SKEY=yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy
DUO_ADMIN_HOST=api-12345678.duosecurity.com
```

Se você só tem a Auth API, use `DUO_ADMIN_ENABLED=0`: login, recuperação e o
**QR de cadastro** continuam funcionando (`POST /auth/v2/enroll`). O que para
é a reativação de um aparelho que já existe e o diagnóstico pela Admin API.

> O QR é a única forma de registro: o servidor baixa o PNG e entrega embutido
> na página (`data:image/png`), então não há link por e-mail nem imagem
> externa. Quem já tem usuário no Duo e precisa reativar o aparelho usa
> `/admin/v1/phones/<id>/activation_url` (exige Admin API).

#### 3. Testar e reiniciar

```bash
sudo systemctl restart tor-suica-panel
sudo python3 /opt/tor-suica/painel-web/manage.py duo-status --ping
```

O `duo-status` mostra o que está configurado. O `--ping` testa as duas pontas:

```text
ping Auth API: ok (chaves validas para codigo/push)
ping Admin API: ok (usuarios/telefones/politica liberados)
```

Se aparecer `403 40301 Access forbidden` na Admin API, faltam as permissões de
**Users** no app (passo 1.4) — as chaves em si estão certas.

#### 3.1 Se o código do Duo não for aceito

O `duo-check` mostra o estado real da conta no Duo, sem alterar nada:

```bash
sudo python3 /opt/tor-suica/painel-web/manage.py duo-check <usuario>

# testa um código específico:
sudo python3 /opt/tor-suica/painel-web/manage.py duo-check <usuario> --passcode 123456

# dispara um push de teste (aprove no celular):
sudo python3 /opt/tor-suica/painel-web/manage.py duo-check <usuario> --push
```

Saída típica:

```text
usuario AEGIS : fulano
  ativo       : sim
  mfa_state   : active
Duo Admin     : existe (user_id=DUST..., status=active, enrolled=True)
  telefone    : Mobile Google Android caps=[auto,push] ativado=True
preauth       : result=auth msg=Account is active
codigo        : RECUSADO (result=deny, msg=Incorrect passcode. Please try again.)
```

Como ler:

- `enrolled=False` ou `preauth result=enroll` → o Duo Mobile ainda não foi
  registrado. Use o **link de registro** que aparece no cadastro/card (ele é
  gerado pela Auth API, que é quem valida o código depois).
- `caps=[auto,push]` → **sem `mobile_otp`**: esse aparelho foi ativado só para
  push e não gera código no app. Use o botão *Enviar push* ou reative o
  aparelho no Duo Admin Panel (Users → aparelho → **Reactivate**) e escaneie o
  QR de novo. O card do Duo no painel mostra o aviso quando
  `passcode_capable=false`.
- `RECUSADO` + `Incorrect passcode` → o código não é o da entrada do Duo
  Mobile **desta** conta/aplicação, ou já expirou. Código de outro
  autenticador (Google Authenticator etc.) não vale. Se **todo** código for
  recusado, veja a política: `manage.py duo-policy` (o Duo bloqueia
  `duo-passcode` por padrão; `--enable-passcode` libera).
- `40102`, `40103` ou `40301` → credenciais/permissões do app no `panel.env`.
- `40105 Bad request timestamp` → relógio do servidor fora de hora. O painel
  corrige sozinho usando o horário do Duo; se persistir, ajuste o NTP.

Se a conta existir no Duo com **outro nome** (por exemplo, o e-mail ou um
usuário criado à mão), aponte o AEGIS para ele:

```bash
sudo python3 /opt/tor-suica/painel-web/manage.py duo-link <usuario-aegis> <usuario-duo>
sudo python3 /opt/tor-suica/painel-web/manage.py duo-check <usuario-aegis>
```

#### 4. Cadastro e login com 2FA

1. **Cadastro:** usuário, e-mail e senha → o painel mostra um **QR code** na
   própria tela → a pessoa escaneia com o Duo Mobile e informa o código (ou
   aprova o push) → `mfa_state=active` e, por padrão, a conta já é liberada
   para entrar;
2. **Aprovação (opcional):** com `TOR_SUICA_APPROVAL=1`, a conta continua
   inativa até `manage.py activate <usuario>` (ou PATCH de um admin para
   contas não-admin);
3. **Login:** senha correta → se a conta já tem aparelho no Duo, o painel pede
   código/push; se ainda **não** registrou, abre a página `/duo` em sessão
   restrita para gerar o QR. Confirmar o Duo no login também marca a conta
   como verificada e, no autocadastro, ativa a conta. O desafio expira em
   5 minutos e é de uso único;
4. **Recuperação:** “Recuperar acesso (Duo)” valida o código na Auth API e só
   depois permite gravar a nova senha.

> **Primeiro admin:** como ele é criado pelo `install.sh`/`manage.py` e ainda
> não existe no Duo, o login abre uma sessão **restrita à página `/duo`** para
> ele mesmo gerar o QR e confirmar o código. O restante do painel continua
> bloqueado até o MFA ficar `active`.

Se uma conta ficar sem acesso ao Duo, o root pode liberar temporariamente:

```bash
sudo python3 /opt/tor-suica/painel-web/manage.py mfa-exempt admin
# ... faça login, registre o Duo de novo no card e depois:
sudo python3 /opt/tor-suica/painel-web/manage.py mfa-require admin
```

> **Rede:** o painel precisa de saída HTTPS (443) para
> `api-*.duosecurity.com`. Com o Tor transparente ativo essas chamadas também
> saem pelo exit suíço; se o Duo bloquear Tor ou o push ficar lento, crie uma
> exceção no `nftables` para esse host. Sem `DUO_ENABLED=1` e chaves válidas,
> cadastro e recuperação respondem `503` — nenhum dado sai para a internet.

### Testes

```bash
cd painel-web
python3 selftest.py     # banco, Argon2id, transações, backup, MFA/Duo
python3 test_http.py    # login, CSRF, 2FA Duo, 3 perfis, usuários, logout
```

## Estrutura do repositório

```
AEGIS/
  install.sh              # instala Tor + firewall + painel (root)
  desfazer.sh             # volta a rede ao normal
  verificar.sh            # estado do Tor/firewall/portas
  tor-on / tor-off / tor-status
  mac-spoof*.sh|service|timer
  nftables.conf           # modelo (o install troca __LAN__)
  openvpn/                # importador e template (opcional)
  painel-web/             # aplicação (stdlib + argon2/cryptography)
    server.py db.py auth.py security.py duo.py panelenv.py manage.py
    index.html            # painel (após login)
    Login/                # tela pública de login/cadastro/recuperação
    img/ fonts/           # assets
    data/                 # banco, backups e chave (ignorado no git)
    panel.env             # segredos do Duo (ignorado no git)
    selftest.py test_http.py
  instalador/             # prévia da UI de instalação (React + Tauri), não usada em runtime
  VERSION CHANGELOG.md
```


## OpenVPN (só preparado)

O OpenVPN já está instalado no sistema. O pacote inclui:

- `openvpn/template-tcp.conf` — modelo para colar no `/etc/openvpn/client/`
- `openvpn/vpn-importar.sh` — importa um `.ovpn`:

```bash
sudo ./openvpn/vpn-importar.sh meuprovedor.ovpn
sudo systemctl start openvpn-client@meuprovedor
journalctl -u openvpn-client@meuprovedor -f
```

**Importante:** com o Tor transparente ativo, o OpenVPN funciona apenas em **TCP** (UDP está bloqueado de propósito). Na prática vira "VPN por cima do Tor". O `tun*` está isento do redirecionamento, então o túnel não é capturado pelo Tor.

Se quiser usar o OpenVPN sozinho (UDP, velocidade máxima), pare o firewall antes:

```bash
sudo systemctl stop nftables
# ... usa a VPN ...
sudo systemctl start nftables   # religa o modo Tor
```

## Limitações que você vai sentir

- **Sites que bloqueiam Tor** (bancos, alguns streamings, Cloudflare) vão falhar ou pedir captcha.
- **UDP em geral para de funcionar**: jogos, VoIP, QUIC, torrents UDP, NTP.
- **Vai ficar mais lento**: toda conexão dá a volta pelo exit suíço.
- **HTTP sem TLS** chega legível no nó de saída (use HTTPS).
- O Tor **não esconde do seu provedor** que você usa Tor — esconde o destino.
- Se o `tor` não conseguir bootstrap, você fica **sem internet** (StrictNodes + fail-closed). É intencional.
- `ping` para fora não funciona (ICMP bloqueado). Ping local ainda funciona.

## Observações de segurança

- A senha do `sudo` **não foi gravada** em nenhum arquivo deste pacote.
- O bloco gerenciado no `/etc/tor/torrc` fica entre `# >>> tor-suica` e `# <<< tor-suica`.
- O `nftables.service` roda com `flush ruleset`, então ele substitui regras de outros programas (Docker/libvirt). Hoje não há Docker/Podman instalado.
