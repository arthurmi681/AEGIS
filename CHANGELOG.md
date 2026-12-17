# Changelog

## 1.0.0-beta.2 — 2026-11-19

### Adicionado

- **Página dedicada do Cisco Duo (`/duo`)**: situação, diagnóstico, QR code,
  código/push e sincronização. O card de Duo saiu do painel de configurações.
- **Registro por QR code de verdade** (`POST /auth/v2/enroll` e
  `POST /admin/v1/phones/<id>/activation_url`): o PNG é baixado no servidor e
  entregue embutido (`data:image/png;base64,...`), sem link por e-mail e sem
  imagem externa (CSP `img-src 'self' data:`).
- **Acompanhamento da leitura do QR** (`/auth/v2/enroll_status` + `preauth`):
  a página detecta sozinha quando o celular foi registrado.
- **Sincronização com o banco do Duo** (`POST /api/duo/sync`,
  `manage.py duo-sync`): lê usuários e telefones via Admin API e reconcilia
  `duo_enrollments`/`mfa_state`; nenhuma conta local é apagada.
- `manage.py duo-qr <usuario>` (PNG para escanear) e `manage.py duo-policy
  [--enable-passcode]`.
- Assinatura **v5** (HMAC-SHA512 + JSON) com fallback automático para v2
  (HMAC-SHA1); parâmetros codificados como o Duo exige (`%20`, `~` preservado).

### Corrigido

- **Código do Duo sempre recusado**: a política global bloqueia
  `duo-passcode` por padrão. O painel agora diagnostica e avisa; o comando
  `duo-policy --enable-passcode` libera o método.
- Cadastro e convite não dependem mais de e-mail: o QR aparece na tela.
- Contas com MFA pendente recebem **sessão restrita** e vão direto para
  `/duo` (antes só o admin conseguia entrar para se registrar).
- `diagnose()` quebrava por sombrear a função `check()` com uma variável local.

## 1.0.0-beta — 2026-11-19

Primeira versão fechada para teste (beta).

### Adicionado

- **Três níveis de acesso** com hierarquia explícita:
  - `admin` — Administrador principal (tudo);
  - `operator` — Administrador mediano (rede + auditoria, sem contas/backup);
  - `viewer` — Usuário (somente leitura).
  A API valida a permissão de cada rota (`panel.view`, `tor.control`,
  `users.manage`, ...) e a interface esconde os controles quando o perfil não
  pode agir (seção “somente leitura”).
- **Card “Usuários” no painel** para o administrador principal:
  criar mediano/usuário, trocar perfil, ativar/desativar, redefinir senha
  (revoga as sessões antigas) e reenviar o convite de registro do Duo.
- `GET /api/roles` (rótulos e permissões dos três níveis) e
  `POST /api/users/<id>/invite` (convite do Duo por conta).
- `manage.py set-role <usuario> admin|operator|viewer`.
- Diagnóstico de código do Duo no card: o painel consulta o `preauth` uma vez
  e avisa quando o aparelho **não gera código** (`passcode_capable=false`,
  aparelho ativado só para push) — use push ou reative o aparelho.
- O painel mostra no boot o caminho do banco e quantas contas existem.

### Corrigido

- **Contas não apareciam no painel**: não havia tela de usuários. O card novo
  lista o banco em uso (`GET /api/users`) e permite gerenciá-lo.
- `install.sh` usava `systemctl enable --now`, que **não reiniciava** o
  serviço: após atualizar o código, o processo antigo continuava no ar. Agora
  faz `systemctl restart` (e limpa `__pycache__` da pasta instalada).
- `run_dev.py` quebrava com traceback quando a senha do admin não passava na
  política; agora mostra o motivo e continua.
- Mensagem de código recusado agora explica o caso “aparelho só push” e o uso
  de código de outro autenticador.

### Organização

- `instalador linux\ windows/` renomeado para `instalador/` (nome com barra
  invertida quebrava shell e git).
- Removidos `instalador/blackvoid-desktop-ui.zip` (duplicava a pasta),
  `painel-web/fonts/monaco.zip` e `painel-web/__pycache__/`.
- `.gitignore` ampliado: segredos, banco, backups, chave, caches e artefatos
  de build do instalador gráfico.

### Pendências conhecidas

- O instalador gráfico em `instalador/blackvoid-desktop-ui` é uma prévia de
  interface (sem backend Tauri que execute o `install.sh`).
- Nomes internos continuam `tor-suica` (serviço, variáveis `TOR_SUICA_*` e
  `/opt/tor-suica`) por compatibilidade com instalações existentes.
- O exit do Tor depende de relays na Suíça com `StrictNodes 1`; se não houver
  relay disponível, a rede fica fechada (fail-closed), como projetado.
