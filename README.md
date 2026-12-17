# AEGIS

> Protótipo de roteamento de privacidade para Linux: Tor transparente com saída
> controlada, firewall fail-closed e um painel web com login e 2FA (Cisco Duo).

![status](https://img.shields.io/badge/status-prot%C3%B3tipo-orange)
![version](https://img.shields.io/badge/version-1.0.0--beta.2-blue)
![python](https://img.shields.io/badge/python-3-3776AB)
![platform](https://img.shields.io/badge/platform-Linux%20%7C%20Debian%2FKali-lightgrey)
![tests](https://img.shields.io/badge/testes-129%20passando-brightgreen)

---

## Sobre o projeto

O AEGIS transforma uma máquina Linux em um ponto de saída que encaminha **todo o
tráfego TCP e DNS** pela rede Tor, sem precisar configurar proxy em cada
aplicativo. O desenho segue a regra **fail-closed**: se o Tor cair, a conexão é
recusada, e nada sai pelo IP real.

O projeto combina três áreas:

- **Redes:** redirecionamento transparente com `nftables`, DNS local que resolve
  só pelo Tor, bloqueio de IPv6 para evitar vazamentos.
- **Segurança de aplicação:** painel com Argon2id, sessões com token opaco,
  CSRF, rate limit, permissões por perfil e 2FA obrigatório via Cisco Duo.
- **Operação:** instalador idempotente, serviços systemd, backup cifrado com
  AES-256-GCM e utilitário de linha de comando para administração.

## Principais recursos

| Área | Recurso |
|---|---|
| Roteamento | Tor transparente (TCP e DNS), saída restrita a relays de um país (`StrictNodes`) |
| Firewall | `nftables` com políticas `drop` em entrada e encaminhamento |
| Privacidade | Rotação de MAC por serviço e timer, IPv6 desligado no kernel |
| Autenticação | Argon2id (64 MiB, 3 iterações), cookie `HttpOnly` + `SameSite=Strict` |
| 2FA | Cisco Duo obrigatório no cadastro e no login, recuperação de acesso |
| Autorização | Três perfis (`admin`, `operator`, `viewer`) com permissões por rota |
| Dados | SQLite em modo WAL, prepared statements, transações `BEGIN IMMEDIATE` |
| Backup | Snapshot consistente cifrado (AES-256-GCM) com chave separada |
| Testes | `selftest.py` (42 verificações) e `test_http.py` (87 verificações) |

## Arquitetura

```
┌──────────────┐   HTTP     ┌────────────────────────────┐
│  Navegador   │ ─────────▶ │  Painel (server.py)        │
└──────────────┘ 127.0.0.1  │  auth · permissões · CSRF  │
                            └──────┬──────────────┬──────┘
                                   │              │
                         SQLite WAL│              │ Duo Auth/Admin API
                           (db.py) │              │ (duo.py, assinatura v5/v2)
                                   ▼              ▼
┌─────────────────────────────────────────────────────────────┐
│ Sistema:  nftables ──▶ TransPort/DNSPort ──▶ Tor ──▶ saída  │
│           dnsmasq (DNS local) · mac-spoof · sysctl (IPv6)   │
└─────────────────────────────────────────────────────────────┘
```

Módulos principais em `painel-web/`:

| Arquivo | Responsabilidade |
|---|---|
| `server.py` | servidor HTTP, rotas `/api/*`, cabeçalhos de segurança e CSP |
| `auth.py` | usuários, sessões, perfis, auditoria e recuperação via Duo |
| `security.py` | Argon2id, política de senha, tokens, rate limit |
| `duo.py` | cliente Duo (Auth API e Admin API), assinatura HMAC v5 com fallback v2 |
| `db.py` | schema, WAL, transações, backup e restauração cifrada |
| `manage.py` | administração por linha de comando |

## Decisões de segurança

- **Nenhum segredo no repositório.** Chaves do Duo ficam em `panel.env`
  (`0600`, ignorado pelo git); o `panel.env.example` traz apenas placeholders.
- **Banco e chaves protegidos por permissão de arquivo:** `data/` em `0700`,
  banco e chave em `0600`.
- **Sessão sem segredo em claro:** o banco guarda apenas o SHA-256 do token.
- **Primeiro administrador nunca nasce pela web:** contas `admin` só são criadas
  pelo `install.sh` ou pelo `manage.py` (acesso root).
- **Falha fechada:** sem Duo configurado, o autocadastro responde `503`.

## Como executar

### Testes (sem root, sem instalar nada no sistema)

```bash
cd painel-web
pip install -r requirements.txt
python3 selftest.py     # banco, Argon2id, transações, backup, MFA/Duo
python3 test_http.py    # login, CSRF, 2FA, perfis, usuários, logout
```

### Painel em modo de desenvolvimento

```bash
cd painel-web
python3 run_dev.py --temp --no-duo   # banco descartável, sem 2FA
```

O painel sobe em `http://127.0.0.1:8080`. As ações de rede só funcionam após a
instalação completa.

### Instalação completa (Debian/Kali, como root)

```bash
sudo ./install.sh
./verificar.sh          # confere Tor, firewall e portas
```

Para desfazer e voltar a rede ao normal: `sudo ./desfazer.sh`.

## Estrutura do repositório

```
AEGIS/
├── install.sh · desfazer.sh · verificar.sh     # ciclo de vida do sistema
├── tor-on · tor-off · tor-status               # controle rápido do Tor
├── mac-spoof.sh + service/timer                # rotação de MAC
├── nftables.conf                               # regras de firewall (modelo)
├── openvpn/                                    # importador e template (opcional)
├── painel-web/                                 # aplicação web e testes
├── instalador/blackvoid-desktop-ui/            # protótipo da interface de instalação
└── docs/MANUAL.md                              # manual operacional completo
```

## Status e roadmap

Versão **beta** para teste. O núcleo (Tor transparente, firewall fail-closed e
painel com login e Duo) está funcional e coberto por testes automatizados.

Pendências conhecidas:

- O instalador gráfico (`instalador/`) é uma prévia de interface e ainda não
  executa o `install.sh`; falta a camada de backend em Tauri.
- Nomes internos de serviço e variáveis (`tor-suica`, `TOR_SUICA_*`) foram
  mantidos por compatibilidade com instalações existentes.

## Limitações conhecidas

- Sites que bloqueiam Tor (alguns bancos, serviços com Cloudflare) podem
  falhar ou exigir captcha.
- Tráfego UDP (jogos, VoIP, QUIC) não funciona com o modo transparente.
- O Tor não esconde do provedor que você usa Tor, apenas o destino.
- Não há garantia de anonimato absoluto; o projeto reduz vazamentos, não os elimina.

## Documentação

- [Manual completo](docs/MANUAL.md): instalação, perfis, Cisco Duo passo a passo,
  backup e comandos de manutenção.
- [Changelog](CHANGELOG.md)

## Licença

Distribuído sob a [licença MIT](LICENSE). Copyright © 2026 Arthur Miyazaki.

## Uso responsável

Use o AEGIS apenas em redes e equipamentos sob seu controle ou com autorização
de quem os administra.
