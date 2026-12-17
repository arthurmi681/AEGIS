#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sobe o AEGIS para teste local (sem root e sem systemd).

Uso:
    python3 run_dev.py                 # banco do projeto + Duo do panel.env
    python3 run_dev.py --no-duo        # login sem segundo fator (teste de UI)
    python3 run_dev.py --temp          # banco descartável (não mexe no real)
    python3 run_dev.py --port 9000

O que ele faz:
  * carrega painel-web/panel.env (chaves do Duo);
  * inicializa o banco dentro da pasta do projeto (ou num diretório temporário
    com --temp);
  * cria um admin se ainda não existir nenhuma conta e mostra a senha;
  * escuta em 127.0.0.1 (igual ao serviço real).

Nada aqui é instalado no sistema: é só um atalho para abrir o painel e testar
login, cadastro, Duo e as telas.
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import signal
import sys
import tempfile
from http.server import ThreadingHTTPServer
from pathlib import Path

PANEL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PANEL_DIR))

import auth  # noqa: E402
import db  # noqa: E402
import duo  # noqa: E402
import panelenv  # noqa: E402
import security  # noqa: E402
import server  # noqa: E402


def _gerar_senha(username: str) -> str:
    """Senha aleatória que passa na política (12+, 3 tipos)."""
    while True:
        senha = "Aegis#7" + secrets.token_urlsafe(12)
        try:
            return security.validate_password(senha, username=username)
        except security.PolicyError:
            continue


def _banner(args, admin_user, admin_senha, temp_dir):
    auth_cfg = duo.auth_config()
    info = duo.status()
    linhas = [
        "",
        "=" * 66,
        " AEGIS - painel em modo de teste",
        "=" * 66,
        f" URL ......... http://{args.host}:{args.port}",
        f" Banco ....... {db.db_path()}",
        f" Backups ..... {db.backup_dir()}",
    ]
    if temp_dir:
        linhas.append(f" Temporario .. {temp_dir} (apagado ao sair)")
    if auth_cfg:
        estado = "configurado" if info["enabled"] else "chaves presentes, DUO_ENABLED=0"
        linhas.append(f" Duo ......... {estado} ({auth_cfg['host']})")
    else:
        linhas.append(" Duo ......... nao configurado")
    linhas.append(
        f" Exigir Duo .. {'sim' if info['require_duo'] else 'nao'}"
    )
    linhas.append(
        " Aprovacao .. "
        + ("manual (manage.py activate)" if auth.registration_requires_approval()
           else "automatica apos o Duo")
    )
    if admin_user:
        linhas += [
            "",
            f" ADMIN CRIADO: usuario '{admin_user}'",
            f" SENHA ....... {admin_senha}",
            "",
            " Guarde/ignore: e uma conta local de teste.",
        ]
    linhas += [
        "",
        " Ctrl+C para parar.",
        "=" * 66,
        "",
    ]
    print("\n".join(linhas), flush=True)


def _preparar_admin(args):
    """Cria o primeiro admin se o banco estiver vazio."""
    conn = db.connect()
    try:
        if not auth.needs_setup(conn):
            users = auth.list_users(conn)
            admins = [u for u in users if u["role"] == "admin"]
            if admins:
                a = admins[0]
                print(
                    f"Conta admin existente: {a['username']} "
                    f"(MFA: {a['mfa_state']}) - use a senha que voce ja tem.",
                    flush=True,
                )
                return None, None
            print(
                "Nenhum admin cadastrado. Crie com: "
                "python3 manage.py create-admin --username admin --email admin@local",
                flush=True,
            )
            return None, None

        username = args.admin_user
        senha = args.password or _gerar_senha(username)
        try:
            security.validate_password(senha, username=username)
            auth.create_user(
                conn,
                username,
                args.admin_email,
                senha,
                role="admin",
                must_change_password=False,
                source="system",
                audit_action="auth.bootstrap_dev",
            )
        except (security.PolicyError, auth.AuthError) as exc:
            print(f"ERRO ao criar o admin de teste: {exc}", file=sys.stderr)
            print(
                "Use outra senha (min. 12 caracteres, 3 tipos e sem o nome "
                "de usuario) ou outro --admin-user.",
                file=sys.stderr,
            )
            return None, None
        return username, senha
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sobe o AEGIS para teste local (sem root)."
    )
    parser.add_argument("--host", default="127.0.0.1", help="padrao: 127.0.0.1")
    parser.add_argument("--port", type=int, default=8080, help="padrao: 8080")
    parser.add_argument("--no-duo", action="store_true",
                        help="nao exige segundo fator nesta execucao")
    parser.add_argument("--temp", action="store_true",
                        help="usa banco descartavel (nao toca no painel real)")
    parser.add_argument("--admin-user", default="admin")
    parser.add_argument("--admin-email", default="admin@aegis.local")
    parser.add_argument("--password", help="senha do admin inicial")
    args = parser.parse_args()

    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "AVISO: o painel foi feito para loopback. Expor em "
            f"{args.host} e arriscado.",
            file=sys.stderr,
        )

    panelenv.load()
    if args.no_duo:
        os.environ["TOR_SUICA_REQUIRE_DUO"] = "0"

    temp_dir = None
    if args.temp:
        temp_dir = Path(tempfile.mkdtemp(prefix="opencode-aegis-"))
        os.environ["TOR_SUICA_DB"] = str(temp_dir / "panel.db")
        os.environ["TOR_SUICA_BACKUP_DIR"] = str(temp_dir / "backups")
        os.environ["TOR_SUICA_BACKUP_KEY"] = str(temp_dir / "backup.key")

    try:
        try:
            db.init_db()
        except OSError as exc:
            print(f"ERRO ao criar o banco: {exc}", file=sys.stderr)
            return 1

        requested_port = args.port
        httpd = None
        last_error = None
        for port in range(requested_port, requested_port + 11):
            try:
                httpd = ThreadingHTTPServer((args.host, port), server.Handler)
                args.port = port
                break
            except OSError as exc:
                last_error = exc
        if httpd is None:
            print(
                f"ERRO ao escutar em {args.host}:{requested_port}: {last_error}\n"
                f"Tente outra porta: python3 run_dev.py --port {requested_port + 20}",
                file=sys.stderr,
            )
            return 1
        if args.port != requested_port:
            print(
                f"AVISO: a porta {requested_port} esta em uso; usando "
                f"{args.port}. (Outro painel rodando? systemctl status "
                "tor-suica-panel)",
                file=sys.stderr,
            )

        admin_user, admin_senha = _preparar_admin(args)
        _banner(args, admin_user, admin_senha, temp_dir)

        print(f"AEGIS no ar em http://{args.host}:{args.port}", flush=True)

        def _parar(_signum, _frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, _parar)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nParando...", flush=True)
        finally:
            httpd.server_close()
        return 0
    finally:
        if temp_dir:
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
