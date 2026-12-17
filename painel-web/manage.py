#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Administração do AEGIS (linha de comando).

Exemplos:
    sudo python3 manage.py init
    sudo python3 manage.py create-admin --username admin --email admin@example.local
    sudo python3 manage.py list-users
    sudo python3 manage.py set-password admin
    sudo python3 manage.py mfa-exempt admin
    sudo python3 manage.py duo-check admin --passcode 123456
    sudo python3 manage.py backup
    sudo python3 manage.py list-backups
    sudo systemctl stop tor-suica-panel
    sudo python3 manage.py restore /opt/tor-suica/painel-web/data/backups/panel-....db.enc
    sudo systemctl start tor-suica-panel

Contas admin só podem ser criadas/alteradas aqui (painel do sistema), nunca
pelo painel web. Tudo fica dentro da pasta do projeto: banco em
painel-web/data/panel.db (diretório 0700, arquivo 0600) e segredos do Duo em
painel-web/panel.env (0600).
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import auth  # noqa: E402
import db  # noqa: E402
import duo  # noqa: E402
import panelenv  # noqa: E402
import security  # noqa: E402


def _read_password(args, *, confirm: bool) -> str:
    if getattr(args, "password", None):
        return args.password
    env = os.environ.get("TOR_SUICA_PASSWORD")
    if env:
        return env
    first = getpass.getpass("Senha: ")
    if confirm:
        second = getpass.getpass("Repita a senha: ")
        if first != second:
            raise SystemExit("senhas nao conferem")
    return first


def _get_user(conn, username: str):
    row = auth.get_user_by_username(conn, username)
    if not row:
        raise SystemExit(f"usuario nao encontrado: {username}")
    return row


def cmd_init(_args) -> int:
    path = db.init_db()
    print(f"banco inicializado: {path}")
    print(f"integridade: {db.integrity_check(path)}")
    return 0


def cmd_create(args, *, admin: bool) -> int:
    db.init_db()
    conn = db.connect()
    try:
        role = "admin" if admin else args.role
        user = auth.create_user(
            conn,
            args.username,
            args.email,
            _read_password(args, confirm=True),
            role=role,
            must_change_password=not args.no_force_change,
        )
    except (auth.AuthError, security.PolicyError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    print(f"usuario criado: {user['username']} ({user['role']})")
    if not args.no_force_change:
        print("troque a senha no primeiro login (must_change_password=1)")
    return 0


def cmd_list_users(_args) -> int:
    db.init_db()
    conn = db.connect()
    try:
        users = auth.list_users(conn)
    finally:
        conn.close()
    if not users:
        print("nenhum usuario cadastrado")
        return 0
    print(
        f"{'ID':>4}  {'USUARIO':<24} {'PERFIL':<9} {'ATIVO':<5} "
        f"{'MFA':<8} {'APROVACAO':<9} {'ULTIMO LOGIN'}"
    )
    for u in users:
        print(
            f"{u['id']:>4}  {u['username']:<24} {u['role']:<9} "
            f"{'sim' if u['is_active'] else 'nao':<5} "
            f"{u['mfa_state']:<8} "
            f"{'pendente' if u['approval_pending'] else '-':<9} "
            f"{u['last_login_at'] or '-'}"
        )
    return 0


def cmd_set_password(args) -> int:
    db.init_db()
    conn = db.connect()
    try:
        row = _get_user(conn, args.username)
        password = _read_password(args, confirm=True)
        auth.update_user(
            conn, row["id"], password=password, must_change_password=False
        )
    except (auth.AuthError, security.PolicyError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    print(f"senha atualizada: {args.username} (sessoes antigas revogadas)")
    return 0


def cmd_set_role(args) -> int:
    """Muda o perfil hierárquico de uma conta (pelo painel do sistema)."""
    db.init_db()
    conn = db.connect()
    try:
        row = _get_user(conn, args.username)
        auth.update_user(
            conn, row["id"], role=args.role, source="system"
        )
    except (auth.AuthError, security.PolicyError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    print(f"perfil de {args.username}: {row['role']} -> {args.role}")
    return 0


def cmd_deactivate(args) -> int:
    db.init_db()
    conn = db.connect()
    try:
        row = _get_user(conn, args.username)
        auth.update_user(conn, row["id"], is_active=False)
    except (auth.AuthError, security.PolicyError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    print(f"usuario desativado: {args.username}")
    return 0


def cmd_activate(args) -> int:
    db.init_db()
    conn = db.connect()
    try:
        row = _get_user(conn, args.username)
        auth.update_user(conn, row["id"], is_active=True)
    except (auth.AuthError, security.PolicyError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    print(f"usuario ativado: {args.username}")
    return 0


def cmd_mfa(args, state: str) -> int:
    db.init_db()
    conn = db.connect()
    try:
        row = _get_user(conn, args.username)
        auth.update_user(conn, row["id"], mfa_state=state, source="system")
    except (auth.AuthError, security.PolicyError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    print(
        f"MFA de {args.username}: {state} "
        "(conta pode precisar fazer login novamente)"
    )
    return 0


def cmd_backup(args) -> int:
    db.init_db()
    out = db.create_backup(out_dir=args.out, keep=args.keep)
    print(f"backup criado: {out}")
    print(f"chave: {db.backup_key_path()}")
    return 0


def cmd_list_backups(args) -> int:
    items = db.list_backups(args.out)
    if not items:
        print("nenhum backup encontrado")
        return 0
    for item in items:
        print(f"{item['name']}  {item['size']:>9} bytes  {item['modified']}")
    return 0


def cmd_restore(args) -> int:
    if not args.yes:
        answer = input(
            f"Restaurar {args.file} sobre {db.db_path()}? Isso substitui os dados atuais. [s/N] "
        )
        if answer.strip().lower() not in {"s", "sim", "y", "yes"}:
            print("cancelado")
            return 1
    db.restore_backup(args.file)
    print(f"restaurado em {db.db_path()} (integridade: {db.integrity_check()})")
    return 0


def cmd_audit(args) -> int:
    db.init_db()
    conn = db.connect()
    try:
        events = auth.list_audit(conn, args.limit)
    finally:
        conn.close()
    for ev in events:
        ok = "ok" if ev["success"] else "FALHA"
        print(
            f"{ev['at']}  {ok:<5} {ev['action']:<24} "
            f"ator={ev['actor_username'] or '-':<16} alvo={ev['target'] or '-':<20} "
            f"ip={ev['ip'] or '-'}  {ev['detail'] or ''}"
        )
    return 0


def cmd_duo_status(args) -> int:
    info = duo.status()
    for key, value in info.items():
        print(f"{key}: {value}")
    if not args.ping:
        return 0

    rc = 0
    try:
        duo.ping()
        print("ping Auth API: ok (chaves validas para codigo/push)")
    except duo.DuoError as exc:
        print(f"ping Auth API falhou: {exc}", file=sys.stderr)
        rc = 2

    if not info["admin_api_configured"]:
        print("Admin API: desligada (DUO_ADMIN_ENABLED=0 ou sem chaves)")
    else:
        try:
            duo.admin_ping()
            print("ping Admin API: ok (convite de registro liberado)")
        except duo.DuoError as exc:
            print(f"ping Admin API falhou: {exc}", file=sys.stderr)
            print(
                "  O app do Duo pode ser so Auth API. Use um app 'Admin API' "
                "com permissao de escrita em Users, ou defina "
                "DUO_ADMIN_ENABLED=0 e cadastre as pessoas no painel do Duo.",
                file=sys.stderr,
            )
            rc = rc or 3
    return rc


def cmd_duo_check(args) -> int:
    """Mostra por que um código/push do Duo está (ou não) funcionando."""
    db.init_db()
    conn = db.connect()
    try:
        row = _get_user(conn, args.username)
        enrollment = auth.get_duo_enrollment(conn, row["id"])
        duo_user = (
            (enrollment["duo_username"] if enrollment else None)
            or row["username"]
        )
        print(f"usuario AEGIS : {row['username']}")
        print(f"  ativo       : {'sim' if row['is_active'] else 'nao'}")
        print(f"  mfa_state   : {row['mfa_state']}")
        print(
            "  aprovacao   : "
            f"{'pendente' if row['approval_pending'] else 'ok'}"
        )
        print(f"  verificado  : {row['mfa_verified_at'] or '-'}")
        if enrollment:
            print("enrollment    :")
            for key in (
                "status", "duo_username", "duo_user_id", "email",
                "last_error", "enrolled_at", "last_verified_at",
            ):
                print(f"  {key:<16}: {enrollment[key]}")
        else:
            print("enrollment    : (sem registro local no AEGIS)")
    finally:
        conn.close()

    if not duo.auth_config():
        print("Auth API      : nao configurada (DUO_ENABLED/IKEY/SKEY/HOST)")
        return 2

    if duo.admin_config():
        try:
            info = duo.get_user(duo_user)
        except duo.DuoError as exc:
            print(f"Duo Admin     : falhou ({exc})")
        else:
            if not info:
                print("Duo Admin     : usuario NAO existe no tenant")
            else:
                print(
                    "Duo Admin     : existe "
                    f"(user_id={info.get('user_id')}, "
                    f"status={info.get('status')}, "
                    f"enrolled={info.get('is_enrolled')})"
                )
                for phone in info.get("phones") or []:
                    caps = ",".join(phone.get("capabilities") or [])
                    print(
                        f"  telefone    : {phone.get('type')} "
                        f"{phone.get('platform') or ''} "
                        f"caps=[{caps}] ativado={phone.get('activated')}"
                    )
                for token in info.get("tokens") or []:
                    print(
                        f"  token       : {token.get('type')} "
                        f"serial={token.get('serial')}"
                    )
                if not (info.get("phones") or info.get("tokens")):
                    print(
                        "  AVISO       : sem dispositivo registrado — "
                        "nenhum código/push vai funcionar"
                    )
    else:
        print("Duo Admin     : desligada (sem consulta de dispositivos)")

    try:
        result = duo.preauth(duo_user)
        response = result.get("response") or {}
        print(
            "preauth       : "
            f"result={response.get('result')} "
            f"msg={response.get('status_msg') or '-'}"
        )
        for device in response.get("devices") or []:
            caps = ",".join(device.get("capabilities") or [])
            print(
                f"  dispositivo : "
                f"{device.get('display_name') or device.get('type')} "
                f"caps=[{caps}]"
            )
        if response.get("enroll_portal_url"):
            print(f"link registro : {response['enroll_portal_url']}")
    except duo.DuoError as exc:
        print(f"preauth       : falhou ({exc})")

    rc = 0
    if args.passcode:
        try:
            ok, result, msg = duo.verify_detail(
                duo_user, passcode=args.passcode
            )
            print(
                f"codigo        : {'ACEITO' if ok else 'RECUSADO'} "
                f"(result={result}, msg={msg or '-'})"
            )
            rc = 0 if ok else 4
        except duo.DuoError as exc:
            print(f"codigo        : erro ({exc})")
            rc = 5
    if args.push:
        print("push          : enviando (aprove no celular)...")
        try:
            ok, result, msg = duo.verify_detail(duo_user, push=True)
            print(
                f"push          : {'APROVADO' if ok else 'RECUSADO'} "
                f"(result={result}, msg={msg or '-'})"
            )
            rc = 0 if ok else 4
        except duo.DuoError as exc:
            print(f"push          : erro ({exc})")
            rc = 5
    return rc


def cmd_duo_sync(args) -> int:
    """Reconcilia duo_enrollments/mfa_state com o banco do Duo."""
    db.init_db()
    conn = db.connect()
    try:
        summary = auth.sync_duo(conn)
    except duo.DuoError as exc:
        print(f"sync falhou: {exc}", file=sys.stderr)
        return 2
    finally:
        conn.close()
    print(f"usuarios no Duo : {summary['duo_users']}")
    print(f"contas vinculadas: {summary['linked']}")
    print(f"MFA ativado agora: {summary['activated']}")
    print(f"telefones lidos : {summary['phones']}")
    if summary["missing"]:
        print("sem conta no Duo: " + ", ".join(summary["missing"]))
    if summary["orphans"]:
        print("no Duo, fora do painel: " + ", ".join(summary["orphans"]))
    return 0


def cmd_duo_qr(args) -> int:
    """Gera o QR code de registro e salva o PNG (mesmo fluxo da página /duo)."""
    import base64
    from pathlib import Path

    db.init_db()
    conn = db.connect()
    try:
        row = _get_user(conn, args.username)
        info = auth.start_duo_qr(conn, row)
    except duo.DuoError as exc:
        print(f"QR falhou: {exc}", file=sys.stderr)
        return 2
    finally:
        conn.close()

    data = info.get("qr") or ""
    if not data.startswith("data:image/png;base64,"):
        print("o Duo nao devolveu um PNG de QR code", file=sys.stderr)
        return 2
    out = Path(args.out or f"duo-{args.username}.png")
    out.write_bytes(base64.b64decode(data.split(",", 1)[1]))
    out.chmod(0o600)
    minutes = round((info.get("expires_in") or 600) / 60)
    print(f"modo     : {info.get('mode')}")
    print(f"validade : {minutes} min")
    print(f"arquivo  : {out.resolve()}")
    print("Abra o Duo Mobile e escaneie o PNG.")
    return 0


def cmd_duo_policy(args) -> int:
    """Mostra (e opcionalmente corrige) os metodos permitidos no Duo."""
    try:
        methods = duo.auth_methods()
        if args.enable_passcode:
            duo.enable_passcode()
            methods = duo.auth_methods(duo.global_policy(refresh=True))
    except duo.DuoError as exc:
        print(f"politica falhou: {exc}", file=sys.stderr)
        return 2
    print("metodos permitidos: " + (", ".join(methods.get("allowed_auth_list") or []) or "-"))
    print("metodos bloqueados: " + (", ".join(methods.get("blocked_auth_list") or []) or "-"))
    blocked = "duo-passcode" in (methods.get("blocked_auth_list") or [])
    print(f"codigo do app (duo-passcode): {'BLOQUEADO' if blocked else 'liberado'}")
    return 0


def cmd_duo_link(args) -> int:
    """Aponta o usuário do AEGIS para outro username no Duo.

    Útil quando a conta já existe no painel do Duo com outro nome (por
    exemplo, o e-mail ou um usuário criado à mão).
    """
    db.init_db()
    conn = db.connect()
    try:
        row = _get_user(conn, args.username)
        auth.upsert_duo_enrollment(
            conn,
            row["id"],
            duo_username=args.duo_username,
            email=row["email"],
            status="pending",
        )
        if row["mfa_state"] == "disabled":
            auth.update_user(conn, row["id"], mfa_state="pending")
            mfa_state = "pending"
        else:
            mfa_state = row["mfa_state"]
    finally:
        conn.close()
    print(
        f"ok: {args.username} agora usa o usuario Duo "
        f"'{args.duo_username}' (MFA: {mfa_state})"
    )
    print(f"confira com: python3 manage.py duo-check {args.username}")
    return 0


def cmd_paths(_args) -> int:
    print(f"banco:      {db.db_path()}")
    print(f"backups:    {db.backup_dir()}")
    print(f"chave:      {db.backup_key_path()}")
    print(f"duo:        {duo.status()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Administracao do AEGIS")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="cria/migra o banco").set_defaults(func=cmd_init)

    p = sub.add_parser("create-admin", help="cria um usuario admin")
    p.add_argument("--username", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password", help="senha (evite: fica no historico do shell)")
    p.add_argument("--no-force-change", action="store_true")
    p.set_defaults(func=lambda a: cmd_create(a, admin=True))

    p = sub.add_parser("create-user", help="cria usuario operator/viewer")
    p.add_argument("--username", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--role", choices=["operator", "viewer"], default="viewer")
    p.add_argument("--password", help="senha (evite: fica no historico do shell)")
    p.add_argument("--no-force-change", action="store_true")
    p.set_defaults(func=lambda a: cmd_create(a, admin=False))

    sub.add_parser("list-users", help="lista usuarios").set_defaults(func=cmd_list_users)

    p = sub.add_parser("set-password", help="troca a senha de um usuario")
    p.add_argument("username")
    p.add_argument("--password", help="senha (evite: fica no historico do shell)")
    p.set_defaults(func=cmd_set_password)

    p = sub.add_parser(
        "set-role", help="muda o perfil (admin/operator/viewer)"
    )
    p.add_argument("username")
    p.add_argument("role", choices=["admin", "operator", "viewer"])
    p.set_defaults(func=cmd_set_role)

    p = sub.add_parser("deactivate", help="desativa um usuario")
    p.add_argument("username")
    p.set_defaults(func=cmd_deactivate)

    p = sub.add_parser("activate", help="ativa uma conta pendente de aprovacao")
    p.add_argument("username")
    p.set_defaults(func=cmd_activate)

    p = sub.add_parser(
        "mfa-exempt", help="libera uma conta do segundo fator (emergencia)"
    )
    p.add_argument("username")
    p.set_defaults(func=lambda a: cmd_mfa(a, "disabled"))

    p = sub.add_parser(
        "mfa-require", help="volta a exigir o registro do Duo na conta"
    )
    p.add_argument("username")
    p.set_defaults(func=lambda a: cmd_mfa(a, "pending"))

    p = sub.add_parser("backup", help="cria backup cifrado")
    p.add_argument("--out", help="diretorio de saida")
    p.add_argument("--keep", type=int, default=14, help="quantos backups manter")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("list-backups", help="lista backups")
    p.add_argument("--out", help="diretorio de saida")
    p.set_defaults(func=cmd_list_backups)

    p = sub.add_parser("restore", help="restaura um backup cifrado")
    p.add_argument("file")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("audit", help="mostra a auditoria")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("duo-status", help="mostra a configuracao do Cisco Duo")
    p.add_argument("--ping", action="store_true", help="testa a Auth API")
    p.set_defaults(func=cmd_duo_status)

    p = sub.add_parser(
        "duo-check", help="diagnostica o Duo de um usuario (dispositivos, codigo)"
    )
    p.add_argument("username")
    p.add_argument("--passcode", help="testa um codigo do app Duo")
    p.add_argument("--push", action="store_true", help="dispara um push de teste")
    p.set_defaults(func=cmd_duo_check)

    p = sub.add_parser(
        "duo-link",
        help="mapeia um usuario AEGIS para outro username no Duo",
    )
    p.add_argument("username")
    p.add_argument("duo_username")
    p.set_defaults(func=cmd_duo_link)

    sub.add_parser(
        "duo-sync",
        help="reconcilia o banco local com os usuarios/telefones do Duo",
    ).set_defaults(func=cmd_duo_sync)

    p = sub.add_parser(
        "duo-qr", help="gera um QR code de registro do Duo Mobile (PNG)"
    )
    p.add_argument("username", help="usuario do AEGIS")
    p.add_argument(
        "--out", help="arquivo PNG de saida (padrao: duo-<usuario>.png)"
    )
    p.set_defaults(func=cmd_duo_qr)

    p = sub.add_parser(
        "duo-policy", help="mostra a politica do Duo (metodos de autenticacao)"
    )
    p.add_argument(
        "--enable-passcode",
        action="store_true",
        help="libera duo-passcode/duo-push na politica global",
    )
    p.set_defaults(func=cmd_duo_policy)

    sub.add_parser("paths", help="mostra caminhos usados").set_defaults(func=cmd_paths)
    return parser


def main() -> int:
    panelenv.load()
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
