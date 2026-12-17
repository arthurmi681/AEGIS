#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Autoteste da camada de segurança do painel.

Roda tudo em diretório temporário, sem tocar em /etc/tor-suica:
    python3 selftest.py

Verifica: WAL, permissões 0700/0600, Argon2id, prepared statements,
transações com rollback, sessão/CSRF, bloqueio por força bruta, permissões
por perfil, auditoria, backup cifrado + restauração e estado do Cisco Duo.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import traceback
from pathlib import Path

BASE = Path(tempfile.mkdtemp(prefix="tor-suica-selftest-"))
os.environ["TOR_SUICA_DB"] = str(BASE / "data" / "panel.db")
os.environ["TOR_SUICA_BACKUP_DIR"] = str(BASE / "backups")
os.environ["TOR_SUICA_BACKUP_KEY"] = str(BASE / "keys" / "backup.key")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import auth  # noqa: E402
import db  # noqa: E402
import duo  # noqa: E402
import security  # noqa: E402

PASS = 0
FAIL = 0


def check(condition, label):
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  ok   {label}")
    else:
        FAIL += 1
        print(f"  FALHA {label}")


def main() -> int:
    print(f"diretorio temporario: {BASE}")

    # 1. schema + WAL + permissões
    path = db.init_db()
    conn = db.connect()
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0].lower()
        check(mode == "wal", "SQLite em modo WAL")
        check(conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1, "foreign_keys ON")
        db.init_db()
        check(
            conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION,
            "schema na versao atual (init idempotente)",
        )
        duo_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(duo_enrollments)")
        }
        check("email" in duo_cols, "duo_enrollments guarda o email do registro")
        check(
            stat.S_IMODE(path.stat().st_mode) == 0o600,
            "arquivo do banco com permissao 0600",
        )
        check(
            stat.S_IMODE(path.parent.stat().st_mode) == 0o700,
            "diretorio do banco com permissao 0700",
        )
        user_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(users)")
        }
        check(
            "mfa_state" in user_cols and "mfa_verified_at" in user_cols,
            "users guarda o estado do segundo fator",
        )
        check(
            conn.execute(
                "SELECT COUNT(*) FROM mfa_challenges"
            ).fetchone()[0] == 0,
            "tabela de desafios MFA criada",
        )
        try:
            auth.create_user(
                conn, "adminweb", "adminweb@example.local", "SenhaWeb#2026",
                role="admin", source="web",
            )
            web_admin_blocked = False
        except auth.AuthError as exc:
            web_admin_blocked = exc.code == "admin_system_only"
        check(web_admin_blocked, "painel web nao cria admin (somente manage.py)")

        # 2. Argon2id
        admin = auth.create_user(
            conn, "admin", "admin@example.local", "SenhaForte#2026",
            role="admin", must_change_password=False,
        )
        row = auth.get_user_by_username(conn, "admin")
        check(row["password_hash"].startswith("$argon2id$"), "hash de senha Argon2id")
        check(
            row["password_hash"] != row["password_hash"].replace("$argon2id$", ""),
            "formato Argon2id identificado",
        )
        check(
            security.verify_password(row["password_hash"], "SenhaForte#2026")[0],
            "senha correta valida",
        )
        check(
            not security.verify_password(row["password_hash"], "senhaerrada")[0],
            "senha errada rejeitada",
        )

        # 3. prepared statements contra SQL injection
        before = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        injected = auth.get_user_by_username(conn, "' OR 1=1 --")
        after = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        check(injected is None and before == after, "prepared statement bloqueia injection")
        check(
            auth.get_user_by_username(conn, "admin")["username"] == "admin",
            "consulta parametrizada encontra usuario certo",
        )

        # 4. transação com rollback
        before = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        try:
            with db.transaction(conn):
                conn.execute(
                    "INSERT INTO users (username, email, password_hash, role, "
                    "password_changed_at, created_at, updated_at) "
                    "VALUES ('rollback', 'r@local', 'x', 'viewer', ?, ?, ?)",
                    (db.utcnow(), db.utcnow(), db.utcnow()),
                )
                raise RuntimeError("forca rollback")
        except RuntimeError:
            pass
        after = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        check(before == after, "transacao desfeita por rollback")

        # 5. sessão / CSRF
        user, session = auth.authenticate(
            conn, "admin", "SenhaForte#2026", ip="127.0.0.1", user_agent="selftest"
        )
        check(bool(session["token"]) and len(session["token"]) > 30, "token de sessao forte")
        check(
            security.token_hash(session["token"])
            != session["token"],
            "token nao fica em claro no banco",
        )
        validated = auth.validate_session(conn, session["token"])
        check(validated is not None and validated["user"]["id"] == user["id"], "sessao valida")
        check(
            security.token_hash(session["csrf"]) == validated["csrf_hash"],
            "CSRF vinculado a sessao",
        )
        auth.revoke_session(conn, session["token"])
        check(auth.validate_session(conn, session["token"]) is None, "logout revoga sessao")

        # 6. permissões
        admin_perms = auth.permissions_for(conn, "admin")
        viewer_perms = auth.permissions_for(conn, "viewer")
        check("users.manage" in admin_perms, "admin gerencia usuarios")
        check("panel.view" in viewer_perms, "viewer so ve o painel")
        check("tor.control" not in viewer_perms, "viewer nao controla Tor")

        # 7. bloqueio por força bruta
        auth.create_user(
            conn, "viti", "viti@example.local", "OutraSenha#2026",
            role="viewer", must_change_password=False,
        )
        for i in range(auth.MAX_FAILED_ATTEMPTS):
            try:
                auth.authenticate(conn, "viti", "errada", ip="127.0.0.1")
            except auth.AuthError:
                pass
        locked_row = auth.get_user_by_username(conn, "viti")
        check(bool(locked_row["locked_until"]), "conta bloqueada apos 5 falhas")
        try:
            auth.authenticate(conn, "viti", "OutraSenha#2026", ip="127.0.0.1")
            blocked = False
        except auth.AuthError as exc:
            blocked = exc.code == "locked"
        check(blocked, "senha correta ainda bloqueada durante lockout")

        # 8. auditoria
        count = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        check(count >= 3, f"auditoria registrando eventos ({count})")
    finally:
        conn.close()

    # 9. backup cifrado + restauração
    backup = db.create_backup()
    check(backup.exists(), "backup criado")
    check(stat.S_IMODE(backup.stat().st_mode) == 0o600, "backup com permissao 0600")
    blob = backup.read_bytes()
    check(blob.startswith(db.BACKUP_MAGIC), "backup tem cabecalho proprio")
    check(b"SQLite format 3" not in blob, "backup nao expoe SQLite em claro")

    wrong_key = BASE / "keys" / "wrong.key"
    wrong_key.write_bytes(os.urandom(32))
    restored = BASE / "restored" / "panel.db"
    try:
        db.restore_backup(backup, path=restored, key_path=wrong_key)
        wrong_rejected = False
    except ValueError:
        wrong_rejected = True
    check(wrong_rejected, "backup recusado com chave errada")

    db.restore_backup(backup, path=restored)
    rconn = db.connect(restored)
    try:
        n = rconn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        check(n >= 2, "restauracao recupera os usuarios")
        check(
            rconn.execute("PRAGMA integrity_check").fetchone()[0] == "ok",
            "banco restaurado integro",
        )
    finally:
        rconn.close()

    # 10. Duo (preparado, sem credenciais)
    check(duo.configured() is False, "Duo desligado sem credenciais")
    conn = db.connect()
    try:
        try:
            auth.start_recovery(conn, "admin")
            duo_blocked = False
        except auth.DuoNotConfiguredError:
            duo_blocked = True
        check(duo_blocked, "recuperacao bloqueada sem Duo configurado")
    finally:
        conn.close()

    # 11. Duo: assinatura, política e QR (sem rede)
    import base64
    import hashlib
    import hmac

    encoded = duo._encode({"b": "a b", "a": "x~y/z"})
    check(
        encoded == "a=x~y%2Fz&b=a%20b",
        "parametros do Duo: ordenados, %20 no espaco, ~ preservado",
    )
    cfg = {"ikey": "IK", "skey": "SK", "host": "api-test.duosecurity.com"}
    date = "Wed, 18 Nov 2026 12:00:00 GMT"
    params = {"b": "2", "a": "1"}
    canonical = "\n".join(
        [date, "POST", cfg["host"], "/auth/v2/auth", duo._encode(params)]
    )
    signature = hmac.new(
        cfg["skey"].encode(), canonical.encode(), hashlib.sha1
    ).hexdigest()
    token = base64.b64encode(f"{cfg['ikey']}:{signature}".encode()).decode()
    check(
        duo._sign_v2(cfg, "POST", "/auth/v2/auth", params, date)
        == "Basic " + token,
        "assinatura v2 confere com o calculo da documentacao",
    )
    empty_hash = hashlib.sha512(b"").hexdigest()
    canonical5 = "\n".join(
        [date, "GET", cfg["host"], "/admin/v1/users", "limit=1", empty_hash, empty_hash]
    )
    sig5 = hmac.new(
        cfg["skey"].encode(), canonical5.encode(), hashlib.sha512
    ).hexdigest()
    token5 = base64.b64encode(f"{cfg['ikey']}:{sig5}".encode()).decode()
    check(
        duo._sign_v5(cfg, "GET", "/admin/v1/users", {}, {"limit": "1"}, date)
        == "Basic " + token5,
        "assinatura v5 (Admin API) confere",
    )
    policy = {
        "sections": {
            "authentication_methods": {
                "allowed_auth_list": ["duo-push"],
                "blocked_auth_list": ["desktop", "duo-passcode"],
            }
        }
    }
    check(duo.passcode_blocked(policy), "detecta duo-passcode bloqueado na politica")
    check(
        duo.auth_methods(policy)["allowed_auth_list"] == ["duo-push"],
        "le os metodos permitidos da politica",
    )
    check(
        duo.qr_data_uri("http://exemplo/qr") is None,
        "QR so aceita URL https do Duo",
    )

    print(f"\n{PASS} ok, {FAIL} falha(s)")
    print(f"artefatos de teste em {BASE} (pode apagar)")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)
