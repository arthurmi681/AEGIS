#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Teste de integração HTTP (sem root, porta efêmera, banco temporário)."""

from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
from pathlib import Path

BASE = Path(tempfile.mkdtemp(prefix="tor-suica-http-"))
os.environ["TOR_SUICA_DB"] = str(BASE / "panel.db")
os.environ["TOR_SUICA_BACKUP_DIR"] = str(BASE / "backups")
os.environ["TOR_SUICA_BACKUP_KEY"] = str(BASE / "backup.key")
# A primeira parte testa o fluxo legado (sem Duo); a segunda liga o Duo com stubs.
os.environ["TOR_SUICA_REQUIRE_DUO"] = "0"

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import auth  # noqa: E402
import db  # noqa: E402
import duo  # noqa: E402
import security  # noqa: E402
import server  # noqa: E402
from http.server import ThreadingHTTPServer  # noqa: E402

PASS = 0
FAIL = 0


def check(cond, label):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {label}")
    else:
        FAIL += 1
        print(f"  FALHA {label}")


class Client:
    def __init__(self, port):
        self.port = port
        self.cookies = {}

    def request(self, method, path, body=None, headers=None, csrf=False):
        hdrs = dict(headers or {})
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        if self.cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if csrf:
            hdrs["X-CSRF-Token"] = self.cookies.get("ts_csrf", "")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        for key, value in resp.getheaders():
            if key.lower() == "set-cookie":
                pair = value.split(";", 1)[0]
                name, _, val = pair.partition("=")
                self.cookies[name] = val
        conn.close()
        try:
            parsed = json.loads(data.decode()) if data else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = {}
        return resp.status, dict(resp.getheaders()), parsed


def _install_duo_stubs():
    """Duo falso: sem rede, mas exercitando o fluxo real do painel."""
    original = {
        name: getattr(duo, name)
        for name in (
            "admin_config", "auth_config", "configured", "enroll_user",
            "verify", "verify_detail", "preauth", "enroll_link",
            "enroll_new", "enroll_qr", "enrollment_status", "diagnose",
            "duo_snapshot", "list_users", "find_user", "list_phones",
            "activation_changed",
        )
    }
    calls = {
        "enroll": [], "push_ok": False, "enrolled": set(), "no_duo": set(),
        "qr": [],
    }
    png = (
        "data:image/png;base64,"
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8"
        "z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    )

    def admin_config():
        return {"ikey": "test", "skey": "test", "host": "api-test.duosecurity.com"}

    def auth_config():
        return {"ikey": "test", "skey": "test", "host": "api-test.duosecurity.com"}

    def configured():
        return True

    def enroll_user(username, email, *, valid_secs=3600):
        calls["enroll"].append({"username": username, "email": email})
        return {"stat": "OK", "response": {"user_id": "DUO-" + username}}

    def verify_detail(username, *, passcode=None, push=False):
        ok = passcode == "123456" or (push and calls["push_ok"])
        return (
            ok,
            "allow" if ok else "deny",
            "" if ok else "Invalid passcode",
        )

    def verify(username, *, passcode=None, push=False):
        ok, result, _ = verify_detail(username, passcode=passcode, push=push)
        return ok, result

    def preauth(username, *, ipaddr=None):
        if username in calls["no_duo"]:
            raise duo.DuoError(
                'Duo HTTP 400: {"code": 40002, "message": "Invalid request '
                'parameters", "message_detail": "username", "stat": "FAIL"}'
            )
        if username in calls["enrolled"]:
            return {
                "stat": "OK",
                "response": {
                    "result": "auth",
                    "status_msg": "Account is active",
                    "devices": [
                        {
                            "device": "DEV-" + username,
                            "display_name": "Teste",
                            "type": "phone",
                            "capabilities": ["auto", "push"],
                        }
                    ],
                },
            }
        return {
            "stat": "OK",
            "response": {
                "result": "enroll",
                "status_msg": "Enroll an authentication device to proceed",
                "enroll_portal_url": (
                    "https://api-test.duosecurity.com/frame/portal/v4/enroll"
                    "?code=TEST&akey=TEST"
                ),
            },
        }

    def enroll_link(username):
        response = preauth(username).get("response") or {}
        if response.get("result") != "enroll":
            return None
        return response.get("enroll_portal_url")

    def enroll_new(username, *, valid_secs=600):
        calls["qr"].append({"username": username, "mode": "enroll"})
        return {
            "mode": "enroll",
            "user_id": "DUO-" + username,
            "username": username,
            "activation_url": "https://api-test.duosecurity.com/activate/X",
            "activation_code": "CODE-" + username,
            "qr": png,
            "expires_in": valid_secs,
            "phone_id": None,
            "platform": None,
        }

    def enroll_qr(username, *, valid_secs=600, platform="Google Android"):
        calls["qr"].append({"username": username, "mode": "activation"})
        return {
            "mode": "activation",
            "user_id": "DUO-" + username,
            "username": username,
            "activation_url": "https://api-test.duosecurity.com/activate/Y",
            "activation_code": "",
            "qr": png,
            "expires_in": valid_secs,
            "phone_id": "PHONE-" + username,
            "platform": platform,
            "base_activated": "2026-01-01T00:00:00",
        }

    def enrollment_status(user_id, activation_code):
        return "success" if user_id.replace("DUO-", "") in calls["enrolled"] else "waiting"

    def diagnose(username):
        response = preauth(username).get("response") or {}
        devices = response.get("devices") or []
        return {
            "auth_check": {"time": 1},
            "admin_check": True,
            "errors": [],
            "warnings": [],
            "passcode_blocked": False,
            "push_blocked": False,
            "preauth": {
                "result": response.get("result"),
                "status_msg": response.get("status_msg"),
            },
            "auth_devices": [
                {
                    "device": d.get("device"),
                    "name": d.get("display_name") or "",
                    "capabilities": d.get("capabilities") or [],
                }
                for d in devices
            ],
            "auth_capabilities": sorted(
                {c for d in devices for c in (d.get("capabilities") or [])}
            ),
            "devices": [],
            "policy": {"name": "Global", "key": "POLICY", "is_global": True},
            "methods": {"allowed": ["duo-push", "duo-passcode"], "blocked": []},
            "duo_user": (
                {
                    "user_id": "DUO-" + username,
                    "username": username,
                    "email": "teste@example.local",
                    "status": "active",
                    "is_enrolled": username in calls["enrolled"],
                }
                if username in calls["enrolled"]
                else None
            ),
            "phones": [],
        }

    def duo_snapshot():
        return {
            "ghost": {
                "user_id": "DUO-ghost",
                "username": "ghost",
                "email": "ghost@example.local",
                "status": "active",
                "is_enrolled": True,
                "phones": [
                    {
                        "phone_id": "PHONE-ghost",
                        "name": "",
                        "type": "Mobile",
                        "platform": "Google Android",
                        "model": "Teste",
                        "activated": True,
                        "capabilities": ["mobile_otp", "push"],
                        "last_seen": None,
                        "quarantined": False,
                    }
                ],
            }
        }

    def list_users(**kwargs):
        return []

    def find_user(username):
        return None

    def list_phones(user_id):
        return []

    def activation_changed(user_id, phone_id, baseline):
        return False

    duo.enroll_new = enroll_new
    duo.enroll_qr = enroll_qr
    duo.enrollment_status = enrollment_status
    duo.diagnose = diagnose
    duo.duo_snapshot = duo_snapshot
    duo.list_users = list_users
    duo.find_user = find_user
    duo.list_phones = list_phones
    duo.activation_changed = activation_changed

    duo.admin_config = admin_config
    duo.auth_config = auth_config
    duo.configured = configured
    duo.enroll_user = enroll_user
    duo.verify = verify
    duo.verify_detail = verify_detail
    duo.preauth = preauth
    duo.enroll_link = enroll_link
    return calls, original


def _restore_duo(original):
    for name, value in original.items():
        setattr(duo, name, value)


def main():
    db.init_db()
    conn = db.connect()
    try:
        auth.create_user(
            conn, "admin", "admin@example.local", "SenhaForte#2026",
            role="admin", must_change_password=False,
        )
        auth.create_user(
            conn, "viewer", "viewer@example.local", "OutraSenha#2026",
            role="viewer", must_change_password=False,
        )
        auth.create_user(
            conn, "admin2", "admin2@example.local", "SegredoForte#2026",
            role="admin", must_change_password=False,
        )
    finally:
        conn.close()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    print(f"servidor de teste em 127.0.0.1:{port}")

    anon = Client(port)
    status, headers, _ = anon.request("GET", "/")
    check(
        status == 303 and "Login/login.html" in headers.get("Location", ""),
        "GET / sem login redireciona para login",
    )
    status, headers, _ = anon.request("GET", "/api/status")
    check(status == 401 and headers.get("Content-Type", "").startswith("application/json"),
          "API sem login responde 401")
    status, headers, _ = anon.request("GET", "/Login/login.html")
    check(status == 200, "pagina de login e publica")
    status, _, _ = anon.request("GET", "/db.py")
    check(status == 404, "arquivo py nao e servido")
    status, headers, _ = anon.request("GET", "/duo")
    check(
        status == 303 and "next=%2Fduo" in headers.get("Location", ""),
        "pagina do Duo exige login",
    )

    # admin
    admin = Client(port)
    status, _, body = admin.request(
        "POST", "/api/auth/login",
        {"username": "admin", "password": "SenhaForte#2026"},
    )
    check(status == 200 and body.get("ok") is True, "login admin")
    check("ts_session" in admin.cookies and "ts_csrf" in admin.cookies, "cookies de sessao/CSRF")
    status, _, body = admin.request("GET", "/api/auth/session")
    check(
        status == 200 and body.get("authenticated") and body["user"]["role"] == "admin",
        "sessao admin reconhecida",
    )
    status, _, _ = admin.request("GET", "/duo")
    check(status == 200, "pagina dedicada do Duo abre com sessao")
    status, _, body = admin.request("POST", "/api/users", {
        "username": "operador", "email": "operador@example.local",
        "password": "TerceiraSenha#2026", "role": "operator",
    }, csrf=False)
    check(status == 403 and body.get("code") == "csrf", "POST sem CSRF bloqueado")
    status, _, body = admin.request("POST", "/api/users", {
        "username": "operador", "email": "operador@example.local",
        "password": "TerceiraSenha#2026", "role": "operator",
    }, csrf=True)
    check(status == 201 and body.get("user", {}).get("role") == "operator",
          "admin cria usuario com CSRF")
    status, _, body = admin.request("GET", "/api/status")
    check(status == 200 and "tor" in body, "admin le status")

    # contas admin: somente pelo painel do sistema (manage.py), nunca pelo web
    status, _, body = admin.request("GET", "/api/users")
    admin_id = next(u["id"] for u in body["users"] if u["username"] == "admin")
    admin2_id = next(u["id"] for u in body["users"] if u["username"] == "admin2")
    viewer_id = next(u["id"] for u in body["users"] if u["username"] == "viewer")
    status, _, body = admin.request("POST", "/api/users", {
        "username": "root2", "email": "root2@example.local",
        "password": "QuintaSenha#2026", "role": "admin",
    }, csrf=True)
    check(
        status == 403 and body.get("code") == "admin_system_only",
        "painel web nao cria conta admin",
    )
    status, _, body = admin.request(
        "PATCH", f"/api/users/{admin2_id}", {"is_active": False}, csrf=True
    )
    check(
        status == 403 and body.get("code") == "admin_system_only",
        "painel web nao desativa admin",
    )
    status, _, body = admin.request(
        "PATCH", f"/api/users/{viewer_id}", {"role": "admin"}, csrf=True
    )
    check(
        status == 403 and body.get("code") == "admin_system_only",
        "painel web nao promove ninguem a admin",
    )

    # três níveis de perfil e gestão de contas pelo painel
    status, _, body = admin.request("GET", "/api/roles")
    check(
        status == 200
        and [r["id"] for r in body["roles"]] == ["admin", "operator", "viewer"],
        "tres niveis de perfil listados",
    )
    check(
        status == 200 and body["roles"][0]["label"] == "Administrador principal",
        "rotulo do administrador principal",
    )
    status, _, body = admin.request("GET", "/api/users")
    operador_id = next(u["id"] for u in body["users"] if u["username"] == "operador")
    operador = next(u for u in body["users"] if u["username"] == "operador")
    check(
        operador.get("role_label") == "Administrador mediano",
        "usuario traz o rotulo do perfil",
    )
    status, _, body = admin.request(
        "PATCH", f"/api/users/{operador_id}", {"role": "viewer"}, csrf=True
    )
    check(
        status == 200
        and body["user"]["role"] == "viewer"
        and body["user"]["role_label"] == "Usuário",
        "admin rebaixa mediano para usuario",
    )
    status, _, body = admin.request(
        "PATCH", f"/api/users/{operador_id}", {"role": "operator"}, csrf=True
    )
    check(status == 200 and body["user"]["role"] == "operator",
          "admin promove usuario para mediano")
    status, _, body = admin.request(
        "PATCH",
        f"/api/users/{operador_id}",
        {"password": "NovaSenhaForte#2026", "must_change_password": True},
        csrf=True,
    )
    check(
        status == 200 and body["user"]["must_change_password"] is True,
        "admin redefine a senha de outro usuario",
    )
    status, _, body = admin.request(
        "POST", f"/api/users/{operador_id}/invite", csrf=True
    )
    check(status == 409, "convite do Duo exige o Duo ligado")

    status, _, body = admin.request("POST", "/api/users", {
        "username": "mediano", "email": "mediano@example.local",
        "password": "PerfilMedio#2026", "role": "operator",
        "must_change_password": False,
    }, csrf=True)
    check(status == 201, "admin cria administrador mediano")
    mediano = Client(port)
    status, _, body = mediano.request(
        "POST", "/api/auth/login",
        {"username": "mediano", "password": "PerfilMedio#2026"},
    )
    check(status == 200, "login do administrador mediano")
    status, _, body = mediano.request("GET", "/api/users")
    check(
        status == 403 and body.get("code") == "forbidden",
        "mediano nao gerencia usuarios",
    )

    # autocadastro pede e-mail e cria conta inativa
    novo = Client(port)
    status, _, body = novo.request("POST", "/api/auth/register", {
        "username": "candidato",
        "email": "candidato@example.local",
        "password": "CadastroForte#2026",
    })
    check(
        status == 201
        and body.get("user", {}).get("is_active") is True
        and body.get("next") == "login",
        "registro sem Duo ja nasce ativo",
    )
    status, _, _ = novo.request(
        "POST", "/api/auth/login",
        {"username": "candidato", "password": "CadastroForte#2026"},
    )
    check(status == 200, "conta criada sem Duo entra direto")
    # Conta inativa por decisão do admin (não é autocadastro pendente):
    # o login precisa dizer que a conta está inativa, não que ela não existe.
    conn = db.connect()
    try:
        pendente = auth.create_user(
            conn, "aprovacao", "aprovacao@example.local", "CadastroForte#2026",
            is_active=False,
        )
    finally:
        conn.close()
    status, _, body = novo.request(
        "POST", "/api/auth/login",
        {"username": "aprovacao", "password": "CadastroForte#2026"},
    )
    check(
        status == 403 and body.get("code") == "account_inactive",
        "conta inativa avisa que espera aprovacao",
    )
    status, _, body = admin.request("GET", "/api/users")
    candidato_id = next(
        (u["id"] for u in body.get("users", []) if u["username"] == "aprovacao"),
        None,
    )
    check(candidato_id is not None, "admin lista a conta pendente")
    status, _, _ = admin.request(
        "PATCH", f"/api/users/{candidato_id}", {"is_active": True}, csrf=True
    )
    check(status == 200, "admin aprova a conta")
    status, _, _ = novo.request(
        "POST", "/api/auth/login",
        {"username": "aprovacao", "password": "CadastroForte#2026"},
    )
    check(status == 200, "conta aprovada consegue entrar")

    # troca de senha obrigatória
    status, _, body = admin.request("POST", "/api/users", {
        "username": "novato", "email": "novato@example.local",
        "password": "SenhaInicial#2026", "role": "operator",
        "must_change_password": True,
    }, csrf=True)
    check(status == 201, "admin cria usuario com troca obrigatoria")
    novato = Client(port)
    status, _, _ = novato.request(
        "POST", "/api/auth/login",
        {"username": "novato", "password": "SenhaInicial#2026"},
    )
    check(status == 200, "login com senha inicial")
    status, _, body = novato.request("GET", "/api/status")
    check(
        status == 403 and body.get("code") == "must_change_password",
        "painel bloqueado ate trocar a senha",
    )
    status, _, _ = novato.request("POST", "/api/auth/password", {
        "current_password": "SenhaInicial#2026",
        "new_password": "SenhaNova#2026",
    }, csrf=True)
    check(status == 200, "troca de senha obrigatoria aceita")
    status, _, _ = novato.request("GET", "/api/status")
    check(status == 200, "painel liberado apos trocar a senha")

    # CSRF recriado se o cookie sumir
    del novato.cookies["ts_csrf"]
    status, _, body = novato.request("GET", "/api/auth/session")
    check(
        status == 200 and body.get("csrf_token") and "ts_csrf" in novato.cookies,
        "CSRF recriado quando o cookie some",
    )
    status, _, _ = novato.request("POST", "/api/auth/logout", csrf=True)
    check(status == 200, "logout apos recriar CSRF")

    # Duo desligado: recuperação responde 503
    status, _, body = Client(port).request(
        "POST", "/api/auth/recovery/start", {"username": "admin"}
    )
    check(status == 503 and body.get("code") == "duo_not_configured",
          "recuperacao indisponivel sem Duo")

    # viewer
    viewer = Client(port)
    status, _, _ = viewer.request(
        "POST", "/api/auth/login",
        {"username": "viewer", "password": "OutraSenha#2026"},
    )
    check(status == 200, "login viewer")
    status, _, body = viewer.request("POST", "/api/tor/start", csrf=True)
    check(status == 403 and body.get("code") == "forbidden",
          "viewer nao controla Tor")
    status, _, _ = viewer.request("POST", "/api/users", {
        "username": "x", "email": "x@example.local",
        "password": "QuartaSenha#2026", "role": "viewer",
    }, csrf=True)
    check(status == 403, "viewer nao gerencia usuarios")

    # logout
    status, _, _ = admin.request("POST", "/api/auth/logout", csrf=True)
    check(status == 200, "logout admin")
    status, _, _ = admin.request("GET", "/api/status")
    check(status == 401, "apos logout API volta a exigir login")

    # senha errada
    bad = Client(port)
    status, _, body = bad.request(
        "POST", "/api/auth/login",
        {"username": "viewer", "password": "errada"},
    )
    check(status == 401 and body.get("code") == "invalid_credentials",
          "senha errada rejeitada sem revelar detalhes")

    # ---------------- Duo obrigatório (com stubs, sem rede) ----------------
    os.environ["TOR_SUICA_REQUIRE_DUO"] = "1"
    calls, original = _install_duo_stubs()
    try:
        conn = db.connect()
        try:
            da = auth.create_user(
                conn, "duoadmin", "duoadmin@example.local", "SegredoForte#2026",
                role="admin", must_change_password=False,
            )
            auth.update_user(
                conn, da["id"], mfa_state="active", source="system"
            )
        finally:
            conn.close()

        duo_user = Client(port)
        status, _, body = duo_user.request("POST", "/api/auth/register", {
            "username": "duocandidato",
            "email": "duocandidato@example.local",
            "password": "DuoForte#2026",
        })
        check(
            status == 201 and body.get("next") == "duo_verify",
            "cadastro exige verificacao Duo",
        )
        check(
            body.get("user", {}).get("mfa_state") == "pending",
            "conta nova nasce com MFA pendente",
        )
        check(
            any(e["username"] == "duocandidato" for e in calls["qr"]),
            "cadastro gera QR code para a conta nova",
        )

        status, _, _ = duo_user.request(
            "POST", "/api/auth/register/verify",
            {"username": "duocandidato", "passcode": "000000"},
        )
        check(status == 401, "codigo Duo errado nao confirma cadastro")
        status, _, body = duo_user.request(
            "POST", "/api/auth/register/verify",
            {"username": "duocandidato", "passcode": "123456"},
        )
        check(
            status == 200 and body.get("mfa_state") == "active",
            "codigo Duo confirma a segunda etapa",
        )

        status, _, body = duo_user.request(
            "POST", "/api/auth/login",
            {"username": "duocandidato", "password": "DuoForte#2026"},
        )
        check(
            status == 202 and body.get("next") == "duo",
            "conta verificada entra e pede o Duo",
        )
        status, _, body = duo_user.request(
            "POST", "/api/auth/login/duo",
            {"challenge": body.get("challenge", ""), "passcode": "123456"},
        )
        check(status == 200, "conta do autocadastro ja entra depois do Duo")

        # Política antiga (aprovação manual): a conta continua inativa mesmo
        # depois de confirmar o Duo.
        os.environ["TOR_SUICA_APPROVAL"] = "1"
        try:
            status, _, body = Client(port).request("POST", "/api/auth/register", {
                "username": "manual",
                "email": "manual@example.local",
                "password": "CadastroForte#2026",
            })
            check(
                status == 201 and body.get("next") == "duo_verify",
                "aprovacao manual: cadastro pede o Duo",
            ) 
            status, _, body = Client(port).request(
                "POST", "/api/auth/register/verify",
                {"username": "manual", "passcode": "123456"},
            )
            check(
                status == 200
                and body.get("mfa_state") == "active"
                and body.get("is_active") is False,
                "aprovacao manual: Duo ok ainda espera o admin",
            )
            status, _, body = Client(port).request(
                "POST", "/api/auth/login",
                {"username": "manual", "password": "CadastroForte#2026"},
            )
            check(
                status == 403 and body.get("code") == "account_inactive",
                "aprovacao manual: login avisa que falta ativacao",
            )
        finally:
            os.environ.pop("TOR_SUICA_APPROVAL", None)

        # Desativada pelo admin (sem approval_pending): não volta sozinha.
        conn = db.connect()
        try:
            off = auth.create_user(
                conn, "desligada", "desligada@example.local", "Bloqueada#2026",
                is_active=False, mfa_state="active", source="system",
            )
        finally:
            conn.close()
        status, _, body = Client(port).request(
            "POST", "/api/auth/login",
            {"username": "desligada", "password": "Bloqueada#2026"},
        )
        check(
            status == 403 and body.get("code") == "account_inactive",
            "conta desativada pelo admin continua bloqueada",
        )

        # --no-duo: cadastro não convida nem marca o MFA como pendente.
        os.environ["TOR_SUICA_REQUIRE_DUO"] = "0"
        calls["enroll"].clear()
        security.RECOVERY_LIMITER.clear()
        try:
            status, _, body = Client(port).request("POST", "/api/auth/register", {
                "username": "semduo",
                "email": "semduo@example.local",
                "password": "CadastroForte#2026",
            })
            check(
                status == 201
                and body.get("user", {}).get("mfa_state") == "disabled"
                and body.get("user", {}).get("is_active") is True
                and not calls["enroll"],
                "--no-duo nao convida nem marca MFA pendente",
            )
        finally:
            os.environ["TOR_SUICA_REQUIRE_DUO"] = "1"

        duoadmin = Client(port)
        status, _, body = duoadmin.request(
            "POST", "/api/auth/login",
            {"username": "duoadmin", "password": "SegredoForte#2026"},
        )
        check(
            status == 202 and body.get("next") == "duo",
            "login pede o segundo fator",
        )
        challenge = body.get("challenge", "")
        status, _, _ = duoadmin.request(
            "POST", "/api/auth/login/duo",
            {"challenge": challenge, "passcode": "999999"},
        )
        check(status == 401, "segundo fator errado nao cria sessao")
        status, _, _ = duoadmin.request(
            "POST", "/api/auth/login/duo",
            {"challenge": challenge, "passcode": "123456"},
        )
        check(status == 200, "segundo fator correto cria sessao")
        status, _, body = duoadmin.request("GET", "/api/auth/session")
        check(
            status == 200 and body.get("authenticated") is True,
            "sessao pos-Duo e valida",
        )
        status, _, _ = duoadmin.request(
            "POST", "/api/auth/login/duo",
            {"challenge": challenge, "passcode": "123456"},
        )
        check(status == 401, "desafio Duo e de uso unico")

        # registro no Duo por QR code (sem e-mail)
        status, _, body = duoadmin.request("POST", "/api/duo/enroll", {}, csrf=True)
        check(
            status == 200
            and body.get("status") == "pending"
            and str(body.get("qr", "")).startswith("data:image/png;base64,"),
            "registro Duo devolve QR code em PNG",
        )
        check(body.get("mode") in ("enroll", "activation"), "modo do QR informado")
        status, _, body = duoadmin.request("GET", "/api/duo/status")
        check(
            (body.get("enrollment") or {}).get("status") == "active",
            "QR novo nao derruba o registro ativo",
        )
        check(
            isinstance(body.get("warnings"), list)
            and body.get("mfa_state") == "active",
            "status do Duo traz diagnostico e MFA",
        )
        status, _, body = duoadmin.request("POST", "/api/duo/poll", {}, csrf=True)
        check(
            status == 200 and body.get("state") in ("waiting", "expired", "scanned"),
            "consulta do QR responde estado",
        )
        status, _, body = duoadmin.request("POST", "/api/duo/sync", {}, csrf=True)
        check(
            status == 200 and "duo_users" in body,
            "sincronizacao com o banco do Duo",
        )
        ver_duo = Client(port)
        status, _, _ = ver_duo.request(
            "POST", "/api/auth/login",
            {"username": "viewer", "password": "OutraSenha#2026"},
        )
        check(status == 200, "usuario comum entra para testar permissao")
        status, _, _ = ver_duo.request("POST", "/api/duo/sync", {}, csrf=True)
        check(status == 403, "sincronizacao do Duo exige users.manage")

        status, _, body = duoadmin.request("GET", "/api/users")
        alvo = next(u["id"] for u in body["users"] if u["username"] == "viewer")
        status, _, body = duoadmin.request(
            "POST", f"/api/users/{alvo}/invite", csrf=True
        )
        check(
            status == 200
            and str(body.get("qr", "")).startswith("data:image/png;base64,"),
            "admin gera QR do Duo para outra conta",
        )


        status, _, body = duoadmin.request("GET", "/api/users")
        duo_user_id = next(
            u["id"] for u in body["users"] if u["username"] == "duocandidato"
        )
        status, _, _ = duoadmin.request(
            "PATCH", f"/api/users/{duo_user_id}", {"is_active": True}, csrf=True
        )
        check(status == 200, "admin aprova conta com MFA ativo")

        final = Client(port)
        status, _, body = final.request(
            "POST", "/api/auth/login",
            {"username": "duocandidato", "password": "DuoForte#2026"},
        )
        check(
            status == 202 and body.get("challenge"),
            "usuario aprovado tambem faz 2FA",
        )
        status, _, _ = final.request(
            "POST", "/api/auth/login/duo",
            {"challenge": body.get("challenge", ""), "passcode": "123456"},
        )
        check(status == 200, "usuario entra apos senha + Duo")
        status, _, body = final.request("GET", "/api/status")
        check(
            status == 200 and "tor" in body,
            "painel liberado com MFA ativo",
        )

        # Conta pendente: sem Duo registrado recebe o link; com Duo registrado
        # confirma o código e o login já ativa o segundo fator.
        conn = db.connect()
        try:
            auth.create_user(
                conn, "pendente", "pendente@example.local", "SegredoForte#2026"
            )
        finally:
            conn.close()

        pendente = Client(port)
        status, _, body = pendente.request(
            "POST", "/api/auth/login",
            {"username": "pendente", "password": "SegredoForte#2026"},
        )
        check(
            status == 200
            and body.get("user", {}).get("mfa_state") == "pending"
            and not body.get("challenge"),
            "conta pendente sem Duo entra em sessao restrita",
        )
        check(
            "ts_session" in pendente.cookies,
            "conta pendente recebe sessao para abrir /duo",
        )

        calls["enrolled"].add("pendente")
        status, _, body = pendente.request(
            "POST", "/api/auth/login",
            {"username": "pendente", "password": "SegredoForte#2026"},
        )
        check(
            status == 202 and body.get("next") == "duo",
            "conta pendente com Duo registrado pede o codigo",
        )
        status, _, _ = pendente.request(
            "POST", "/api/auth/login/duo",
            {"challenge": body.get("challenge", ""), "passcode": "123456"},
        )
        check(status == 200, "codigo do Duo ativa a conta pendente")
        status, _, body = pendente.request("GET", "/api/auth/session")
        check(
            status == 200
            and body.get("authenticated") is True
            and body.get("mfa_state") == "active",
            "login com Duo marca a conta como verificada",
        )

        # Autocadastro que não confirmou o Duo ainda: a senha certa leva para a
        # tela do Duo (link/código), não para "usuário ou senha inválidos".
        conn = db.connect()
        try:
            auth.create_user(
                conn, "incompleta", "incompleta@example.local",
                "CadastroForte#2026", is_active=False, approval_pending=True,
                mfa_state="pending",
            )
        finally:
            conn.close()
        incompleta = Client(port)
        status, _, body = incompleta.request(
            "POST", "/api/auth/login",
            {"username": "incompleta", "password": "CadastroForte#2026"},
        )
        check(
            status == 200
            and body.get("user", {}).get("mfa_state") == "pending",
            "senha certa de conta nao verificada leva ao registro Duo",
        )
        calls["enrolled"].add("incompleta")
        status, _, body = incompleta.request(
            "POST", "/api/auth/login",
            {"username": "incompleta", "password": "CadastroForte#2026"},
        )
        check(
            status == 202 and body.get("next") == "duo",
            "conta nao verificada com Duo registrado pede o codigo",
        )
        status, _, _ = incompleta.request(
            "POST", "/api/auth/login/duo",
            {"challenge": body.get("challenge", ""), "passcode": "123456"},
        )
        check(status == 200, "confirmar o Duo ativa a conta incompleta")
        conn = db.connect()
        try:
            row = auth.get_user_by_username(conn, "incompleta")
            ativa = bool(row["is_active"]) and not row["approval_pending"]
        finally:
            conn.close()
        check(ativa, "conta incompleta fica ativa depois do Duo")

        # Bootstrap: o primeiro admin (manage.py) ainda sem usuário no Duo
        # precisa entrar para enviar o convite pelo card.
        conn = db.connect()
        try:
            auth.create_user(
                conn, "pendadmin", "pendadmin@example.local",
                "SegredoForte#2026", role="admin", source="system",
            )
        finally:
            conn.close()
        calls["no_duo"].add("pendadmin")
        pend_admin = Client(port)
        status, _, body = pend_admin.request(
            "POST", "/api/auth/login",
            {"username": "pendadmin", "password": "SegredoForte#2026"},
        )
        check(
            status == 200 and body.get("ok"),
            "admin sem Duo entra em sessao restrita (bootstrap)",
        )
        status, _, body = pend_admin.request("GET", "/api/status")
        check(
            status == 403 and body.get("code") == "mfa_required",
            "admin sem Duo so acessa o card Duo",
        )
        status, _, _ = pend_admin.request("GET", "/api/duo/status")
        check(status == 200, "admin sem Duo consegue abrir o card do Duo")
    finally:
        _restore_duo(original)
        os.environ["TOR_SUICA_REQUIRE_DUO"] = "0"

    httpd.shutdown()
    httpd.server_close()
    print(f"\n{PASS} ok, {FAIL} falha(s)")
    print(f"artefatos em {BASE}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
