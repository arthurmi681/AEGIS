#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Painel web do tor-suica.
#
# Servidor HTTP minimo (stdlib + argon2/cryptography) que escuta em
# 127.0.0.1:8080. TODO acesso ao painel exige login (cookie de sessao
# HttpOnly + SameSite=Strict). As acoes sao autorizadas por permissao de
# perfil (admin/operator/viewer) e registradas em audit_log.
#
# Endpoints publicos:
#   GET  /Login/login.html      pagina de login
#   GET  /api/health            healthcheck
#   GET  /api/auth/session      diz se ha sessao
#   POST /api/auth/login
#   POST /api/auth/recovery/*   recuperacao via Cisco Duo (quando configurado)
#
# Endpoints autenticados:
#   GET  /api/status
#   POST /api/tor/start|stop, /api/dns/on|off, /api/mac/*,
#        /api/bridge/*, /api/lan/*
#   POST /api/desfazer
#   POST /api/auth/logout, /api/auth/password
#   GET|POST /api/users, PATCH|DELETE /api/users/<id>
#   GET /api/audit
#   GET|POST /api/backup
#   GET /api/duo/status, POST /api/duo/enroll|verify
#
# Regras: segundo fator (Cisco Duo) obrigatorio no cadastro e no login; contas
# admin so podem ser criadas/alteradas pelo painel do sistema (manage.py).
#
# Config lida/gravada em painel-web/tor-suica.conf (dentro da pasta do
# projeto). Segredos ficam em painel-web/panel.env (0600).

import json
import mimetypes
import os
import subprocess
import sys
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import auth
import db
import duo
import panelenv
import security

HOST = "127.0.0.1"
PORT = int(os.environ.get("TOR_SUICA_PORT", "8080"))

PANEL_DIR = Path(__file__).resolve().parent
PROJECT_DIR = str(PANEL_DIR.parent)
# Config do Tor/LAN e o panel.env ficam dentro da pasta do projeto.
CONF_DIR = str(PANEL_DIR)
CONF = os.path.join(CONF_DIR, "tor-suica.conf")
DFAZER = os.path.join(PROJECT_DIR, "desfazer.sh")
MAC_SPOOF = "/usr/local/bin/mac-spoof.sh"

SESSION_COOKIE = "ts_session"
CSRF_COOKIE = "ts_csrf"
SESSION_MAX_AGE = int(os.environ.get("TOR_SUICA_SESSION_TTL", str(8 * 3600)))
MAX_BODY = 64 * 1024

PUBLIC_API = {
    ("GET", "/api/health"),
    ("GET", "/api/auth/session"),
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/login/duo"),
    ("POST", "/api/auth/register"),
    ("POST", "/api/auth/register/verify"),
    ("POST", "/api/auth/register/resend"),
    ("POST", "/api/auth/recovery/start"),
    ("POST", "/api/auth/recovery/verify"),
    ("POST", "/api/auth/recovery/complete"),
}

# Contas com MFA pendente só podem falar com o necessário para registrar o Duo.
MFA_ALLOWED_KEYS = {
    ("GET", "/api/auth/session"),
    ("POST", "/api/auth/logout"),
    ("POST", "/api/auth/password"),
    ("GET", "/api/duo/status"),
    ("POST", "/api/duo/enroll"),
    ("POST", "/api/duo/poll"),
    ("POST", "/api/duo/verify"),
}

API_PERMISSIONS = {
    "/api/status": "panel.view",
    "/api/tor/start": "tor.control",
    "/api/tor/stop": "tor.control",
    "/api/dns/on": "dns.control",
    "/api/dns/off": "dns.control",
    "/api/mac/on": "mac.control",
    "/api/mac/off": "mac.control",
    "/api/mac/periodic": "mac.control",
    "/api/bridge/on": "bridge.control",
    "/api/bridge/off": "bridge.control",
    "/api/bridge/set": "bridge.control",
    "/api/lan/on": "lan.control",
    "/api/lan/off": "lan.control",
    "/api/desfazer": "firewall.control",
    "/api/users": "users.manage",
    "/api/backup": "backup.manage",
    "/api/audit": "audit.view",
    "/api/duo/sync": "users.manage",
}

ALLOWED_STATIC_SUFFIXES = {
    ".html", ".css", ".js", ".png", ".webp", ".jpg", ".jpeg", ".gif",
    ".svg", ".ico", ".ttf", ".woff", ".woff2", ".map",
}

CSP = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


def run(cmd, timeout=30):
    """Executa comando; retorna (retcode, stdout, stderr)."""
    try:
        p = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", "comando nao encontrado"


def is_active(unit):
    rc, _, _ = run(f"systemctl is-active {unit}")
    return rc == 0


def is_enabled(unit):
    rc, _, _ = run(f"systemctl is-enabled {unit}")
    return rc == 0


def load_conf():
    data = {
        "LAN_ISOLATE": "0",
        "EXIT_COUNTRY": "{ch}",
        "USE_BRIDGES": "0",
        "BRIDGES": "",
    }
    if not os.path.isfile(CONF):
        return data
    with open(CONF, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip()
    return data


def save_conf(updates):
    os.makedirs(CONF_DIR, exist_ok=True)
    data = load_conf()
    data.update(updates)
    lines = [
        "# Configuracao do tor-suica (editavel pelo painel web em /api/*)",
        "# Isolamento de LAN: 0 = permite LAN direta; 1 = bloqueia LAN no nftables",
        f"LAN_ISOLATE={data['LAN_ISOLATE']}",
        "# Pais do exit do Tor (codigo de 2 letras entre chaves, ex. {ch}, {us}, {de})",
        f"EXIT_COUNTRY={data['EXIT_COUNTRY']}",
        "# Bridges obfs4 para ocultar uso do Tor (uma por linha, ou vazio para desligar)",
        f"USE_BRIDGES={data['USE_BRIDGES']}",
        f"BRIDGES={data['BRIDGES']}",
    ]
    with open(CONF, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def default_iface():
    rc, out, _ = run("ip -4 route show default | awk '{print $5; exit}'")
    return out.strip() or None


class Handler(BaseHTTPRequestHandler):
    server_version = "aegis-panel"
    sys_version = ""

    # ------------------------------------------------------------------ HTTP

    def log_message(self, fmt, *args):
        pass

    def _base_headers(self, extra=None):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)

    def _send_json(self, code, obj, extra_headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._base_headers()
        for key, value in extra_headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, code, message, error_code=None, extra=None):
        payload = {"error": message, "code": error_code or "error"}
        if extra:
            payload.update(extra)
        self._send_json(code, payload)

    def _redirect(self, location):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self._base_headers()
        self.end_headers()

    def _serve_file(self, rel_path):
        full = (PANEL_DIR / rel_path.lstrip("/")).resolve()
        try:
            full.relative_to(PANEL_DIR)
        except ValueError:
            return self._send_error_json(404, "nao encontrado")
        if full.suffix.lower() not in ALLOWED_STATIC_SUFFIXES:
            return self._send_error_json(404, "nao encontrado")
        if not full.is_file():
            return self._send_error_json(404, "nao encontrado")
        ctype = mimetypes.guess_type(full.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        data = full.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self._base_headers()
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length < 0 or length > MAX_BODY:
            self.close_connection = True
            raise ValueError("corpo grande demais")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype and ctype != "application/json":
            raise ValueError("Content-Type deve ser application/json")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("JSON invalido") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON deve ser um objeto")
        return data

    # ------------------------------------------------------------- cookies

    def _cookie(self, name):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None
        morsel = jar.get(name)
        return morsel.value if morsel else None

    def _is_secure(self):
        if os.environ.get("TOR_SUICA_COOKIE_SECURE") in {"1", "true", "yes"}:
            return True
        return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _cookie_header(self, name, value, max_age, *, http_only=True):
        parts = [
            f"{name}={value}",
            "Path=/",
            f"Max-Age={max_age}",
            "SameSite=Strict",
        ]
        if http_only:
            parts.append("HttpOnly")
        if self._is_secure():
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def _clear_cookie(self, name):
        return ("Set-Cookie", f"{name}=; Path=/; Max-Age=0; SameSite=Strict")

    # ----------------------------------------------------------- identidade

    def _client_ip(self):
        return self.client_address[0] if self.client_address else "desconhecido"

    def _user_agent(self):
        return (self.headers.get("User-Agent") or "")[:300]

    def _load_session(self, conn):
        token = self._cookie(SESSION_COOKIE)
        if not token:
            return None
        return auth.validate_session(
            conn, token, ip=self._client_ip(), user_agent=self._user_agent()
        )

    def _same_origin(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urlparse(origin)
        host = self.headers.get("Host", "")
        return parsed.netloc == host and parsed.scheme in ("http", "https")

    def _check_csrf(self, session):
        if self.command in ("GET", "HEAD", "OPTIONS"):
            return True
        header = self.headers.get("X-CSRF-Token") or ""
        cookie = self._cookie(CSRF_COOKIE) or ""
        if (
            not header
            or not cookie
            or not security.constant_time_equals(header, cookie)
            or not security.constant_time_equals(
                security.token_hash(header), session["csrf_hash"]
            )
        ):
            self._send_error_json(403, "token CSRF invalido", "csrf")
            return False
        return True

    def _require_perm(self, session, permission):
        if permission not in session["permissions"]:
            self._send_error_json(
                403,
                f"seu perfil ({session['user']['role']}) nao tem a permissao {permission}",
                "forbidden",
            )
            return False
        return True

    # -------------------------------------------------------------- roteador

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def do_PATCH(self):
        self._route()

    def do_DELETE(self):
        self._route()

    def do_PUT(self):
        self._route()

    def _route(self):
        path = urlparse(self.path).path
        if not self._same_origin():
            return self._send_error_json(403, "origem nao permitida", "origin")
        try:
            conn = db.connect()
        except Exception as exc:
            return self._send_error_json(500, f"banco indisponivel: {exc}", "db")
        try:
            session = self._load_session(conn)
            if path.startswith("/api/"):
                self._handle_api(conn, session, path)
            else:
                self._handle_static(session, path)
        except Exception as exc:  # nunca derruba o processo por erro de request
            self._send_error_json(500, f"erro interno: {exc}", "internal")
        finally:
            conn.close()

    # ----------------------------------------------------------------- API

    def _handle_api(self, conn, session, path):
        key = (self.command, path)

        if key == ("GET", "/api/health"):
            return self._send_json(200, {"ok": True})

        if key == ("GET", "/api/auth/session"):
            return self._api_session(conn, session)

        if key == ("POST", "/api/auth/login"):
            return self._api_login(conn)

        if key == ("POST", "/api/auth/login/duo"):
            return self._api_login_duo(conn)

        if key == ("POST", "/api/auth/register"):
            return self._api_register(conn)

        if key == ("POST", "/api/auth/register/verify"):
            return self._api_register_verify(conn)

        if key == ("POST", "/api/auth/register/resend"):
            return self._api_register_resend(conn)

        if key == ("POST", "/api/auth/recovery/start"):
            return self._api_recovery_start(conn)

        if key == ("POST", "/api/auth/recovery/verify"):
            return self._api_recovery_verify(conn)

        if key == ("POST", "/api/auth/recovery/complete"):
            return self._api_recovery_complete(conn)

        if session is None:
            return self._send_error_json(401, "faca login para continuar", "unauthenticated")

        if not self._check_csrf(session):
            return

        user = session["user"]

        if (
            auth.mfa_enforced()
            and user["mfa_state"] == "pending"
            and key not in MFA_ALLOWED_KEYS
        ):
            return self._send_error_json(
                403,
                "Ative a verificacao em duas etapas (Cisco Duo) para usar o painel.",
                "mfa_required",
            )

        if user["must_change_password"]:
            allowed_when_pending = {
                ("POST", "/api/auth/logout"),
                ("POST", "/api/auth/password"),
                ("GET", "/api/duo/status"),
                ("POST", "/api/duo/enroll"),
                ("POST", "/api/duo/poll"),
                ("POST", "/api/duo/verify"),
            }
            if key not in allowed_when_pending:
                return self._send_error_json(
                    403,
                    "troque a senha antes de usar o painel",
                    "must_change_password",
                )

        # Rotas autenticadas básicas
        if key == ("POST", "/api/auth/logout"):
            auth.revoke_session(conn, self._cookie(SESSION_COOKIE) or "")
            auth.record_audit(
                conn, "auth.logout", actor=user, ip=self._client_ip(),
                user_agent=self._user_agent(),
            )
            return self._send_json(
                200, {"ok": True},
                [self._clear_cookie(SESSION_COOKIE), self._clear_cookie(CSRF_COOKIE)],
            )

        if key == ("POST", "/api/auth/password"):
            return self._api_change_password(conn, session)

        if key == ("GET", "/api/duo/status"):
            return self._api_duo_status(conn, user)

        if key == ("POST", "/api/duo/enroll"):
            return self._api_duo_enroll(conn, user)

        if key == ("POST", "/api/duo/poll"):
            return self._api_duo_poll(conn, user)

        if key == ("POST", "/api/duo/verify"):
            return self._api_duo_verify(conn, user)

        # Autorização por permissão
        permission = API_PERMISSIONS.get(path)
        if permission is None and path.startswith("/api/users/"):
            permission = "users.manage"
        if permission and not self._require_perm(session, permission):
            return

        if key == ("POST", "/api/duo/sync"):
            return self._api_duo_sync(conn, user)

        # Usuários: /api/users e /api/users/<id>
        if path == "/api/users" and self.command == "GET":
            return self._send_json(200, {"users": auth.list_users(conn)})

        if path == "/api/users" and self.command == "POST":
            return self._api_user_create(conn, session)

        if (
            path.startswith("/api/users/")
            and path.endswith("/invite")
            and self.command == "POST"
        ):
            parts = path.strip("/").split("/")
            try:
                target_id = int(parts[2])
            except (IndexError, ValueError):
                return self._send_error_json(404, "usuario nao encontrado")
            return self._api_user_invite(conn, session, target_id)

        if path.startswith("/api/users/"):
            try:
                target_id = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._send_error_json(404, "usuario nao encontrado")
            if self.command in ("PATCH", "DELETE"):
                return self._api_user_update(conn, session, target_id)

        if path == "/api/roles" and self.command == "GET":
            return self._send_json(200, {"roles": auth.roles_info(conn)})

        if path == "/api/audit" and self.command == "GET":
            query = parse_qs(urlparse(self.path).query)
            try:
                limit = int((query.get("limit") or ["100"])[0])
            except ValueError:
                limit = 100
            return self._send_json(200, {"events": auth.list_audit(conn, limit)})

        if path == "/api/backup" and self.command == "GET":
            return self._send_json(200, {"backups": db.list_backups()})

        if path == "/api/backup" and self.command == "POST":
            return self._api_backup(conn, user)

        # Ações do painel (mantém o contrato antigo)
        if path == "/api/status" and self.command == "GET":
            return self.status()

        if path == "/api/tor/start" and self.command == "POST":
            return self.toggle_service(conn, user, "tor", True)

        if path == "/api/tor/stop" and self.command == "POST":
            return self.toggle_service(conn, user, "tor", False)

        if path == "/api/dns/on" and self.command == "POST":
            return self.toggle_service(conn, user, "dnsmasq", True)

        if path == "/api/dns/off" and self.command == "POST":
            return self.toggle_service(conn, user, "dnsmasq", False)

        if path == "/api/mac/on" and self.command == "POST":
            return self.mac(conn, user, "on")

        if path == "/api/mac/off" and self.command == "POST":
            return self.mac(conn, user, "off")

        if path == "/api/mac/periodic" and self.command == "POST":
            return self.mac_periodic(conn, user)

        if path == "/api/bridge/on" and self.command == "POST":
            return self.bridge(conn, user, "on")

        if path == "/api/bridge/off" and self.command == "POST":
            return self.bridge(conn, user, "off")

        if path == "/api/bridge/set" and self.command == "POST":
            return self.bridge_set(conn, user)

        if path == "/api/lan/on" and self.command == "POST":
            return self.lan(conn, user, "1")

        if path == "/api/lan/off" and self.command == "POST":
            return self.lan(conn, user, "0")

        if path == "/api/desfazer" and self.command == "POST":
            return self.desfazer(conn, user)

        return self._send_error_json(404, "nao encontrado")

    # -------------------------------------------------------------- login

    def _api_login(self, conn):
        ip = self._client_ip()
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")

        username = str(data.get("username", ""))[:64]
        password = data.get("password", "")
        if not isinstance(password, str) or not password:
            return self._send_error_json(400, "informe usuario e senha", "bad_request")

        limiter_key = f"{ip}|{username.lower()}"
        allowed = (
            security.LOGIN_LIMITER.allow(limiter_key, limit=10, window_seconds=300)
            and security.LOGIN_LIMITER.allow(f"ip|{ip}", limit=40, window_seconds=300)
        )
        if not allowed:
            return self._send_error_json(
                429, "muitas tentativas; aguarde alguns minutos", "rate_limited"
            )

        try:
            user, session, challenge = auth.authenticate_password(
                conn, username, password, ip=ip, user_agent=self._user_agent()
            )
        except auth.AuthError as exc:
            return self._send_error_json(
                exc.status, exc.message, exc.code, exc.data
            )

        security.LOGIN_LIMITER.reset(limiter_key)
        if challenge is not None:
            return self._send_json(
                202,
                {
                    "ok": True,
                    "next": "duo",
                    "challenge": challenge["token"],
                    "expires_in": challenge["expires_in"],
                    "user": {
                        "username": user["username"],
                        "email": user["email"],
                        "mfa_state": user["mfa_state"],
                    },
                    "message": "Passo 2: informe o codigo do Duo ou aprove o push.",
                },
            )
        return self._send_json(
            200,
            {"ok": True, "user": user, "csrf_token": session["csrf"]},
            [
                self._cookie_header(
                    SESSION_COOKIE, session["token"], session["max_age"], http_only=True
                ),
                self._cookie_header(
                    CSRF_COOKIE, session["csrf"], session["max_age"], http_only=False
                ),
            ],
        )

    def _api_login_duo(self, conn):
        ip = self._client_ip()
        if not security.LOGIN_LIMITER.allow(
            f"duo|{ip}", limit=15, window_seconds=300
        ):
            return self._send_error_json(
                429, "muitas tentativas de Duo; aguarde alguns minutos", "rate_limited"
            )
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")

        try:
            user, session = auth.complete_login_challenge(
                conn,
                str(data.get("challenge", "")),
                passcode=str(data.get("passcode", "")),
                push=bool(data.get("push")),
                ip=ip,
                user_agent=self._user_agent(),
            )
        except auth.AuthError as exc:
            return self._send_error_json(exc.status, exc.message, exc.code)

        security.LOGIN_LIMITER.reset(f"duo|{ip}")
        return self._send_json(
            200,
            {"ok": True, "user": user, "csrf_token": session["csrf"]},
            [
                self._cookie_header(
                    SESSION_COOKIE, session["token"], session["max_age"], http_only=True
                ),
                self._cookie_header(
                    CSRF_COOKIE, session["csrf"], session["max_age"], http_only=False
                ),
            ],
        )

    def _api_register(self, conn):
        ip = self._client_ip()
        if not security.RECOVERY_LIMITER.allow(
            f"register|{ip}", limit=3, window_seconds=3600
        ):
            return self._send_error_json(
                429, "muitos cadastros deste IP; tente mais tarde", "rate_limited"
            )
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        try:
            user = auth.register_user(
                conn,
                str(data.get("username", "")),
                str(data.get("email", "")),
                str(data.get("password", "")),
                ip=ip,
                user_agent=self._user_agent(),
            )
        except auth.AuthError as exc:
            return self._send_error_json(exc.status, exc.message, exc.code)
        except security.PolicyError as exc:
            return self._send_error_json(400, str(exc), "policy")
        return self._send_json(
            201,
            {
                "ok": True,
                "next": (
                    "duo_verify"
                    if user["mfa_state"] == "pending"
                    else ("login" if user["is_active"] else "approval")
                ),
                "user": {
                    "username": user["username"],
                    "email": user["email"],
                    "is_active": user["is_active"],
                    "approval_pending": user["approval_pending"],
                    "mfa_state": user["mfa_state"],
                },
                "warning": user.get("duo_warning"),
                "qr": user.get("duo_qr"),
                "qr_expires_in": user.get("duo_qr_expires_in"),
                "qr_mode": user.get("duo_qr_mode"),
                "message": (
                    (
                        "Conta criada. Escaneie o QR code com o Duo Mobile e "
                        "informe o codigo de 6 digitos."
                        if user.get("duo_qr")
                        else "Conta criada, mas o QR code do Duo nao foi "
                        "gerado. Peca ao administrador para conferir a "
                        "integracao e tente novamente."
                    )
                    if user["mfa_state"] == "pending"
                    else (
                        "Conta criada. Faca login com usuario e senha."
                        if user["is_active"]
                        else "Conta criada. Aguarde a aprovacao de um administrador."
                    )
                ),
            },
        )

    def _api_register_verify(self, conn):
        ip = self._client_ip()
        if not security.RECOVERY_LIMITER.allow(
            f"regverify|{ip}", limit=15, window_seconds=600
        ):
            return self._send_error_json(
                429, "muitas tentativas; aguarde alguns minutos", "rate_limited"
            )
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        try:
            user = auth.verify_registration_duo(
                conn,
                str(data.get("username", ""))[:64],
                passcode=str(data.get("passcode", "")),
                push=bool(data.get("push")),
                ip=ip,
                user_agent=self._user_agent(),
            )
        except auth.AuthError as exc:
            return self._send_error_json(exc.status, exc.message, exc.code)
        return self._send_json(
            200,
            {
                "ok": True,
                "mfa_state": user["mfa_state"],
                "is_active": user["is_active"],
                "approval_pending": user["approval_pending"],
                "message": (
                    "Duo confirmado. Sua conta esta liberada; entre com "
                    "usuario e senha."
                    if user["is_active"]
                    else "Duo confirmado. Agora aguarde a aprovacao de um "
                    "administrador."
                ),
            },
        )

    def _api_register_resend(self, conn):
        ip = self._client_ip()
        if not security.RECOVERY_LIMITER.allow(
            f"regresend|{ip}", limit=5, window_seconds=3600
        ):
            return self._send_error_json(
                429, "muitos reenvios; tente mais tarde", "rate_limited"
            )
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        info = auth.resend_registration_invite(
            conn, str(data.get("username", ""))[:64], ip=ip
        )
        return self._send_json(
            202,
            {
                "ok": True,
                "qr": info.get("qr") if info else None,
                "qr_expires_in": info.get("expires_in") if info else None,
                "message": (
                    "Novo QR code gerado. Escaneie com o Duo Mobile."
                    if info and info.get("qr")
                    else "Se a conta existir e ainda estiver pendente, um novo "
                    "QR code pode ser gerado no painel do Duo."
                ),
            },
        )

    def _api_session(self, conn, session):
        if not session:
            return self._send_json(
                200,
                {"authenticated": False, "needs_setup": auth.needs_setup(conn)},
            )
        raw_csrf = self._cookie(CSRF_COOKIE) or ""
        csrf_ok = bool(raw_csrf) and security.constant_time_equals(
            security.token_hash(raw_csrf), session["csrf_hash"]
        )
        headers = []
        if not csrf_ok:
            # Recupera o CSRF (cookie apagado, outra aba, navegador antigo).
            raw_csrf = security.new_token(32)
            conn.execute(
                "UPDATE sessions SET csrf_hash = ? WHERE id = ?",
                (security.token_hash(raw_csrf), session["session_id"]),
            )
            headers.append(
                self._cookie_header(
                    CSRF_COOKIE, raw_csrf, SESSION_MAX_AGE, http_only=False
                )
            )
        return self._send_json(
            200,
            {
                "authenticated": True,
                "user": session["user"],
                "permissions": sorted(session["permissions"]),
                "csrf_token": raw_csrf,
                "expires_at": session["expires_at"],
                "mfa_required": auth.mfa_enforced(),
                "mfa_state": session["user"]["mfa_state"],
                "needs_setup": False,
            },
            headers,
        )

    def _api_change_password(self, conn, session):
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        try:
            auth.change_own_password(
                conn,
                session["user"],
                str(data.get("current_password", "")),
                str(data.get("new_password", "")),
                keep_token_hash=session["token_hash"],
                ip=self._client_ip(),
                user_agent=self._user_agent(),
            )
        except (auth.AuthError, security.PolicyError) as exc:
            code = getattr(exc, "code", "policy")
            status = getattr(exc, "status", 400)
            return self._send_error_json(status, str(exc), code)
        return self._send_json(200, {"ok": True})

    # ------------------------------------------------------------- usuários

    def _api_user_create(self, conn, session):
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        try:
            user = auth.create_user(
                conn,
                str(data.get("username", "")),
                str(data.get("email", "")),
                str(data.get("password", "")),
                role=str(data.get("role", "viewer")),
                must_change_password=bool(data.get("must_change_password", True)),
                source="web",
                actor=session["user"],
                ip=self._client_ip(),
                user_agent=self._user_agent(),
            )
        except auth.AuthError as exc:
            return self._send_error_json(exc.status, exc.message, exc.code)
        except security.PolicyError as exc:
            return self._send_error_json(400, str(exc), "policy")
        return self._send_json(
            201,
            {
                "ok": True,
                "user": user,
                "message": (
                    "Conta criada. A pessoa deve entrar com a senha; a página "
                    "/duo gera o QR code do Duo Mobile."
                ),
            },
        )

    def _api_user_update(self, conn, session, target_id):
        if self.command == "DELETE":
            if target_id == session["user"]["id"]:
                return self._send_error_json(
                    400, "nao e possivel desativar a propria conta", "policy"
                )
            try:
                user = auth.update_user(
                    conn, target_id, is_active=False, source="web",
                    actor=session["user"],
                    ip=self._client_ip(), user_agent=self._user_agent(),
                )
            except auth.AuthError as exc:
                return self._send_error_json(exc.status, exc.message, exc.code)
            except security.PolicyError as exc:
                return self._send_error_json(400, str(exc), "policy")
            return self._send_json(200, {"ok": True, "user": user})

        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        if "is_active" in data and not data["is_active"] and target_id == session["user"]["id"]:
            return self._send_error_json(
                400, "nao e possivel desativar a propria conta", "policy"
            )
        password = data.get("password")
        try:
            user = auth.update_user(
                conn,
                target_id,
                role=data.get("role") if "role" in data else None,
                is_active=bool(data["is_active"]) if "is_active" in data else None,
                password=str(password) if password else None,
                must_change_password=(
                    bool(data["must_change_password"])
                    if "must_change_password" in data
                    else None
                ),
                source="web",
                actor=session["user"],
                ip=self._client_ip(),
                user_agent=self._user_agent(),
            )
        except auth.AuthError as exc:
            return self._send_error_json(exc.status, exc.message, exc.code)
        except security.PolicyError as exc:
            return self._send_error_json(400, str(exc), "policy")
        return self._send_json(200, {"ok": True, "user": user})

    def _api_user_invite(self, conn, session, target_id):
        """Gera o QR code do Duo para outra conta (ajuda do administrador)."""
        row = auth.get_user_by_id(conn, target_id)
        if not row:
            return self._send_error_json(404, "usuario nao encontrado", "not_found")
        if not auth.duo_required():
            return self._send_error_json(
                409, "o segundo fator esta desligado neste servidor", "duo"
            )
        target = auth._row_to_user(row)
        try:
            info = auth.start_duo_qr(
                conn, row, actor=session["user"], ip=self._client_ip()
            )
        except duo.DuoNotConfigured as exc:
            return self._send_error_json(503, str(exc), "duo_not_configured")
        except duo.DuoError as exc:
            err = auth._duo_auth_error(exc)
            return self._send_error_json(err.status, err.message, err.code)
        auth.record_audit(
            conn, "duo.qr", actor=session["user"], target=target["username"],
            detail="QR gerado pelo administrador",
            ip=self._client_ip(), user_agent=self._user_agent(),
        )
        return self._send_json(
            200,
            {
                "ok": True,
                "qr": info.get("qr"),
                "mode": info.get("mode"),
                "expires_in": info.get("expires_in"),
                "message": (
                    f"QR code de {target['username']} gerado. Mostre a tela "
                    "para a pessoa escanear com o Duo Mobile."
                ),
            },
        )

    # ---------------------------------------------------------------- backup

    def _api_backup(self, conn, user):
        try:
            out = db.create_backup()
        except Exception as exc:
            auth.record_audit(
                conn, "backup.create", actor=user, detail=str(exc)[:300],
                ip=self._client_ip(), user_agent=self._user_agent(), success=False,
            )
            return self._send_error_json(500, f"falha no backup: {exc}", "backup")
        auth.record_audit(
            conn, "backup.create", actor=user, target=out.name,
            ip=self._client_ip(), user_agent=self._user_agent(),
        )
        return self._send_json(201, {"ok": True, "file": str(out), "name": out.name})

    # ------------------------------------------------------------- Cisco Duo

    @staticmethod
    def _duo_name(conn, user) -> str:
        enrollment = auth.get_duo_enrollment(conn, user["id"])
        if enrollment and enrollment["duo_username"]:
            return enrollment["duo_username"]
        return user["username"]

    def _api_duo_status(self, conn, user):
        enrollment = auth.get_duo_enrollment(conn, user["id"])
        info = duo.status()
        info["mfa_state"] = user["mfa_state"]
        info["enrollment"] = (
            {
                "status": enrollment["status"],
                "email": enrollment["email"],
                "phone_e164": enrollment["phone_e164"],
                "duo_user_id": enrollment["duo_user_id"],
                "duo_username": enrollment["duo_username"],
                "last_error": enrollment["last_error"],
                "enrolled_at": enrollment["enrolled_at"],
                "last_verified_at": enrollment["last_verified_at"],
            }
            if enrollment
            else None
        )
        info["pending_qr"] = auth.pending_duo_qr(user["id"]) is not None
        try:
            diag = duo.diagnose(self._duo_name(conn, user))
        except duo.DuoError as exc:
            diag = {"errors": [str(exc)[:220]], "warnings": []}
        for key in (
            "devices", "auth_devices", "auth_capabilities", "preauth",
            "policy", "methods", "passcode_blocked", "push_blocked",
            "duo_user", "phones", "warnings", "errors", "auth_check",
            "admin_check",
        ):
            if key in diag:
                info[key] = diag[key]
        info.setdefault("devices", [])
        info["passcode_capable"] = any(
            "mobile_otp" in (d.get("capabilities") or [])
            for d in info.get("auth_devices") or []
        )
        info["enroll_url"] = None  # o QR agora é gerado pela própria página
        return self._send_json(200, info)

    def _api_duo_enroll(self, conn, user):
        """Gera o QR code do Duo Mobile e devolve como PNG embutido."""
        if not security.RECOVERY_LIMITER.allow(
            f"duoqr|{user['id']}", limit=10, window_seconds=600
        ):
            return self._send_error_json(
                429, "muitos QR codes em pouco tempo; aguarde", "rate_limited"
            )
        try:
            info = auth.start_duo_qr(
                conn, user, actor=user, ip=self._client_ip()
            )
        except duo.DuoNotConfigured as exc:
            return self._send_error_json(503, str(exc), "duo_not_configured")
        except duo.DuoError as exc:
            err = auth._duo_auth_error(exc)
            return self._send_error_json(err.status, err.message, err.code)
        auth.record_audit(
            conn, "duo.qr", actor=user, target=info["username"],
            detail=f"modo={info.get('mode')}", ip=self._client_ip(),
            user_agent=self._user_agent(),
        )
        return self._send_json(
            200,
            {
                "ok": True,
                "status": "pending",
                "qr": info.get("qr"),
                "mode": info.get("mode"),
                "expires_in": info.get("expires_in"),
                "platform": info.get("platform"),
                "message": (
                    "Escaneie o QR code com o Duo Mobile. Depois informe o "
                    "codigo de 6 digitos (ou aprove o push) para concluir."
                ),
            },
        )

    def _api_duo_poll(self, conn, user):
        if not security.RECOVERY_LIMITER.allow(
            f"duopoll|{user['id']}", limit=60, window_seconds=60
        ):
            return self._send_error_json(429, "aguarde alguns segundos", "rate_limited")
        try:
            state = auth.poll_duo_enrollment(conn, user)
        except duo.DuoError as exc:
            return self._send_error_json(502, f"falha no Duo: {exc}", "duo_error")
        return self._send_json(200, {"ok": True, **state})

    def _api_duo_verify(self, conn, user):
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        enrollment = auth.get_duo_enrollment(conn, user["id"])
        duo_name = (
            enrollment["duo_username"] if enrollment else None
        ) or user["username"]
        try:
            allowed, result, status_msg = duo.verify_detail(
                duo_name,
                passcode=str(data.get("passcode", "")),
                push=bool(data.get("push")),
            )
        except duo.DuoError as exc:
            err = auth._duo_auth_error(exc)
            return self._send_error_json(err.status, err.message, err.code)
        if not allowed:
            auth.record_audit(
                conn, "duo.verify", actor=user, target=user["username"],
                detail=f"duo {result} {status_msg}".strip()[:300],
                ip=self._client_ip(),
                user_agent=self._user_agent(), success=False,
            )
            return self._send_error_json(
                401,
                auth._deny_message(status_msg),
                "invalid_code",
                {"duo_result": result, "duo_status": status_msg},
            )
        if enrollment is None:
            auth.upsert_duo_enrollment(
                conn, user["id"], duo_username=duo_name, status="active",
                email=user["email"], actor=user, ip=self._client_ip(),
            )
        auth.mark_mfa_verified(conn, user["id"])
        auth.record_audit(
            conn, "duo.verify", actor=user, target=user["username"],
            detail="duo allow; segundo fator ativo", ip=self._client_ip(),
            user_agent=self._user_agent(),
        )
        return self._send_json(
            200, {"ok": True, "status": "active", "mfa_state": "active"}
        )

    def _api_duo_sync(self, conn, user):
        if not security.RECOVERY_LIMITER.allow(
            f"duosync|{user['id']}", limit=5, window_seconds=600
        ):
            return self._send_error_json(
                429, "sincronizacao ja executada; aguarde", "rate_limited"
            )
        try:
            summary = auth.sync_duo(conn)
        except duo.DuoNotConfigured as exc:
            return self._send_error_json(503, str(exc), "duo_not_configured")
        except duo.DuoError as exc:
            err = auth._duo_auth_error(exc)
            return self._send_error_json(err.status, err.message, err.code)
        auth.record_audit(
            conn, "duo.sync", actor=user, target="duo",
            detail=(
                f"usuarios={summary['duo_users']} vinculados={summary['linked']} "
                f"ativados={summary['activated']}"
            ),
            ip=self._client_ip(), user_agent=self._user_agent(),
        )
        return self._send_json(200, {"ok": True, **summary})

    # -------------------------------------------------------------- recovery

    def _api_recovery_start(self, conn):
        ip = self._client_ip()
        if not security.RECOVERY_LIMITER.allow(ip, limit=5, window_seconds=600):
            return self._send_error_json(429, "muitas tentativas; aguarde", "rate_limited")
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        try:
            token = auth.start_recovery(
                conn, str(data.get("username", ""))[:64], ip=ip,
                user_agent=self._user_agent(),
            )
        except auth.DuoNotConfiguredError as exc:
            return self._send_error_json(503, exc.message, exc.code)
        # Resposta genérica: não revela se a conta existe.
        return self._send_json(
            200,
            {"ok": True, "token": token, "expires_in": auth.RECOVERY_TTL_MINUTES * 60},
        )

    def _api_recovery_verify(self, conn):
        ip = self._client_ip()
        if not security.RECOVERY_LIMITER.allow(f"verify|{ip}", limit=10, window_seconds=600):
            return self._send_error_json(429, "muitas tentativas; aguarde", "rate_limited")
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        try:
            auth.verify_recovery(
                conn, str(data.get("token", "")), str(data.get("passcode", "")),
                ip=ip, user_agent=self._user_agent(),
            )
        except auth.AuthError as exc:
            return self._send_error_json(exc.status, exc.message, exc.code)
        return self._send_json(200, {"ok": True, "verified": True})

    def _api_recovery_complete(self, conn):
        try:
            data = self._read_json()
        except ValueError as exc:
            return self._send_error_json(400, str(exc), "bad_request")
        try:
            auth.complete_recovery(
                conn,
                str(data.get("token", "")),
                str(data.get("new_password", "")),
                ip=self._client_ip(),
                user_agent=self._user_agent(),
            )
        except (auth.AuthError, security.PolicyError) as exc:
            status = getattr(exc, "status", 400)
            code = getattr(exc, "code", "policy")
            return self._send_error_json(status, str(exc), code)
        return self._send_json(200, {"ok": True, "message": "senha redefinida; faca login"})

    # ----------------------------------------------------------- estáticos

    def _handle_static(self, session, path):
        if path in ("/", "/index.html"):
            if session is None:
                return self._redirect("/Login/login.html?next=%2F")
            return self._serve_file("/index.html")

        if path in ("/duo", "/duo.html"):
            if session is None:
                return self._redirect("/Login/login.html?next=%2Fduo")
            return self._serve_file("/duo.html")

        if path in ("/login", "/Login", "/Login/", "/Login/login.html"):
            if session is not None:
                return self._redirect("/")
            return self._serve_file("/Login/login.html")

        if path == "/Login/login.css":
            return self._serve_file(path)

        if path in (
            "/Login/login.js", "/painel.css", "/painel.js",
            "/duo.css", "/duo.js",
        ):
            return self._serve_file(path)

        if path.startswith("/img/") or path.startswith("/fonts/"):
            return self._serve_file(path)

        return self._send_error_json(404, "nao encontrado")

    # ----------------------------------------------------------- ações tor

    def _action_done(self, conn, user, action, code, payload, ok, detail):
        auth.record_audit(
            conn, action, actor=user, target=detail, ip=self._client_ip(),
            user_agent=self._user_agent(), success=ok,
        )
        self._send_json(code, payload)

    def status(self):
        conf = load_conf()
        iface = default_iface()
        mac_out = ""
        if iface:
            rc, out, _ = run(f"{MAC_SPOOF} status IFACE={iface}")
            mac_out = out if rc == 0 else "indisponivel"
        bridges = conf["BRIDGES"].splitlines() if conf["BRIDGES"] else []
        self._send_json(200, {
            "tor": is_active("tor"),
            "nftables": is_active("nftables"),
            "dnsmasq": is_active("dnsmasq"),
            "mac_rotate_periodic": is_enabled("mac-spoof-rotate.timer"),
            "exit_country": conf["EXIT_COUNTRY"],
            "lan_isolate": conf["LAN_ISOLATE"] == "1",
            "use_bridges": conf["USE_BRIDGES"] == "1",
            "bridges": bridges,
            "iface": iface,
            "mac": mac_out,
        })

    def toggle_service(self, conn, user, unit, enable):
        action = "start" if enable else "stop"
        rc, _, err = run(f"systemctl {action} {unit}")
        ok = rc == 0
        if ok and unit == "tor" and not enable:
            run("systemctl stop nftables")
        return self._action_done(
            conn, user, f"{unit}.{action}", 200 if ok else 500,
            {"ok": ok, "unit": unit, "action": action, "error": err},
            ok, unit,
        )

    def mac(self, conn, user, action):
        iface = default_iface()
        if not iface:
            return self._action_done(
                conn, user, f"mac.{action}", 400,
                {"ok": False, "error": "sem interface default"}, False, "mac",
            )
        rc, out, err = run(f"{MAC_SPOOF} {action} IFACE={iface}")
        ok = rc == 0
        return self._action_done(
            conn, user, f"mac.{action}", 200 if ok else 500,
            {"ok": ok, "iface": iface, "action": action, "output": out, "error": err},
            ok, iface or "mac",
        )

    def mac_periodic(self, conn, user):
        try:
            data = self._read_json()
        except ValueError:
            data = {}
        enable = bool(data.get("enable", True))
        action = "enable --now" if enable else "disable --now"
        rc, _, err = run(f"systemctl {action} mac-spoof-rotate.timer")
        ok = rc == 0
        return self._action_done(
            conn, user, "mac.periodic", 200 if ok else 500,
            {"ok": ok, "periodic": enable, "error": err}, ok, f"periodic={enable}",
        )

    def bridge(self, conn, user, action):
        if action == "on":
            save_conf({"USE_BRIDGES": "1"})
        else:
            save_conf({"USE_BRIDGES": "0"})
        rc, _, err = run("systemctl restart tor")
        ok = rc == 0
        return self._action_done(
            conn, user, f"bridge.{action}", 200 if ok else 500,
            {"ok": ok, "action": action, "use_bridges": action == "on", "error": err},
            ok, action,
        )

    def bridge_set(self, conn, user):
        try:
            data = self._read_json()
        except ValueError:
            return self._send_error_json(400, "body invalido", "bad_request")
        bridges = data.get("bridges", "")
        if isinstance(bridges, list):
            bridges = "\n".join(str(b) for b in bridges)
        if not isinstance(bridges, str):
            return self._send_error_json(400, "bridges invalido", "bad_request")
        if len(bridges) > 16 * 1024:
            return self._send_error_json(413, "lista de bridges grande demais", "bad_request")
        use = "1" if bridges.strip() else "0"
        save_conf({"USE_BRIDGES": use, "BRIDGES": bridges})
        rc, _, err = run("systemctl restart tor")
        ok = rc == 0
        return self._action_done(
            conn, user, "bridge.set", 200 if ok else 500,
            {"ok": ok, "use_bridges": use == "1", "error": err}, ok,
            f"{len(bridges)} bytes",
        )

    def lan(self, conn, user, val):
        save_conf({"LAN_ISOLATE": val})
        rc, _, err = run("systemctl restart nftables")
        ok = rc == 0
        return self._action_done(
            conn, user, "lan.set", 200 if ok else 500,
            {"ok": ok, "lan_isolate": val == "1", "error": err},
            ok, f"isolate={val}",
        )

    def desfazer(self, conn, user):
        if not os.path.isfile(DFAZER) or not os.access(DFAZER, os.X_OK):
            return self._action_done(
                conn, user, "firewall.desfazer", 500,
                {"ok": False, "error": "desfazer.sh nao encontrado"}, False,
                "desfazer.sh ausente",
            )
        rc, out, err = run(f"sudo {DFAZER}", timeout=60)
        ok = rc == 0
        return self._action_done(
            conn, user, "firewall.desfazer", 200 if ok else 500,
            {"ok": ok, "output": out, "error": err}, ok, "desfazer",
        )


def main():
    # Carrega painel.env (Duo, caminhos) quando rodando fora do systemd.
    panelenv.load()

    if os.geteuid() != 0:
        print("O painel precisa rodar como root (usa systemd + desfazer.sh).", file=sys.stderr)
        sys.exit(1)

    try:
        db.init_db()
    except Exception as exc:
        print(f"ERRO ao inicializar o banco: {exc}", file=sys.stderr)
        sys.exit(1)

    conn = db.connect()
    try:
        setup = auth.needs_setup(conn)
        total = conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    finally:
        conn.close()

    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"AEGIS escutando em http://{HOST}:{PORT}")
    print(f"Banco: {db.db_path()} ({total} usuario(s))")
    if setup:
        print(
            "AVISO: nenhum usuario cadastrado. Crie o admin com:\n"
            "  sudo python3 manage.py create-admin --username admin --email admin@example.local",
            file=sys.stderr,
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
