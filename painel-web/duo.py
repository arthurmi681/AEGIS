# -*- coding: utf-8 -*-
"""Integração com o Cisco Duo, seguindo a documentação oficial.

Duas APIs são usadas:

* **Auth API** (``DUO_IKEY`` / ``DUO_SKEY`` / ``DUO_HOST``) — ``/ping``,
  ``/check``, ``/preauth``, ``/enroll``, ``/enroll_status`` e ``/auth``.
  É ela que valida o código do app, o push e faz o registro por QR code.
* **Admin API** (``DUO_ADMIN_*``) — usuários, telefones, código de ativação
  (QR), políticas e sincronização. Usa as mesmas chaves quando
  ``DUO_ADMIN_*`` não é definido.

Assinatura
----------
A documentação do Duo define duas versões de assinatura: **v5** (HMAC-SHA512
com hash do corpo JSON, recomendada) e **v2** (HMAC-SHA1 com formulário,
legada). Aqui usamos v5 por padrão e caímos para v2 automaticamente se o Duo
recusar a assinatura (``40103``). A API de Políticas **só** aceita v5.

Registro por QR
---------------
Duas rotas, nesta ordem:

1. ``POST /auth/v2/enroll`` — cria o usuário no Duo e devolve
   ``activation_code``/``activation_barcode`` (QR) para o Duo Mobile. Serve
   para quem ainda não existe no Duo.
2. ``POST /admin/v1/phones/<phone_id>/activation_url`` — gera um código de
   ativação novo para um telefone já existente e devolve ``activation_barcode``.
   Serve para reativar/registrar de novo um aparelho que já está no Duo.

O QR vem como URL (``/frame/qr?value=...``). Baixamos o PNG no servidor e
entregamos embutido (``data:image/png;base64,...``) para a página do painel:
nada de link por e-mail e nada de imagem externa (a CSP só aceita ``self`` e
``data:``).

Se as credenciais não estiverem configuradas, o painel continua funcionando:
os endpoints do Duo respondem 503 e as contas ficam como ``pending``. Nada é
enviado para a internet sem ``DUO_ENABLED=1``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 15
PUSH_TIMEOUT = 70
USER_AGENT = "aegis-panel/1.0"


class DuoError(RuntimeError):
    pass


class DuoNotConfigured(DuoError):
    pass


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _host(raw: str) -> str:
    return raw.removeprefix("https://").removeprefix("http://").rstrip("/")


def auth_config() -> dict | None:
    ikey, skey, host = _env("DUO_IKEY"), _env("DUO_SKEY"), _env("DUO_HOST")
    if _env("DUO_ENABLED") not in {"1", "true", "yes"}:
        return None
    if not (ikey and skey and host):
        return None
    return {"ikey": ikey, "skey": skey, "host": _host(host)}


def _admin_enabled() -> bool:
    """``DUO_ADMIN_ENABLED=0`` desliga a Admin API mesmo com chaves iguais."""
    return _env("DUO_ADMIN_ENABLED", "1") not in {"0", "false", "no"}


def admin_config() -> dict | None:
    if not _admin_enabled():
        return None
    ikey = _env("DUO_ADMIN_IKEY") or _env("DUO_IKEY")
    skey = _env("DUO_ADMIN_SKEY") or _env("DUO_SKEY")
    host = _env("DUO_ADMIN_HOST") or _env("DUO_HOST")
    if _env("DUO_ENABLED") not in {"1", "true", "yes"}:
        return None
    if not (ikey and skey and host):
        return None
    return {"ikey": ikey, "skey": skey, "host": _host(host)}


def configured() -> bool:
    return auth_config() is not None or admin_config() is not None


def status() -> dict:
    auth = auth_config()
    admin = admin_config()
    require = _env("TOR_SUICA_REQUIRE_DUO", "1") not in {"0", "false", "no"}
    return {
        "enabled": _env("DUO_ENABLED") in {"1", "true", "yes"},
        "require_duo": require,
        "auth_api_configured": auth is not None,
        "admin_api_enabled": _admin_enabled(),
        "admin_api_configured": admin is not None,
        "auth_host": auth["host"] if auth else None,
        "admin_host": admin["host"] if admin else None,
    }


# ---------------------------------------------------------------------------
# HTTP + assinatura
# ---------------------------------------------------------------------------

def _ssl_context() -> ssl.SSLContext:
    # Validação normal de certificado; nunca desabilite em produção.
    return ssl.create_default_context()


def _encode(params: dict) -> str:
    """URL-encode como o Duo exige: ``%XX`` maiúsculo, ``%20`` para espaço.

    Só letras, dígitos, ``_``, ``.``, ``~`` e ``-`` ficam sem escape
    (``quote(..., safe="~")`` faz exatamente isso). O ``urlencode`` do Python
    usa ``+`` para espaço, o que quebra a assinatura — por isso não é usado.
    """
    return "&".join(
        f"{urllib.parse.quote(str(k), safe='~')}="
        f"{urllib.parse.quote(str(v), safe='~')}"
        for k, v in sorted(params.items())
    )


_CLOCK = {"offset": 0.0, "at": 0.0, "checked": False}
_CLOCK_TTL = 600.0


def _clock_offset() -> float:
    """Diferença entre o relógio do Duo e o local (o ``Date`` precisa bater).

    Se o servidor estiver com relógio errado, o Duo responde
    ``40105 Bad request timestamp`` e **nada** funciona. O ``/ping`` não pede
    assinatura e devolve o horário do Duo; usamos ele como referência.
    """
    import time

    now = time.monotonic()
    if _CLOCK["checked"] and now - _CLOCK["at"] < _CLOCK_TTL:
        return _CLOCK["offset"]
    offset = 0.0
    cfg = auth_config() or admin_config()
    if cfg:
        try:
            result = _http(
                "GET",
                f"https://{cfg['host']}/auth/v2/ping",
                data=None,
                headers={"User-Agent": USER_AGENT},
                timeout=6,
            )
            duo_time = float((result.get("response") or {}).get("time") or 0)
            if duo_time:
                offset = duo_time - time.time()
        except Exception:
            offset = 0.0
    _CLOCK.update({"offset": offset, "at": now, "checked": True})
    return offset


def _date_header() -> str:
    """``Date`` em GMT, corrigido pelo horário do Duo (tolerância a skew)."""
    import time
    from email.utils import formatdate as _fmt

    return _fmt(time.time() + _clock_offset(), usegmt=True)


def _sign_v5(
    cfg: dict, method: str, path: str, body: dict, query: dict, date: str
) -> str:
    """Assinatura v5 (recomendada): SHA-512 do corpo JSON + HMAC-SHA512."""
    query_string = _encode(query) if query else ""
    if method.upper() in ("GET", "DELETE"):
        body_hash = hashlib.sha512(b"").hexdigest()
    else:
        raw = json.dumps(
            body or {}, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        body_hash = hashlib.sha512(raw).hexdigest()
    headers_hash = hashlib.sha512(b"").hexdigest()
    canonical = "\n".join(
        [
            date,
            method.upper(),
            cfg["host"].lower(),
            path,
            query_string,
            body_hash,
            headers_hash,
        ]
    )
    signature = hmac.new(
        cfg["skey"].encode("utf-8"), canonical.encode("utf-8"), hashlib.sha512
    ).hexdigest()
    token = base64.b64encode(f"{cfg['ikey']}:{signature}".encode("utf-8"))
    return "Basic " + token.decode("ascii")


def _sign_v2(cfg: dict, method: str, path: str, params: dict, date: str) -> str:
    """Assinatura v2 (legada): HMAC-SHA1 sobre os parâmetros ordenados."""
    canonical = "\n".join(
        [date, method.upper(), cfg["host"].lower(), path, _encode(params)]
    )
    signature = hmac.new(
        cfg["skey"].encode("utf-8"), canonical.encode("utf-8"), hashlib.sha1
    ).hexdigest()
    token = base64.b64encode(f"{cfg['ikey']}:{signature}".encode("utf-8"))
    return "Basic " + token.decode("ascii")


def _sign(cfg: dict, method: str, path: str, params: dict, date: str) -> str:
    """Compatibilidade: assinatura v2 (usada em testes e no modo legado)."""
    return _sign_v2(cfg, method, path, params, date)


def _basic_auth(cfg: dict) -> str:
    """HTTP Basic simples (ikey:skey). Mantido para diagnostico."""
    raw = f"{cfg['ikey']}:{cfg['skey']}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _http(
    method: str,
    url: str,
    *,
    data: bytes | None,
    headers: dict,
    timeout: int = TIMEOUT,
) -> dict:
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(
            req, timeout=timeout, context=_ssl_context()
        ) as resp:
            raw = resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        body = exc.read(8192).decode("utf-8", "replace")
        raise DuoError(f"Duo HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise DuoError(f"falha de rede com o Duo: {exc.reason}") from exc
    except TimeoutError as exc:
        raise DuoError("timeout falando com o Duo") from exc
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DuoError("resposta invalida do Duo") from exc
    if isinstance(parsed, dict) and parsed.get("stat") == "FAIL":
        raise DuoError(
            f"Duo recusou: {parsed.get('code')} {parsed.get('message', '')} "
            f"{parsed.get('message_detail', '')}".strip()
        )
    return parsed


def _request(
    cfg: dict,
    method: str,
    path: str,
    params: dict | None = None,
    *,
    timeout: int = TIMEOUT,
) -> dict:
    """Faz a chamada tentando v5 e caindo para v2 se a assinatura falhar."""
    params = params or {}
    query: dict = {}
    body: dict = {}
    if method.upper() in ("GET", "DELETE"):
        query = params
    else:
        body = params

    last_error: DuoError | None = None
    for version in ("v5", "v2"):
        date = _date_header()
        headers = {
            "Date": date,
            "User-Agent": USER_AGENT,
        }
        data: bytes | None = None
        if version == "v5":
            headers["Authorization"] = _sign_v5(cfg, method, path, body, query, date)
            if method.upper() not in ("GET", "DELETE"):
                data = json.dumps(
                    body, separators=(",", ":"), sort_keys=True
                ).encode("utf-8")
                headers["Content-Type"] = "application/json"
        else:
            headers["Authorization"] = _sign_v2(cfg, method, path, params, date)
            if method.upper() not in ("GET", "DELETE"):
                data = _encode(body).encode("utf-8")
                headers["Content-Type"] = "application/x-www-form-urlencoded"

        url = f"https://{cfg['host']}{path}"
        if query:
            url += "?" + _encode(query)
        try:
            return _http(method.upper(), url, data=data, headers=headers, timeout=timeout)
        except DuoError as exc:
            last_error = exc
            # 40103 = assinatura inválida: tenta a outra versão.
            if "40103" not in str(exc):
                raise
    raise last_error or DuoError("falha ao assinar a requisicao do Duo")


# ---------------------------------------------------------------------------
# Auth API
# ---------------------------------------------------------------------------

def _auth_request(path: str, params: dict, *, timeout: int = TIMEOUT) -> dict:
    cfg = auth_config()
    if not cfg:
        raise DuoNotConfigured("Auth API do Duo nao configurada")
    return _request(cfg, "POST", path, params, timeout=timeout)


def ping() -> dict:
    """``/auth/v2/ping`` — liveness (não precisa de assinatura)."""
    cfg = auth_config()
    if not cfg:
        raise DuoNotConfigured("Auth API do Duo nao configurada")
    return _request(cfg, "GET", "/auth/v2/ping")


def check() -> dict:
    """``/auth/v2/check`` — confirma ikey/skey e a assinatura."""
    cfg = auth_config()
    if not cfg:
        raise DuoNotConfigured("Auth API do Duo nao configurada")
    return _request(cfg, "GET", "/auth/v2/check")


def preauth(username: str, *, ipaddr: str | None = None) -> dict:
    """Consulta se o usuário existe/tem dispositivo no Duo.

    ``client_supports_verified_push=1`` é enviado porque, com a política de
    Risk-Based Factor Selection ativa, o Duo tira ``push`` das capabilities de
    quem não declara suporte a Verified Duo Push (documentação de
    Risk-Based Authentication).
    """
    params = {
        "username": username,
        "client_supports_verified_push": "1",
    }
    if ipaddr:
        params["ipaddr"] = ipaddr
    return _auth_request("/auth/v2/preauth", params)


def preauth_response(username: str, *, ipaddr: str | None = None) -> dict:
    """Só o bloco ``response`` do preauth (dispositivos, resultado, link)."""
    return preauth(username, ipaddr=ipaddr).get("response") or {}


def passcode_capable(username: str) -> bool | None:
    """O aparelho consegue gerar código no app Duo Mobile?

    O indicador é ``mobile_otp`` nas capabilities do ``preauth``. ``None`` =
    não foi possível consultar.
    """
    try:
        devices = preauth_response(username).get("devices") or []
    except DuoError:
        return None
    return any("mobile_otp" in (d.get("capabilities") or []) for d in devices)


def enroll_link(username: str, *, ipaddr: str | None = None) -> str | None:
    """Link do portal de registro (``enroll_portal_url``) do preauth.

    O Duo só devolve esse link quando ``result == "enroll"``; ele vale por
    cinco minutos. Para QR code use :func:`enroll_qr`.
    """
    result = preauth_response(username, ipaddr=ipaddr)
    if result.get("result") != "enroll":
        return None
    url = str(result.get("enroll_portal_url") or "")
    return url if url.startswith("https://") else None


def _clean_passcode(passcode: str | None) -> str:
    """Remove espaços que o usuário costuma colar junto do código."""
    return "".join(str(passcode or "").split())


def verify_detail(
    username: str,
    *,
    passcode: str | None = None,
    push: bool = False,
    txid: str | None = None,
    ipaddr: str | None = None,
) -> tuple[bool, str, str]:
    """Verifica o segundo fator e devolve (aprovado, resultado, mensagem).

    ``resultado`` é o ``result`` do Duo (``allow``/``deny``) e ``mensagem`` é o
    ``status_msg`` — útil para explicar por que um código foi recusado.
    """
    params: dict[str, str]
    if push:
        params = {"username": username, "factor": "push", "device": "auto"}
        if txid:
            params["txid"] = txid
        timeout = PUSH_TIMEOUT
    else:
        params = {
            "username": username,
            "factor": "passcode",
            "passcode": _clean_passcode(passcode),
        }
        timeout = TIMEOUT
    if ipaddr:
        params["ipaddr"] = ipaddr
    result = _auth_request("/auth/v2/auth", params, timeout=timeout)
    response = result.get("response") or {}
    outcome = str(response.get("result") or "deny")
    status_msg = str(response.get("status_msg") or "")
    return outcome == "allow", outcome, status_msg


def verify(
    username: str, *, passcode: str | None = None, push: bool = False
) -> tuple[bool, str]:
    """Verifica o segundo fator. Retorna (aprovado, resultado_do_duo)."""
    allowed, result, _ = verify_detail(username, passcode=passcode, push=push)
    return allowed, result


def verify_passcode(username: str, passcode: str) -> bool:
    """Valida um código do app/token Duo. Retorna True somente em ``allow``."""
    return verify_detail(username, passcode=passcode)[0]


def verify_push(username: str, *, device: str = "auto") -> bool:
    """Dispara um push e espera a decisão do usuário."""
    return verify_detail(username, push=True)[0]


def auth_async_push(username: str, *, ipaddr: str | None = None) -> dict:
    """Envia o push em modo assíncrono e devolve ``txid`` (Verified Push).

    Serve para o painel mostrar o código de verificação sem bloquear a
    requisição por 60 segundos.
    """
    params = {"username": username, "factor": "push", "device": "auto", "async": "1"}
    if ipaddr:
        params["ipaddr"] = ipaddr
    return _auth_request("/auth/v2/auth", params, timeout=TIMEOUT)


# ---------------------------------------------------------------------------
# Registro por QR code
# ---------------------------------------------------------------------------

def _fetch_bytes(url: str, *, timeout: int = TIMEOUT) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT}, method="GET"
    )
    try:
        with urllib.request.urlopen(
            req, timeout=timeout, context=_ssl_context()
        ) as resp:
            return resp.read(512 * 1024)
    except urllib.error.HTTPError as exc:
        raise DuoError(f"QR do Duo HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise DuoError(f"falha ao baixar o QR do Duo: {exc.reason}") from exc


def qr_data_uri(barcode_url: str) -> str | None:
    """Baixa o PNG do QR do Duo e devolve um ``data:`` URI."""
    if not str(barcode_url).startswith("https://"):
        return None
    data = _fetch_bytes(barcode_url)
    if not data.startswith(b"\x89PNG"):
        raise DuoError("o Duo nao devolveu um PNG de QR code")
    return "data:image/png;base64," + base64.b64encode(data).decode("ascii")


def enrollment_status(user_id: str, activation_code: str) -> str:
    """``success``, ``waiting`` ou ``invalid`` para um código de ativação."""
    result = _auth_request(
        "/auth/v2/enroll_status",
        {"user_id": user_id, "activation_code": activation_code},
    )
    return str(result.get("response") or "")


def enroll_new(username: str, *, valid_secs: int = 600) -> dict:
    """``/auth/v2/enroll`` puro: só para quem ainda não existe no Duo.

    Usado no cadastro: se o username já existir no Duo, é melhor recusar do
    que entregar o QR de ativação de uma conta de outra pessoa.
    """
    if not auth_config():
        raise DuoNotConfigured("Auth API do Duo nao configurada")
    result = _auth_request(
        "/auth/v2/enroll",
        {"username": username, "valid_secs": str(valid_secs)},
    )
    response = result.get("response") or {}
    return {
        "mode": "enroll",
        "user_id": str(response.get("user_id") or ""),
        "username": str(response.get("username") or username),
        "activation_url": str(response.get("activation_url") or ""),
        "activation_code": str(response.get("activation_code") or ""),
        "qr": qr_data_uri(str(response.get("activation_barcode") or "")),
        "expires_in": valid_secs,
        "phone_id": None,
        "platform": None,
    }


def enroll_qr(
    username: str, *, valid_secs: int = 600, platform: str = "Google Android"
) -> dict:
    """Gera um QR code de registro do Duo Mobile.

    Ordem: ``/auth/v2/enroll`` (usuário novo) e, se o usuário já existir, o
    código de ativação do telefone pela Admin API (usuário existente, aparelho
    novo ou reativação). Devolve::

        {"mode": "enroll"|"activation", "user_id": ..., "username": ...,
         "activation_url": ..., "qr": "data:image/png;base64,...",
         "expires_in": 600, "phone_id": ..., "platform": ...}
    """
    if not auth_config():
        raise DuoNotConfigured("Auth API do Duo nao configurada")

    try:
        return enroll_new(username, valid_secs=valid_secs)
    except DuoError as exc:
        if "already exists" not in str(exc) and "40002" not in str(exc):
            raise

    # Usuário já existe no Duo: gera um código de ativação para o telefone.
    if not admin_config():
        raise DuoError(
            "usuario ja existe no Duo e a Admin API esta desligada; "
            "nao e possivel gerar o QR de ativacao"
        )
    duo_user = find_user(username)
    if not duo_user:
        raise DuoError("usuario existe no Duo mas nao foi encontrado pela Admin API")
    user_id = str(duo_user.get("user_id") or "")
    phones = list_phones(user_id)
    mobile = [p for p in phones if p.get("type") == "Mobile"]
    phone = mobile[0] if mobile else None
    if phone is None:
        phone = create_phone(user_id, platform)
    phone_id = str(phone.get("phone_id") or "")
    result = _admin_request(
        "POST",
        f"/admin/v1/phones/{phone_id}/activation_url",
        {"valid_secs": str(valid_secs)},
    )
    response = result.get("response") or {}
    barcode = str(response.get("activation_barcode") or "")
    return {
        "mode": "activation",
        "user_id": user_id,
        "username": username,
        "activation_url": str(response.get("activation_url") or ""),
        "activation_code": "",
        "qr": qr_data_uri(barcode),
        "expires_in": int(response.get("valid_secs") or valid_secs),
        "phone_id": phone_id,
        "platform": str(phone.get("platform") or platform),
        "base_activated": str(phone.get("last_activated_date") or ""),
    }


# ---------------------------------------------------------------------------
# Admin API
# ---------------------------------------------------------------------------

def _admin_request(method: str, path: str, params: dict | None = None) -> dict:
    cfg = admin_config()
    if not cfg:
        raise DuoNotConfigured("Admin API do Duo nao configurada")
    return _request(cfg, method, path, params or {})


def _admin_sign(cfg: dict, method: str, path: str, params: dict, date: str) -> str:
    """Compatibilidade: assinatura v2 da Admin API (usada nos testes)."""
    return _sign_v2(cfg, method, path, params, date)


def enroll_user(username: str, email: str, *, valid_secs: int = 3600) -> dict:
    """Envia o convite de registro do Duo por e-mail.

    Requer Admin API com permissão de escrita. O usuário só aparece como
    ``active`` depois que concluir o enrollment no app do Duo. Para QR code,
    use :func:`enroll_qr`.
    """
    params = {"username": username, "email": email, "valid_secs": str(valid_secs)}
    return _admin_request("POST", "/admin/v1/users/enroll", params)


def get_user(username: str) -> dict | None:
    """Busca o usuário no Duo; None se não existir."""
    return find_user(username)


def find_user(username: str) -> dict | None:
    """Busca um usuário pelo ``username`` (ou alias)."""
    result = _admin_request(
        "GET", "/admin/v1/users", {"username": username, "limit": "1"}
    )
    users = result.get("response") or []
    if not users:
        return None
    for user in users:
        if str(user.get("username", "")).lower() == username.lower():
            return user
    return users[0]


def list_users(*, limit: int = 100, pages: int = 20) -> list[dict]:
    """Lista todos os usuários do Duo, com paginação."""
    out: list[dict] = []
    offset = 0
    for _ in range(pages):
        result = _admin_request(
            "GET",
            "/admin/v1/users",
            {"limit": str(limit), "offset": str(offset)},
        )
        batch = result.get("response") or []
        out.extend(batch)
        meta = result.get("metadata") or {}
        nxt = meta.get("next_offset")
        if nxt is None or not batch:
            break
        offset = int(nxt)
    return out


def create_user(username: str, email: str | None = None) -> dict:
    """Cria o usuário no Duo (sem telefone)."""
    params = {"username": username}
    if email:
        params["email"] = email
    result = _admin_request("POST", "/admin/v1/users", params)
    return result.get("response") or {}


def list_phones(user_id: str) -> list[dict]:
    result = _admin_request("GET", f"/admin/v1/users/{user_id}/phones", {})
    return result.get("response") or []


def create_phone(user_id: str, platform: str = "Google Android") -> dict:
    """Cria um telefone de Duo Mobile para o usuário."""
    result = _admin_request(
        "POST",
        f"/admin/v1/users/{user_id}/phones",
        {"phone": "", "type": "Mobile", "platform": platform},
    )
    return result.get("response") or {}


def activation_url(phone_id: str, *, valid_secs: int = 600) -> dict:
    """Código de ativação novo (com QR) para um telefone existente."""
    result = _admin_request(
        "POST",
        f"/admin/v1/phones/{phone_id}/activation_url",
        {"valid_secs": str(valid_secs)},
    )
    return result.get("response") or {}


def phone_state(user_id: str, phone_id: str) -> dict:
    """Estado de um telefone: ``activated`` e ``last_activated_date``."""
    for phone in list_phones(user_id):
        if str(phone.get("phone_id") or "") == str(phone_id):
            return {
                "activated": bool(phone.get("activated")),
                "last_activated_date": str(
                    phone.get("last_activated_date") or ""
                ),
                "capabilities": phone.get("capabilities") or [],
            }
    return {"activated": False, "last_activated_date": "", "capabilities": []}


def activation_changed(user_id: str, phone_id: str, baseline: str) -> bool:
    """A data de ativação mudou em relação ao QR gerado?

    Comparar com o instante local daria problema de fuso; comparar com o valor
    anterior é exato e funciona mesmo se o relógio do Duo estiver em outro fuso.
    """
    state = phone_state(user_id, phone_id)
    return state["activated"] and state["last_activated_date"] != str(baseline)


def admin_ping() -> dict:
    """Confirma que a Admin API aceita as chaves (leitura de 1 usuário)."""
    return _admin_request("GET", "/admin/v1/users", {"limit": "1"})


# ---------------------------------------------------------------------------
# Política (métodos de autenticação)
# ---------------------------------------------------------------------------

_POLICY_CACHE: dict = {"at": 0.0, "value": None}
_POLICY_TTL = 60.0


def global_policy(*, refresh: bool = False) -> dict:
    """Política global do Duo, com todas as seções (cache de 60 s)."""
    import time

    now = time.monotonic()
    cached = _POLICY_CACHE.get("value")
    if not refresh and cached is not None and now - _POLICY_CACHE["at"] < _POLICY_TTL:
        return cached
    result = _admin_request("GET", "/admin/v2/policies/global", {})
    value = result.get("response") or {}
    if value:
        _POLICY_CACHE.update({"at": now, "value": value})
    return value


def auth_methods(policy: dict | None = None) -> dict:
    policy = policy if policy is not None else global_policy()
    sections = policy.get("sections") or {}
    return sections.get("authentication_methods") or {}


def passcode_blocked(policy: dict | None = None) -> bool:
    return "duo-passcode" in (auth_methods(policy).get("blocked_auth_list") or [])


def enable_passcode(*, verified_push: bool = False) -> dict:
    """Libera ``duo-passcode`` na política (o Duo bloqueia por padrão).

    A documentação diz que o padrão de ``blocked_auth_list`` é
    ``desktop``, ``duo-passcode`` e ``phonecall`` — por isso qualquer código
    do Duo Mobile é recusado até alguém liberar o método. Também garante
    ``duo-push`` na lista de permitidos.
    """
    policy = global_policy()
    methods = auth_methods(policy)

    allowed = [m for m in (methods.get("allowed_auth_list") or [])]
    for method in ("duo-passcode", "duo-push"):
        if method not in allowed:
            allowed.append(method)
    blocked = [
        m
        for m in (methods.get("blocked_auth_list") or [])
        if m != "duo-passcode"
    ]

    sections = {
        "authentication_methods": {
            "allowed_auth_list": allowed,
            "blocked_auth_list": blocked,
        }
    }
    if verified_push:
        sections["authentication_methods"]["require_verified_push"] = True

    result = _admin_request(
        "PUT", "/admin/v2/policies/global", {"sections": sections}
    )
    return result.get("response") or {}


# ---------------------------------------------------------------------------
# Sincronização e diagnóstico
# ---------------------------------------------------------------------------

def phone_summary(phone: dict) -> dict:
    return {
        "phone_id": phone.get("phone_id"),
        "name": phone.get("name") or "",
        "type": phone.get("type"),
        "platform": phone.get("platform"),
        "model": phone.get("model") or "",
        "activated": bool(phone.get("activated")),
        "capabilities": phone.get("capabilities") or [],
        "last_seen": phone.get("last_seen"),
        "quarantined": bool(phone.get("quarantined")),
    }


def full_phones(user: dict) -> list[dict]:
    """Telefones completos (o usuário na listagem traz só um resumo).

    ``activated``/``capabilities`` só vêm em ``/users/<id>/phones``; usar o
    resumo da listagem faria o painel achar que o aparelho não está ativado.
    """
    user_id = str(user.get("user_id") or "")
    if user_id:
        try:
            return list_phones(user_id)
        except DuoError:
            pass
    return user.get("phones") or []


def duo_snapshot() -> dict[str, dict]:
    """Mapa ``username`` -> dados do usuário no Duo (com telefones)."""
    snapshot: dict[str, dict] = {}
    for user in list_users():
        username = str(user.get("username") or "")
        if not username:
            continue
        snapshot[username.lower()] = {
            "user_id": str(user.get("user_id") or ""),
            "username": username,
            "email": user.get("email") or "",
            "status": user.get("status") or "unknown",
            "is_enrolled": bool(user.get("is_enrolled")),
            "phones": [phone_summary(p) for p in full_phones(user)],
        }
    return snapshot


def diagnose(username: str, *, ipaddr: str | None = None) -> dict:
    """Retrato do Duo para uma conta, usado pela página /duo.

    Junta Auth API, Admin API e política para explicar, sem adivinhar, por que
    um código/push está ou não disponível.
    """
    info: dict = {
        "auth_check": None,
        "admin_check": None,
        "errors": [],
        "policy": None,
        "methods": None,
        "passcode_blocked": None,
        "push_blocked": None,
        "duo_user": None,
        "phones": [],
        "preauth": None,
        "auth_devices": [],
        "auth_capabilities": [],
        "warnings": [],
    }

    if not auth_config():
        info["errors"].append("Auth API nao configurada (DUO_ENABLED=0 ou chaves vazias)")
    else:
        try:
            result = check()
            info["auth_check"] = result.get("response") or {}
        except DuoError as exc:
            info["errors"].append(f"Auth API: {exc}")

    if not admin_config():
        info["errors"].append("Admin API desligada (DUO_ADMIN_ENABLED=0)")
    else:
        try:
            admin_ping()
            info["admin_check"] = True
        except DuoError as exc:
            info["errors"].append(f"Admin API: {exc}")

    if admin_config():
        try:
            policy = global_policy()
            methods = auth_methods(policy)
            info["policy"] = {
                "name": policy.get("policy_name"),
                "key": policy.get("policy_key"),
                "is_global": policy.get("is_global_policy"),
            }
            info["methods"] = {
                "allowed": methods.get("allowed_auth_list") or [],
                "blocked": methods.get("blocked_auth_list") or [],
                "require_verified_push": methods.get("require_verified_push"),
            }
            info["passcode_blocked"] = "duo-passcode" in (
                methods.get("blocked_auth_list") or []
            )
            info["push_blocked"] = "duo-push" in (
                methods.get("blocked_auth_list") or []
            )
            if info["passcode_blocked"]:
                info["warnings"].append(
                    "A politica do Duo bloqueia codigo do Duo Mobile "
                    "(duo-passcode). Todo codigo sera recusado ate liberar."
                )
        except DuoError as exc:
            info["errors"].append(f"politica: {exc}")

        try:
            user = find_user(username)
            if user:
                user_id = str(user.get("user_id") or "")
                phones = [phone_summary(p) for p in full_phones(user)]
                info["duo_user"] = {
                    "user_id": user_id,
                    "username": user.get("username"),
                    "email": user.get("email") or "",
                    "status": user.get("status"),
                    "is_enrolled": bool(user.get("is_enrolled")),
                }
                info["phones"] = phones
                if not phones:
                    info["warnings"].append(
                        "Nenhum aparelho no Duo; gere o QR code para registrar."
                    )
            else:
                info["warnings"].append(
                    "Conta ainda nao existe no Duo: use o QR code para criar."
                )
        except DuoError as exc:
            info["errors"].append(f"usuario: {exc}")

    if auth_config():
        try:
            response = preauth_response(username, ipaddr=ipaddr)
            devices = response.get("devices") or []
            info["preauth"] = {
                "result": response.get("result"),
                "status_msg": response.get("status_msg"),
                "enroll_portal_url": response.get("enroll_portal_url"),
            }
            info["auth_devices"] = [
                {
                    "device": d.get("device"),
                    "name": d.get("display_name") or d.get("name") or "",
                    "capabilities": d.get("capabilities") or [],
                }
                for d in devices
            ]
            caps: list[str] = []
            for device in info["auth_devices"]:
                caps.extend(device["capabilities"])
            info["auth_capabilities"] = sorted(set(caps))

            if response.get("result") == "auth" and not info["auth_capabilities"]:
                if info["passcode_blocked"]:
                    info["warnings"].append(
                        "O Duo nao oferece nenhum metodo: a politica bloqueia "
                        "o codigo e o push esta restrito."
                    )
                else:
                    info["warnings"].append(
                        "O Duo nao oferece nenhum metodo para este usuario."
                    )
            elif "push" not in info["auth_capabilities"]:
                admin_push = any(
                    "push" in (p.get("capabilities") or [])
                    for p in info["phones"]
                )
                if admin_push:
                    info["warnings"].append(
                        "O aparelho tem Duo Push no cadastro, mas a Auth API "
                        "nao oferece push. Isso acontece com Risk-Based Factor "
                        "Selection: o cliente precisa suportar Verified Duo "
                        "Push, ou a politica precisa liberar push para este "
                        "usuario."
                    )
        except DuoError as exc:
            info["errors"].append(f"preauth: {exc}")

    return info
