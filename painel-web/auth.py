# -*- coding: utf-8 -*-
"""Usuários, sessões, permissões, auditoria e recuperação via Cisco Duo.

Regras centrais:

* Toda senha passa por Argon2id (``security.hash_password``).
* Toda consulta é parametrizada; nada de ``f"WHERE id={x}"``.
* Login tem bloqueio progressivo persistido no banco e rate limit em memória.
* Sessão usa token aleatório; no banco só fica o SHA-256 do token.
* Recuperação de conta é preparada para o Cisco Duo: só conclui a troca de
  senha depois de um ``allow`` da Auth API.
"""

from __future__ import annotations

import os
import sqlite3
import threading

import db
import duo
import security

ROLE_NAMES = ("admin", "operator", "viewer")
MFA_STATES = ("disabled", "pending", "active")
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 15
RECOVERY_TTL_MINUTES = 10
MFA_CHALLENGE_TTL_SECONDS = 300
MFA_MAX_ATTEMPTS = 5


class AuthError(RuntimeError):
    """Erro de autenticação com código estável para a API."""

    def __init__(
        self, code: str, message: str, status: int = 401, data: dict | None = None
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.data = data or {}


def _session_ttl() -> int:
    return int(os.environ.get("TOR_SUICA_SESSION_TTL", str(8 * 3600)))


def _session_idle() -> int:
    return int(os.environ.get("TOR_SUICA_SESSION_IDLE", str(60 * 60)))


def duo_required() -> bool:
    """Segundo fator obrigatório (padrão). ``TOR_SUICA_REQUIRE_DUO=0`` desliga."""
    return os.environ.get("TOR_SUICA_REQUIRE_DUO", "1") not in {"0", "false", "no"}


def mfa_enforced() -> bool:
    """Só dá para exigir Duo quando ele está realmente configurado."""
    return duo_required() and duo.auth_config() is not None


def registration_requires_approval() -> bool:
    """Aprovação manual de novas contas.

    Padrão: **não**. Quem se cadastra e confirma o Cisco Duo já pode entrar.
    ``TOR_SUICA_APPROVAL=1`` volta a exigir que um admin ative a conta.
    """
    return os.environ.get("TOR_SUICA_APPROVAL", "0") in {"1", "true", "yes"}


def _row_to_user(row: sqlite3.Row) -> dict:
    keys = row.keys()
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
        "role_label": db.role_label(row["role"]),
        "is_active": bool(row["is_active"]),
        "approval_pending": (
            bool(row["approval_pending"]) if "approval_pending" in keys else False
        ),
        "must_change_password": bool(row["must_change_password"]),
        "mfa_state": row["mfa_state"] if "mfa_state" in keys else "disabled",
        "mfa_verified_at": (
            row["mfa_verified_at"] if "mfa_verified_at" in keys else None
        ),
        "last_login_at": row["last_login_at"],
        "created_at": row["created_at"],
    }


def _insert_audit(
    conn: sqlite3.Connection,
    action: str,
    *,
    actor: dict | None = None,
    target: str | None = None,
    detail: str | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
    success: bool = True,
) -> None:
    """Insere auditoria na transação corrente do chamador."""
    conn.execute(
        "INSERT INTO audit_log "
        "(at, actor_id, actor_username, action, target, ip, user_agent, detail, success) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            db.utcnow(),
            actor["id"] if actor else None,
            actor["username"] if actor else None,
            action,
            target,
            ip,
            (user_agent or "")[:300] or None,
            detail,
            1 if success else 0,
        ),
    )


def record_audit(conn: sqlite3.Connection, action: str, **kwargs) -> None:
    """Auditoria autônoma (abre sua própria transação)."""
    with db.transaction(conn):
        _insert_audit(conn, action, **kwargs)


# ---------------------------------------------------------------------------
# Usuários
# ---------------------------------------------------------------------------

def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_user_by_username(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM users WHERE username = ?", (username.strip(),)
    ).fetchone()


def needs_setup(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"] == 0


def create_user(
    conn: sqlite3.Connection,
    username: str,
    email: str,
    password: str,
    *,
    role: str = "viewer",
    must_change_password: bool = False,
    is_active: bool = True,
    approval_pending: bool = False,
    mfa_state: str | None = None,
    audit_action: str = "user.create",
    source: str = "system",
    actor: dict | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
) -> dict:
    if role == "admin" and source != "system":
        raise AuthError(
            "admin_system_only",
            "contas admin so podem ser criadas pelo painel do sistema (manage.py)",
            403,
        )
    username = security.validate_username(username)
    email = security.validate_email(email)
    security.validate_password(password, username=username)
    if role not in ROLE_NAMES:
        raise security.PolicyError("perfil invalido")
    if source != "system":
        if role == "admin":
            raise AuthError(
                "admin_system_only",
                "contas admin so podem ser criadas pelo painel do sistema (manage.py)",
                403,
            )
        if actor and db.role_level(role) >= db.role_level(actor["role"]):
            raise AuthError(
                "forbidden",
                "seu perfil nao pode criar uma conta desse nivel",
                403,
            )
    if mfa_state is None:
        mfa_state = "pending" if duo_required() else "disabled"
    if mfa_state not in MFA_STATES:
        raise security.PolicyError("estado de MFA invalido")

    now = db.utcnow()
    password_hash = security.hash_password(password)
    try:
        with db.transaction(conn):
            cur = conn.execute(
                "INSERT INTO users "
                "(username, email, password_hash, role, is_active, "
                " approval_pending, must_change_password, password_changed_at, "
                " mfa_state, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    username,
                    email,
                    password_hash,
                    role,
                    1 if is_active else 0,
                    1 if approval_pending else 0,
                    1 if must_change_password else 0,
                    now,
                    mfa_state,
                    now,
                    now,
                ),
            )
            user_id = cur.lastrowid
            _insert_audit(
                conn,
                audit_action,
                actor=actor,
                target=username,
                detail=(
                    f"role={role} active={is_active} mfa={mfa_state} "
                    f"approval_pending={approval_pending}"
                ),
                ip=ip,
                user_agent=user_agent,
            )
    except sqlite3.IntegrityError as exc:
        if "users.username" in str(exc) or "idx_users_username" in str(exc):
            raise security.PolicyError("usuario ja existe") from exc
        if "users.email" in str(exc) or "idx_users_email" in str(exc):
            raise security.PolicyError("email ja cadastrado") from exc
        raise

    return _row_to_user(get_user_by_id(conn, user_id))


def registration_enabled() -> bool:
    return os.environ.get("TOR_SUICA_REGISTRATION", "1") not in {"0", "false", "no"}


def _maybe_auto_activate(conn: sqlite3.Connection, row) -> bool:
    """Libera uma conta do autocadastro já verificada.

    Só age quando a aprovação manual está desligada (padrão), a conta veio do
    autocadastro (``approval_pending=1``), não é admin e já cumpriu o segundo
    fator. Contas desativadas por um administrador têm ``approval_pending=0`` e
    continuam bloqueadas.
    """
    if not row["approval_pending"] or registration_requires_approval():
        return False
    if row["role"] == "admin":
        return False
    if mfa_enforced() and row["mfa_state"] != "active":
        return False
    now = db.utcnow()
    with db.transaction(conn):
        conn.execute(
            "UPDATE users SET is_active = 1, approval_pending = 0, "
            "updated_at = ? WHERE id = ?",
            (now, row["id"]),
        )
        _insert_audit(
            conn,
            "user.auto_activate",
            target=row["username"],
            detail="autocadastro verificado no Duo",
        )
    return True


def register_user(
    conn: sqlite3.Connection,
    username: str,
    email: str,
    password: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> dict:
    """Autocadastro.

    A conta nasce inativa e só passa a valer depois que a pessoa confirma o
    Cisco Duo. Com ``TOR_SUICA_APPROVAL=0`` (padrão) a confirmação já ativa a
    conta; com ``=1`` ela fica aguardando um administrador.

    O e-mail é obrigatório porque será usado no convite/recuperação do Duo.
    """
    if not registration_enabled():
        raise AuthError(
            "registration_disabled",
            "Cadastro de novas contas esta desativado neste servidor.",
            403,
        )
    duo_pending = duo_required()
    if duo_pending and not duo.auth_config():
        raise AuthError(
            "duo_not_configured",
            "O cadastro exige a verificacao em duas etapas (Cisco Duo), "
            "que ainda nao foi configurada neste servidor.",
            503,
        )

    initial_active = not duo_pending and not registration_requires_approval()
    user = create_user(
        conn,
        username,
        email,
        password,
        role="viewer",
        must_change_password=False,
        is_active=initial_active,
        approval_pending=not initial_active,
        mfa_state="pending" if duo_pending else "disabled",
        audit_action="auth.register",
        source="web",
        ip=ip,
        user_agent=user_agent,
    )
    # Registro do Duo por QR code: nada de link por e-mail. O QR é gerado aqui
    # e mostrado na tela; a conta só sai de "pending" depois do código/push.
    enroll = None
    enroll_error = ""
    if duo_pending:
        try:
            enroll = start_duo_qr(
                conn, user, allow_existing=False, ip=ip
            )
        except duo.DuoError as exc:
            enroll_error = str(exc)

    if enroll:
        warning = (
            "Conta criada. Escaneie o QR code com o Duo Mobile e informe o "
            "codigo de 6 digitos para ativar a segunda etapa."
        )
    elif duo_pending:
        warning = (
            "Conta criada, mas o QR code do Duo nao pode ser gerado"
            + (f" ({enroll_error})" if enroll_error else "")
            + ". Peca ao administrador para conferir a integracao do Duo."
        )
    else:
        warning = None
    user["duo_warning"] = warning
    user["duo_qr"] = enroll.get("qr") if enroll else None
    user["duo_qr_expires_in"] = enroll.get("expires_in") if enroll else None
    user["duo_qr_mode"] = enroll.get("mode") if enroll else None
    return user


def list_users(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM users ORDER BY username COLLATE NOCASE"
    ).fetchall()
    return [_row_to_user(r) for r in rows]


def update_user(
    conn: sqlite3.Connection,
    user_id: int,
    *,
    role: str | None = None,
    is_active: bool | None = None,
    password: str | None = None,
    must_change_password: bool | None = None,
    mfa_state: str | None = None,
    source: str = "system",
    actor: dict | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
) -> dict:
    row = get_user_by_id(conn, user_id)
    if not row:
        raise AuthError("not_found", "usuario nao encontrado", 404)
    if source != "system" and row["role"] == "admin":
        raise AuthError(
            "admin_system_only",
            "contas admin so podem ser alteradas pelo painel do sistema (manage.py)",
            403,
        )
    if role == "admin" and source != "system":
        raise AuthError(
            "admin_system_only",
            "nao e possivel promover contas a admin pelo painel web; "
            "use o painel do sistema (manage.py)",
            403,
        )
    if (
        source != "system"
        and actor
        and row["role"] != "admin"
        and db.role_level(row["role"]) >= db.role_level(actor["role"])
    ):
        raise AuthError(
            "forbidden",
            "seu perfil nao pode alterar uma conta desse nivel",
            403,
        )
    if role is not None and role not in ROLE_NAMES:
        raise security.PolicyError("perfil invalido")
    if mfa_state is not None and mfa_state not in MFA_STATES:
        raise security.PolicyError("estado de MFA invalido")
    if is_active is True and not row["is_active"]:
        if duo_required() and duo.configured() and row["mfa_state"] == "pending":
            raise AuthError(
                "mfa_pending",
                "a conta precisa concluir a verificacao Duo antes de ser ativada",
                403,
            )
    if is_active is False and row["role"] == "admin":
        # Não permite ficar sem nenhum admin ativo.
        active_admins = conn.execute(
            "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
            (user_id,),
        ).fetchone()["n"]
        if active_admins == 0:
            raise security.PolicyError("nao e possivel desativar o ultimo admin")
    if role is not None and role != "admin" and row["role"] == "admin":
        active_admins = conn.execute(
            "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
            (user_id,),
        ).fetchone()["n"]
        if active_admins == 0:
            raise security.PolicyError("nao e possivel remover o ultimo admin")

    fields = []
    values: list = []
    if role is not None:
        fields.append("role = ?")
        values.append(role)
    if is_active is not None:
        fields.append("is_active = ?")
        values.append(1 if is_active else 0)
        # Aprovada (ou desativada) por um administrador: não deixa mais o
        # login reativar sozinho.
        fields.append("approval_pending = 0")
    if must_change_password is not None:
        fields.append("must_change_password = ?")
        values.append(1 if must_change_password else 0)
    if password is not None:
        security.validate_password(password, username=row["username"])
        fields.extend(["password_hash = ?", "password_changed_at = ?"])
        values.extend([security.hash_password(password), db.utcnow()])
    if mfa_state is not None:
        fields.append("mfa_state = ?")
        values.append(mfa_state)
        if mfa_state == "active":
            fields.append("mfa_verified_at = COALESCE(mfa_verified_at, ?)")
            values.append(db.utcnow())
    if not fields:
        return _row_to_user(row)
    fields.append("updated_at = ?")
    values.append(db.utcnow())
    values.append(user_id)

    with db.transaction(conn):
        # `fields` só contém nomes de coluna fixos deste arquivo; os valores
        # continuam em placeholders (`?`), nunca interpolados.
        conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", values)
        if password is not None:
            # Troca de senha invalida todas as sessões antigas.
            conn.execute(
                "UPDATE sessions SET revoked_at = ? "
                "WHERE user_id = ? AND revoked_at IS NULL",
                (db.utcnow(), user_id),
            )
        if is_active is False:
            # Desativar a conta encerra imediatamente o acesso.
            conn.execute(
                "UPDATE sessions SET revoked_at = ? "
                "WHERE user_id = ? AND revoked_at IS NULL",
                (db.utcnow(), user_id),
            )
        _insert_audit(
            conn,
            "user.update",
            actor=actor,
            target=row["username"],
            detail=f"role={role!r} active={is_active!r} mfa={mfa_state!r} "
            f"password={'yes' if password else 'no'} source={source}",
            ip=ip,
            user_agent=user_agent,
        )
    return _row_to_user(get_user_by_id(conn, user_id))


def change_own_password(
    conn: sqlite3.Connection,
    user: dict,
    current_password: str,
    new_password: str,
    *,
    keep_token_hash: str | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
) -> None:
    row = get_user_by_id(conn, user["id"])
    if not row:
        raise AuthError("not_found", "usuario nao encontrado", 404)
    ok, _ = security.verify_password(row["password_hash"], current_password)
    if not ok:
        with db.transaction(conn):
            _insert_audit(
                conn, "auth.password_change", actor=user, target=user["username"],
                detail="senha atual incorreta", ip=ip, user_agent=user_agent,
                success=False,
            )
        raise AuthError("invalid_password", "senha atual incorreta", 400)
    security.validate_password(new_password, username=row["username"])
    if security.constant_time_equals(current_password, new_password):
        raise security.PolicyError("a nova senha deve ser diferente da atual")

    now = db.utcnow()
    new_hash = security.hash_password(new_password)
    with db.transaction(conn):
        conn.execute(
            "UPDATE users SET password_hash = ?, password_changed_at = ?, "
            "must_change_password = 0, failed_attempts = 0, locked_until = NULL, "
            "updated_at = ? WHERE id = ?",
            (new_hash, now, now, user["id"]),
        )
        if keep_token_hash:
            conn.execute(
                "UPDATE sessions SET revoked_at = ? "
                "WHERE user_id = ? AND revoked_at IS NULL AND token_hash != ?",
                (now, user["id"], keep_token_hash),
            )
        else:
            conn.execute(
                "UPDATE sessions SET revoked_at = ? "
                "WHERE user_id = ? AND revoked_at IS NULL",
                (now, user["id"]),
            )
        _insert_audit(
            conn, "auth.password_change", actor=user, target=user["username"],
            ip=ip, user_agent=user_agent,
        )


# ---------------------------------------------------------------------------
# Login / sessões
# ---------------------------------------------------------------------------

def authenticate_password(
    conn: sqlite3.Connection,
    username: str,
    password: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[dict, dict | None, dict | None]:
    """Valida a senha. Retorna (usuario, sessao, desafio_duo).

    Se o segundo fator for obrigatório, ``sessao`` é ``None`` e ``desafio_duo``
    traz o token que deve ser confirmado em ``/api/auth/login/duo``.
    """
    username = (username or "").strip()
    password = password or ""
    if not username or len(username) > 64 or not password:
        security.burn_password_check(password or "x")
        raise AuthError("invalid_credentials", "Usuario ou senha invalidos.")

    row = get_user_by_username(conn, username)
    now = db.utcnow()
    if row is None:
        security.burn_password_check(password)
        record_audit(
            conn, "auth.login", target=username[:64], detail="usuario inexistente",
            ip=ip, user_agent=user_agent, success=False,
        )
        raise AuthError("invalid_credentials", "Usuario ou senha invalidos.")

    if row["locked_until"] and row["locked_until"] > now:
        security.burn_password_check(password)
        record_audit(
            conn, "auth.login", actor=_row_to_user(row), target=row["username"],
            detail="conta bloqueada", ip=ip, user_agent=user_agent, success=False,
        )
        raise AuthError(
            "locked",
            f"Muitas tentativas. Tente novamente em ate {LOCK_MINUTES} minutos.",
            429,
        )

    ok, needs_rehash = security.verify_password(row["password_hash"], password)
    if not ok:
        new_failed = int(row["failed_attempts"]) + 1
        lock_until = (
            db.utc_after(minutes=LOCK_MINUTES)
            if new_failed >= MAX_FAILED_ATTEMPTS
            else None
        )
        with db.transaction(conn):
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ?, updated_at = ? "
                "WHERE id = ?",
                (new_failed, lock_until, now, row["id"]),
            )
            _insert_audit(
                conn, "auth.login", actor=_row_to_user(row), target=row["username"],
                detail=f"senha incorreta ({new_failed}/{MAX_FAILED_ATTEMPTS})",
                ip=ip, user_agent=user_agent, success=False,
            )
        raise AuthError("invalid_credentials", "Usuario ou senha invalidos.")

    if not row["is_active"]:
        if _maybe_auto_activate(conn, row):
            # Conta do autocadastro que confirmou o Duo: liberada agora.
            row = get_user_by_username(conn, row["username"])
        elif not (
            row["approval_pending"] and not registration_requires_approval()
        ):
            # Senha correta + conta bloqueada: diga o motivo real em vez de
            # fingir que o usuário não existe.
            record_audit(
                conn, "auth.login", actor=_row_to_user(row),
                target=row["username"], detail="conta inativa",
                ip=ip, user_agent=user_agent, success=False,
            )
            if mfa_enforced() and row["mfa_state"] != "active":
                message = (
                    "Senha correta, mas esta conta ainda nao concluiu o "
                    "registro no Cisco Duo. Abra a tela de cadastro, conclua "
                    "o registro pelo link do Duo e confirme o codigo."
                )
            else:
                message = (
                    "Senha correta, mas esta conta esta inativa. Peca a um "
                    "administrador para ativa-la no painel de usuarios."
                )
            raise AuthError(
                "account_inactive",
                message,
                403,
                {
                    "mfa_state": row["mfa_state"],
                    "approval_pending": bool(row["approval_pending"]),
                },
            )
        # Caso restante: autocadastro pendente com aprovação automática. Segue
        # para o desafio do Duo (ou para o link de registro), que é quem ativa
        # a conta no final.


    user = _row_to_user(row)
    with db.transaction(conn):
        if needs_rehash:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (security.hash_password(password), row["id"]),
            )
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL, updated_at = ? "
            "WHERE id = ?",
            (now, row["id"]),
        )

    if mfa_enforced() and row["mfa_state"] == "pending":
        state = _pending_duo_state(conn, row)
        if state["enrolled"]:
            # Já tem aparelho no Duo: basta confirmar o código/push. O login
            # bem-sucedido também marca a conta como verificada.
            challenge = create_mfa_challenge(conn, user, ip=ip)
            record_audit(
                conn, "auth.login", actor=user, target=row["username"],
                detail="senha ok; Duo pendente, pedindo codigo", ip=ip,
                user_agent=user_agent,
            )
            return user, None, challenge
        record_audit(
            conn, "auth.login", actor=user, target=row["username"],
            detail="senha ok; Duo ainda nao registrado; sessao restrita", ip=ip,
            user_agent=user_agent,
        )
        # Sessão restrita: o gate do painel só libera /api/duo/* (e a troca de
        # senha/logout) enquanto o MFA estiver pendente. Assim a própria pessoa
        # abre /duo e gera o QR code, sem link por e-mail e sem admin no meio.
        session = create_session(conn, user, ip=ip, user_agent=user_agent)
        return user, session, None

    if mfa_enforced() and row["mfa_state"] == "active":
        challenge = create_mfa_challenge(conn, user, ip=ip)
        record_audit(
            conn, "auth.login", actor=user, target=row["username"],
            detail="senha ok; aguardando Duo", ip=ip, user_agent=user_agent,
        )
        return user, None, challenge

    session = create_session(conn, user, ip=ip, user_agent=user_agent)
    with db.transaction(conn):
        conn.execute(
            "UPDATE users SET last_login_at = ?, last_login_ip = ?, updated_at = ? "
            "WHERE id = ?",
            (now, ip, now, row["id"]),
        )
        _insert_audit(
            conn, "auth.login", actor=user, target=row["username"],
            detail=(
                "login ok (mfa pendente)"
                if mfa_enforced() and row["mfa_state"] != "active"
                else "login ok"
            ),
            ip=ip, user_agent=user_agent,
        )
    return user, session, None


def authenticate(
    conn: sqlite3.Connection,
    username: str,
    password: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[dict, dict]:
    """Valida credenciais e cria sessão (sem interação com o Duo)."""
    user, session, challenge = authenticate_password(
        conn, username, password, ip=ip, user_agent=user_agent
    )
    if challenge is not None:
        raise AuthError(
            "mfa_required",
            "confirme o segundo fator (Cisco Duo) para entrar",
            401,
        )
    assert session is not None
    return user, session


def create_session(
    conn: sqlite3.Connection,
    user: dict,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> dict:
    token = security.new_token(32)
    csrf = security.new_token(32)
    now = db.utcnow()
    expires_at = db.utc_after(seconds=_session_ttl())
    with db.transaction(conn):
        conn.execute(
            "INSERT INTO sessions "
            "(token_hash, user_id, csrf_hash, created_at, expires_at, last_seen_at, ip, user_agent) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                security.token_hash(token),
                user["id"],
                security.token_hash(csrf),
                now,
                expires_at,
                now,
                ip,
                (user_agent or "")[:300] or None,
            ),
        )
        # Limpeza oportunista de sessões expiradas.
        conn.execute(
            "DELETE FROM sessions WHERE expires_at < ? OR "
            "(revoked_at IS NOT NULL AND revoked_at < ?)",
            (now, db.utc_after(hours=-24)),
        )
    return {
        "token": token,
        "csrf": csrf,
        "expires_at": expires_at,
        "max_age": _session_ttl(),
    }


def validate_session(
    conn: sqlite3.Connection,
    token: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> dict | None:
    if not token or len(token) > 200:
        return None
    th = security.token_hash(token)
    row = conn.execute(
        "SELECT s.id AS session_id, s.token_hash, s.csrf_hash, s.expires_at, "
        "       s.last_seen_at, s.revoked_at, "
        "       u.id AS id, u.id AS user_id, u.username, u.email, u.role, u.is_active, "
        "       u.approval_pending, u.must_change_password, u.last_login_at, u.created_at, "
        "       u.mfa_state, u.mfa_verified_at "
        "FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ?",
        (th,),
    ).fetchone()
    if not row:
        return None
    now = db.utcnow()
    idle_cutoff = db.utc_after(seconds=-_session_idle())
    if (
        row["revoked_at"]
        or row["expires_at"] <= now
        or row["last_seen_at"] < idle_cutoff
        or not row["is_active"]
    ):
        with db.transaction(conn):
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now, row["session_id"]),
            )
        return None

    # Atualiza last_seen no máximo 1x/minuto para reduzir escrita.
    if row["last_seen_at"] < db.utc_after(seconds=-60):
        conn.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
            (now, row["session_id"]),
        )

    user = _row_to_user(row)
    return {
        "session_id": row["session_id"],
        "token_hash": th,
        "csrf_hash": row["csrf_hash"],
        "expires_at": row["expires_at"],
        "user": user,
        "permissions": permissions_for(conn, user["role"]),
    }


def revoke_session(conn: sqlite3.Connection, token: str) -> bool:
    if not token:
        return False
    cur = conn.execute(
        "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
        (db.utcnow(), security.token_hash(token)),
    )
    return cur.rowcount > 0


def permissions_for(conn: sqlite3.Connection, role: str) -> set[str]:
    rows = conn.execute(
        "SELECT permission FROM role_permissions WHERE role = ?", (role,)
    ).fetchall()
    return {r["permission"] for r in rows}


def roles_info(conn: sqlite3.Connection) -> list[dict]:
    """Descreve os três níveis para a interface (rótulo, nível, permissões)."""
    result = []
    for role in sorted(ROLE_NAMES, key=db.role_level, reverse=True):
        result.append(
            {
                "id": role,
                "label": db.role_label(role),
                "level": db.role_level(role),
                "permissions": sorted(permissions_for(conn, role)),
            }
        )
    return result


# ---------------------------------------------------------------------------
# Cisco Duo: registro e recuperação
# ---------------------------------------------------------------------------

def get_duo_enrollment(conn: sqlite3.Connection, user_id: int):
    return conn.execute(
        "SELECT * FROM duo_enrollments WHERE user_id = ?", (user_id,)
    ).fetchone()


def upsert_duo_enrollment(
    conn: sqlite3.Connection,
    user_id: int,
    *,
    phone_e164: str | None = None,
    email: str | None = None,
    status: str = "pending",
    duo_user_id: str | None = None,
    duo_username: str | None = None,
    last_error: str | None = None,
    actor: dict | None = None,
    ip: str | None = None,
) -> None:
    now = db.utcnow()
    with db.transaction(conn):
        conn.execute(
            "INSERT INTO duo_enrollments "
            "(user_id, duo_user_id, duo_username, phone_e164, email, status, "
            " last_error, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET "
            "  duo_user_id = COALESCE(excluded.duo_user_id, duo_enrollments.duo_user_id), "
            "  duo_username = COALESCE(excluded.duo_username, duo_enrollments.duo_username), "
            "  phone_e164 = COALESCE(excluded.phone_e164, duo_enrollments.phone_e164), "
            "  email = COALESCE(excluded.email, duo_enrollments.email), "
            "  status = excluded.status, last_error = excluded.last_error, "
            "  updated_at = excluded.updated_at",
            (
                user_id, duo_user_id, duo_username, phone_e164, email, status,
                last_error, now, now,
            ),
        )
        _insert_audit(
            conn, "duo.enroll", actor=actor, target=str(user_id),
            detail=f"status={status} error={last_error or '-'}", ip=ip,
        )


def invite_duo(
    conn: sqlite3.Connection,
    user: dict,
    *,
    actor: dict | None = None,
    ip: str | None = None,
    valid_secs: int = 3600,
) -> dict:
    """Cria/atualiza o usuário no Duo e envia o convite por e-mail."""
    if not duo.admin_config():
        raise duo.DuoNotConfigured("Admin API do Duo nao configurada")
    try:
        result = duo.enroll_user(
            user["username"], user["email"], valid_secs=valid_secs
        )
    except duo.DuoError as exc:
        upsert_duo_enrollment(
            conn, user["id"], email=user["email"], status="error",
            duo_username=user["username"], last_error=str(exc)[:300],
            actor=actor, ip=ip,
        )
        raise
    response = result.get("response") or {}
    if isinstance(response, str):
        # O Duo devolve o id direto em algumas versoes da Admin API.
        duo_user_id = response or None
    elif isinstance(response, dict):
        duo_user_id = str(response.get("user_id") or "") or None
    else:
        duo_user_id = None
    upsert_duo_enrollment(
        conn, user["id"], email=user["email"], status="pending",
        duo_user_id=duo_user_id, duo_username=user["username"],
        actor=actor, ip=ip,
    )
    with db.transaction(conn):
        # Contas que ainda não tinham MFA passam a aguardar a confirmação.
        conn.execute(
            "UPDATE users SET mfa_state = 'pending', updated_at = ? "
            "WHERE id = ? AND mfa_state = 'disabled'",
            (db.utcnow(), user["id"]),
        )
    return {"user_id": duo_user_id, "email": user["email"]}


_DUO_PENDING: dict[int, dict] = {}
_DUO_PENDING_LOCK = threading.Lock()


def start_duo_qr(
    conn: sqlite3.Connection,
    user_row,
    *,
    valid_secs: int = 600,
    allow_existing: bool = True,
    actor: dict | None = None,
    ip: str | None = None,
) -> dict:
    """Gera o QR code de registro e guarda o código de ativação no servidor.

    ``allow_existing=False`` é usado no cadastro: se o username já existir no
    Duo, a operação falha em vez de entregar o QR de outra conta.
    """
    username = _duo_username(conn, user_row)
    if allow_existing:
        info = duo.enroll_qr(username, valid_secs=valid_secs)
    else:
        info = duo.enroll_new(username, valid_secs=valid_secs)

    with _DUO_PENDING_LOCK:
        _DUO_PENDING[int(user_row["id"])] = {
            "user_id": str(info.get("user_id") or ""),
            "activation_code": str(info.get("activation_code") or ""),
            "phone_id": info.get("phone_id"),
            "base_activated": str(info.get("base_activated") or ""),
            "mode": info.get("mode"),
            "started_at": db.utcnow(),
            "expires_at": db.utc_after(seconds=valid_secs),
        }

    # Um QR novo não desfaz o registro que já existe: só quem ainda não
    # concluiu o segundo fator fica "pending" no banco local.
    current = get_duo_enrollment(conn, user_row["id"])
    ja_ativo = (current and current["status"] == "active") or (
        user_row["mfa_state"] == "active"
    )
    status = "active" if ja_ativo else "pending"
    upsert_duo_enrollment(
        conn, user_row["id"],
        duo_user_id=str(info.get("user_id") or "") or None,
        duo_username=username,
        email=user_row["email"] or None,
        status=status,
        actor=actor, ip=ip,
    )

    public = {k: v for k, v in info.items() if k != "activation_code"}
    public["username"] = username
    return public


def pending_duo_qr(user_id: int) -> dict | None:
    with _DUO_PENDING_LOCK:
        return _DUO_PENDING.get(int(user_id))


def _phone_activation_changed(user_id: str, phone_id: str, baseline: str) -> bool:
    if not phone_id or not user_id:
        return False
    try:
        return duo.activation_changed(user_id, phone_id, baseline)
    except duo.DuoError:
        return False


def poll_duo_enrollment(conn: sqlite3.Connection, user_row) -> dict:
    """Diz se o QR já foi escaneado e se o aparelho já gera código.

    Usa duas fontes: ``/auth/v2/enroll_status`` (quando temos o código de
    ativação) e ``/auth/v2/preauth`` (fonte de verdade do Duo). Também consulta
    a Admin API para o modo de reativação de telefone existente.
    """
    user_id = int(user_row["id"])
    enrollment = get_duo_enrollment(conn, user_id)
    pending = pending_duo_qr(user_id)
    duo_username = _duo_username(conn, user_row)
    state = {
        "activated": False,
        "state": "waiting",
        "mode": pending.get("mode") if pending else None,
        "devices": [],
        "mobile_otp": False,
        "preauth_result": None,
        "expires_at": pending.get("expires_at") if pending else None,
        "error": None,
    }

    confirmed = False
    if pending and pending.get("mode") == "enroll" and pending.get("activation_code"):
        try:
            status = duo.enrollment_status(
                pending["user_id"], pending["activation_code"]
            )
        except duo.DuoError as exc:
            state["error"] = str(exc)[:220]
        else:
            if status == "success":
                confirmed = True
            elif status == "invalid":
                state["state"] = "expired"

    if not confirmed and pending and pending.get("phone_id"):
        confirmed = _phone_activation_changed(
            pending["user_id"], pending["phone_id"], pending["base_activated"]
        )

    try:
        response = duo.preauth_response(duo_username)
    except duo.DuoError as exc:
        state["error"] = state["error"] or str(exc)[:220]
    else:
        devices = response.get("devices") or []
        state["preauth_result"] = response.get("result")
        state["devices"] = [
            {
                "device": d.get("device"),
                "name": d.get("display_name") or d.get("type") or "",
                "capabilities": d.get("capabilities") or [],
            }
            for d in devices
        ]
        state["mobile_otp"] = any(
            "mobile_otp" in (d.get("capabilities") or []) for d in devices
        )
        if response.get("result") == "auth" and devices:
            confirmed = True

    state["activated"] = bool(confirmed)
    if confirmed and state["state"] == "waiting":
        state["state"] = "scanned"
    if state["state"] == "scanned" and not state["mobile_otp"]:
        state["state"] = "scanned_no_passcode"

    if confirmed and enrollment is not None and enrollment["status"] != "active":
        now = db.utcnow()
        with db.transaction(conn):
            conn.execute(
                "UPDATE duo_enrollments SET status = 'active', "
                "enrolled_at = COALESCE(enrolled_at, ?), last_error = NULL, "
                "updated_at = ? WHERE user_id = ?",
                (now, now, user_id),
            )
            _insert_audit(
                conn, "duo.enrolled", target=user_row["username"],
                detail=f"QR confirmado ({state['mode'] or 'preauth'})",
            )
        state["enrollment_status"] = "active"
    else:
        state["enrollment_status"] = enrollment["status"] if enrollment else None
    return state


def sync_duo(conn: sqlite3.Connection) -> dict:
    """Reconcilia o banco do painel com o banco de usuários do Duo.

    Lê (somente leitura) ``/admin/v1/users`` e os telefones de cada usuário e
    atualiza ``duo_enrollments``. Também ativa o MFA local de quem já está
    registrado e com aparelho ativado no Duo. Nunca apaga contas locais.
    """
    if not duo.admin_config():
        raise duo.DuoNotConfigured("Admin API do Duo nao configurada")
    snapshot = duo.duo_snapshot()
    rows = conn.execute(
        "SELECT * FROM users ORDER BY username COLLATE NOCASE"
    ).fetchall()
    now = db.utcnow()
    summary = {
        "duo_users": len(snapshot),
        "linked": 0,
        "activated": 0,
        "missing": [],
        "orphans": [],
        "phones": 0,
    }
    seen: set[str] = set()

    for row in rows:
        username = str(row["username"])
        entry = snapshot.get(username.lower())
        seen.add(username.lower())
        enrollment = get_duo_enrollment(conn, row["id"])
        if entry is None:
            if enrollment and enrollment["status"] in ("active", "pending"):
                upsert_duo_enrollment(
                    conn, row["id"], status="error",
                    last_error="conta nao encontrada no Duo",
                )
            summary["missing"].append(username)
            continue

        phones = entry.get("phones") or []
        summary["phones"] += len(phones)
        # ``is_enrolled`` é a fonte de verdade do Duo: o campo ``activated``
        # do telefone fica falso enquanto um novo QR de reativação está aberto.
        registered = bool(entry.get("is_enrolled"))
        status = "active" if registered else "pending"
        upsert_duo_enrollment(
            conn, row["id"],
            duo_user_id=entry.get("user_id"),
            duo_username=entry.get("username") or username,
            email=entry.get("email") or row["email"],
            status=status,
        )
        summary["linked"] += 1
        if registered and row["mfa_state"] == "pending":
            with db.transaction(conn):
                conn.execute(
                    "UPDATE users SET mfa_state = 'active', updated_at = ? "
                    "WHERE id = ? AND mfa_state = 'pending'",
                    (now, row["id"]),
                )
                conn.execute(
                    "UPDATE duo_enrollments SET status = 'active', "
                    "enrolled_at = COALESCE(enrolled_at, ?), updated_at = ? "
                    "WHERE user_id = ?",
                    (now, now, row["id"]),
                )
                _insert_audit(
                    conn, "duo.sync", target=username,
                    detail="MFA ativado: aparelho ativo no Duo",
                )
            summary["activated"] += 1

    for key in snapshot:
        if key not in seen:
            summary["orphans"].append(snapshot[key]["username"])
    return summary


def mark_mfa_verified(conn: sqlite3.Connection, user_id: int) -> None:
    now = db.utcnow()
    with db.transaction(conn):
        conn.execute(
            "UPDATE users SET mfa_state = 'active', "
            "mfa_verified_at = COALESCE(mfa_verified_at, ?), updated_at = ? "
            "WHERE id = ?",
            (now, now, user_id),
        )
        conn.execute(
            "UPDATE duo_enrollments SET status = 'active', "
            "enrolled_at = COALESCE(enrolled_at, ?), last_verified_at = ?, "
            "last_error = NULL, updated_at = ? WHERE user_id = ?",
            (now, now, now, user_id),
        )


def mark_duo_active(conn: sqlite3.Connection, user_id: int) -> None:
    """Compatibilidade: registro Duo confirmado = MFA ativo."""
    mark_mfa_verified(conn, user_id)


def create_mfa_challenge(
    conn: sqlite3.Connection,
    user: dict,
    *,
    ip: str | None = None,
) -> dict:
    token = security.new_token(32)
    now = db.utcnow()
    expires_at = db.utc_after(seconds=MFA_CHALLENGE_TTL_SECONDS)
    with db.transaction(conn):
        conn.execute(
            "DELETE FROM mfa_challenges WHERE expires_at < ? OR "
            "(used_at IS NOT NULL AND used_at < ?)",
            (now, db.utc_after(hours=-24)),
        )
        conn.execute(
            "INSERT INTO mfa_challenges "
            "(user_id, token_hash, created_at, expires_at, ip) "
            "VALUES (?, ?, ?, ?, ?)",
            (user["id"], security.token_hash(token), now, expires_at, ip),
        )
    return {
        "token": token,
        "expires_at": expires_at,
        "expires_in": MFA_CHALLENGE_TTL_SECONDS,
    }


def _duo_username(conn: sqlite3.Connection, user_row) -> str:
    enrollment = get_duo_enrollment(conn, user_row["id"])
    if enrollment and enrollment["duo_username"]:
        return enrollment["duo_username"]
    return user_row["username"]


def _pending_duo_state(conn: sqlite3.Connection, user_row) -> dict:
    """Descobre se a conta pendente já tem dispositivo no Duo.

    ``preauth`` devolve ``result=auth`` quando o usuário já pode confirmar
    código/push e ``result=enroll`` quando ainda precisa se registrar.
    """
    state = {"enrolled": False, "link": None, "error": None}
    if not duo.auth_config():
        return state
    try:
        result = duo.preauth(_duo_username(conn, user_row))
    except duo.DuoError as exc:
        state["error"] = str(exc)[:220]
        return state
    response = result.get("response") or {}
    state["enrolled"] = response.get("result") == "auth"
    url = str(response.get("enroll_portal_url") or "")
    if url.startswith("https://"):
        state["link"] = url
    return state


def _audit_mfa_failure(
    conn, action: str, row, detail: str, ip, user_agent
) -> None:
    record_audit(
        conn, action, actor={"id": row["id"], "username": row["username"]},
        target=row["username"], detail=detail[:300], ip=ip,
        user_agent=user_agent, success=False,
    )


def _duo_auth_error(exc: duo.DuoError) -> AuthError:
    """Traduz erros do Duo para mensagens úteis na tela."""
    text = str(exc)
    if "40002" in text and "username" in text:
        return AuthError(
            "duo_not_enrolled",
            "este usuario ainda nao esta registrado no Cisco Duo. Peca ao "
            "administrador para enviar o link de registro do Duo e tente de "
            "novo.",
            409,
        )
    if any(code in text for code in ("40102", "40103", "40301")):
        return AuthError(
            "duo_config",
            "o Duo recusou as credenciais do painel. Confira DUO_IKEY/DUO_SKEY "
            "(e se a aplicacao e do tipo Auth API) no panel.env.",
            502,
        )
    if "timeout" in text.lower():
        return AuthError(
            "duo_timeout", "o Duo demorou para responder. Tente novamente.", 504
        )
    detail = text.splitlines()[0][:220] if text else "sem detalhe"
    return AuthError(
        "duo_error", f"falha ao falar com o Duo: {detail}", 502
    )


def _deny_message(status_msg: str) -> str:
    msg = "Codigo ou push do Duo recusado."
    if status_msg:
        msg += f" Duo: {status_msg}."
    msg += (
        " Use o codigo do app Duo Mobile desta conta. Se o app nao mostra um "
        "codigo de 6 digitos, o aparelho foi ativado apenas para push: use "
        "'Enviar push' ou reative o aparelho no painel do Duo e escaneie o QR "
        "de novo. Codigo de outro autenticador (Google/Microsoft) nao vale."
    )
    return msg


def complete_login_challenge(
    conn: sqlite3.Connection,
    challenge: str,
    *,
    passcode: str = "",
    push: bool = False,
    ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[dict, dict]:
    """Confirma o segundo fator e só então cria a sessão."""
    now = db.utcnow()
    row = conn.execute(
        "SELECT c.id AS challenge_id, c.attempts AS challenge_attempts, "
        "       c.ip AS challenge_ip, u.* "
        "FROM mfa_challenges c JOIN users u ON u.id = c.user_id "
        "WHERE c.token_hash = ? AND c.used_at IS NULL AND c.expires_at > ?",
        (security.token_hash(challenge or ""), now),
    ).fetchone()
    if not row:
        raise AuthError(
            "invalid_challenge",
            "Verificacao expirada ou invalida. Faca login novamente.",
            401,
        )
    if row["challenge_ip"] and ip and row["challenge_ip"] != ip:
        raise AuthError(
            "invalid_challenge",
            "Verificacao expirada ou invalida. Faca login novamente.",
            401,
        )
    if row["challenge_attempts"] >= MFA_MAX_ATTEMPTS:
        with db.transaction(conn):
            conn.execute(
                "UPDATE mfa_challenges SET used_at = ? WHERE id = ?",
                (now, row["challenge_id"]),
            )
        raise AuthError(
            "too_many_attempts",
            "Muitas tentativas de codigo. Faca login novamente.",
            429,
        )
    if not row["is_active"]:
        # Autocadastro pendente: o próprio Duo conclui a ativação.
        if not (row["approval_pending"] and not registration_requires_approval()):
            raise AuthError("invalid_challenge", "Conta indisponivel.", 401)

    duo_username = _duo_username(conn, row)
    try:
        allowed, result, status_msg = duo.verify_detail(
            duo_username, passcode=passcode, push=push
        )
    except duo.DuoError as exc:
        with db.transaction(conn):
            conn.execute(
                "UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = ?",
                (row["challenge_id"],),
            )
            _insert_audit(
                conn, "auth.login_duo", target=row["username"],
                detail=f"erro Duo: {exc}"[:300], ip=ip,
                user_agent=user_agent, success=False,
            )
        raise _duo_auth_error(exc) from exc
    if not allowed:
        with db.transaction(conn):
            conn.execute(
                "UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = ?",
                (row["challenge_id"],),
            )
            _insert_audit(
                conn, "auth.login_duo", target=row["username"],
                detail=f"duo {result} {status_msg}".strip()[:300], ip=ip,
                user_agent=user_agent, success=False,
            )
        raise AuthError("invalid_code", _deny_message(status_msg), 401)

    user = _row_to_user(row)
    if row["mfa_state"] == "pending":
        # Quem já tinha dispositivo mas ainda não tinha confirmado passa a
        # contar como verificado depois do primeiro login com Duo.
        mark_mfa_verified(conn, row["id"])
        user["mfa_state"] = "active"
    if not row["is_active"] and _maybe_auto_activate(
        conn, get_user_by_id(conn, row["id"])
    ):
        user["is_active"] = True
        user["approval_pending"] = False
    session = create_session(conn, user, ip=ip, user_agent=user_agent)
    with db.transaction(conn):
        conn.execute(
            "UPDATE mfa_challenges SET used_at = ? WHERE id = ?",
            (now, row["challenge_id"]),
        )
        conn.execute(
            "UPDATE users SET last_login_at = ?, last_login_ip = ?, "
            "failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
            (now, ip, now, row["id"]),
        )
        conn.execute(
            "UPDATE duo_enrollments SET last_verified_at = ?, updated_at = ? "
            "WHERE user_id = ?",
            (now, now, row["id"]),
        )
        _insert_audit(
            conn, "auth.login_duo", actor=user, target=row["username"],
            detail=f"duo {result}; segundo fator ok", ip=ip,
            user_agent=user_agent,
        )
    return user, session


def verify_registration_duo(
    conn: sqlite3.Connection,
    username: str,
    *,
    passcode: str = "",
    push: bool = False,
    ip: str | None = None,
    user_agent: str | None = None,
) -> dict:
    """Confirma o Duo de uma conta recém-criada (antes da aprovação)."""
    if not duo.configured():
        raise DuoNotConfiguredError()
    row = get_user_by_username(conn, username or "")
    if not row:
        raise AuthError(
            "invalid_registration", "Registro invalido ou expirado.", 400
        )
    if row["mfa_state"] == "active":
        return _row_to_user(row)

    duo_username = _duo_username(conn, row)
    try:
        allowed, result, status_msg = duo.verify_detail(
            duo_username, passcode=passcode, push=push
        )
    except duo.DuoError as exc:
        with db.transaction(conn):
            _insert_audit(
                conn, "auth.register_verify", target=row["username"],
                detail=f"erro Duo: {exc}"[:300], ip=ip,
                user_agent=user_agent, success=False,
            )
        raise _duo_auth_error(exc) from exc
    if not allowed:
        _audit_mfa_failure(
            conn, "auth.register_verify", row,
            f"duo {result} {status_msg}".strip(), ip, user_agent,
        )
        raise AuthError("invalid_code", _deny_message(status_msg), 401)

    mark_mfa_verified(conn, row["id"])
    _maybe_auto_activate(conn, get_user_by_id(conn, row["id"]))
    record_audit(
        conn, "auth.register_verify", target=row["username"],
        detail="duo allow; segundo fator confirmado", ip=ip,
        user_agent=user_agent,
    )
    return _row_to_user(get_user_by_id(conn, row["id"]))


def resend_registration_invite(
    conn: sqlite3.Connection,
    username: str,
    *,
    ip: str | None = None,
) -> dict | None:
    """Gera um QR code novo para uma conta pendente.

    Devolve ``None`` quando a conta não existe ou já está ativa, para a API
    responder de forma genérica.
    """
    row = get_user_by_username(conn, username or "")
    if not row or row["mfa_state"] == "active":
        return None
    try:
        return start_duo_qr(conn, row, allow_existing=True, ip=ip)
    except duo.DuoError:
        return None


def start_recovery(
    conn: sqlite3.Connection,
    username: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> str:
    """Cria um pedido de recuperação. Resposta é sempre genérica.

    Retorna um token de uso único. Se o usuário não existir ou não tiver Duo
    ativo, o token não é persistido (e portanto não funciona), mas o formato da
    resposta é o mesmo para não revelar quais contas existem.
    """
    if not duo.configured():
        raise DuoNotConfiguredError()
    token = security.new_token(32)
    row = get_user_by_username(conn, username or "")
    if row and row["is_active"]:
        enrollment = get_duo_enrollment(conn, row["id"])
        if enrollment and enrollment["status"] == "active":
            now = db.utcnow()
            with db.transaction(conn):
                conn.execute(
                    "INSERT INTO recovery_requests "
                    "(user_id, token_hash, status, requested_at, expires_at, ip) "
                    "VALUES (?, ?, 'pending', ?, ?, ?)",
                    (
                        row["id"],
                        security.token_hash(token),
                        now,
                        db.utc_after(minutes=RECOVERY_TTL_MINUTES),
                        ip,
                    ),
                )
                _insert_audit(
                    conn, "auth.recovery_start", target=row["username"],
                    ip=ip, user_agent=user_agent,
                )
    return token


class DuoNotConfiguredError(AuthError):
    def __init__(self) -> None:
        super().__init__(
            "duo_not_configured",
            "Recuperacao por Duo ainda nao configurada neste servidor.",
            503,
        )


def verify_recovery(
    conn: sqlite3.Connection,
    token: str,
    passcode: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> None:
    if not duo.configured():
        raise DuoNotConfiguredError()
    now = db.utcnow()
    request = conn.execute(
        "SELECT r.*, u.username, u.is_active "
        "FROM recovery_requests r JOIN users u ON u.id = r.user_id "
        "WHERE r.token_hash = ? AND r.status = 'pending' AND r.expires_at > ?",
        (security.token_hash(token or ""), now),
    ).fetchone()
    if not request:
        raise AuthError("invalid_recovery", "Pedido de recuperacao invalido ou expirado.", 400)

    enrollment = get_duo_enrollment(conn, request["user_id"])
    if not enrollment or enrollment["status"] != "active":
        raise AuthError("invalid_recovery", "Pedido de recuperacao invalido ou expirado.", 400)

    duo_username = enrollment["duo_username"] or request["username"]
    try:
        allowed = duo.verify_passcode(duo_username, passcode or "")
    except duo.DuoError as exc:
        with db.transaction(conn):
            conn.execute(
                "UPDATE duo_enrollments SET last_error = ?, updated_at = ? WHERE user_id = ?",
                (str(exc)[:300], db.utcnow(), request["user_id"]),
            )
            _insert_audit(
                conn, "auth.recovery_verify", target=request["username"],
                detail=str(exc)[:300], ip=ip, user_agent=user_agent, success=False,
            )
        raise _duo_auth_error(exc) from exc
    if not allowed:
        with db.transaction(conn):
            _insert_audit(
                conn, "auth.recovery_verify", target=request["username"],
                detail="codigo recusado", ip=ip, user_agent=user_agent, success=False,
            )
        raise AuthError("invalid_code", "Codigo Duo invalido.", 401)

    with db.transaction(conn):
        conn.execute(
            "UPDATE recovery_requests SET status = 'verified', duo_verified_at = ?, "
            "expires_at = ? WHERE id = ? AND status = 'pending'",
            (now, db.utc_after(minutes=RECOVERY_TTL_MINUTES), request["id"]),
        )
        conn.execute(
            "UPDATE duo_enrollments SET last_verified_at = ?, updated_at = ? WHERE user_id = ?",
            (now, now, request["user_id"]),
        )
        _insert_audit(
            conn, "auth.recovery_verify", target=request["username"],
            detail="duo allow", ip=ip, user_agent=user_agent,
        )


def complete_recovery(
    conn: sqlite3.Connection,
    token: str,
    new_password: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> None:
    now = db.utcnow()
    request = conn.execute(
        "SELECT r.*, u.username FROM recovery_requests r "
        "JOIN users u ON u.id = r.user_id "
        "WHERE r.token_hash = ? AND r.status = 'verified' AND r.expires_at > ?",
        (security.token_hash(token or ""), now),
    ).fetchone()
    if not request:
        raise AuthError("invalid_recovery", "Recuperacao invalida ou expirada.", 400)
    security.validate_password(new_password, username=request["username"])
    new_hash = security.hash_password(new_password)
    with db.transaction(conn):
        cur = conn.execute(
            "UPDATE recovery_requests SET status = 'used', used_at = ? "
            "WHERE id = ? AND status = 'verified'",
            (now, request["id"]),
        )
        if cur.rowcount != 1:
            raise AuthError("invalid_recovery", "Recuperacao invalida ou expirada.", 400)
        conn.execute(
            "UPDATE users SET password_hash = ?, password_changed_at = ?, "
            "must_change_password = 0, failed_attempts = 0, locked_until = NULL, "
            "updated_at = ? WHERE id = ?",
            (new_hash, now, now, request["user_id"]),
        )
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (now, request["user_id"]),
        )
        _insert_audit(
            conn, "auth.recovery_complete", target=request["username"],
            ip=ip, user_agent=user_agent,
        )


def list_audit(conn: sqlite3.Connection, limit: int = 100) -> list[dict]:
    limit = max(1, min(int(limit), 500))
    rows = conn.execute(
        "SELECT id, at, actor_username, action, target, ip, detail, success "
        "FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]
