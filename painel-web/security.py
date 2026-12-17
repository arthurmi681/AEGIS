# -*- coding: utf-8 -*-
"""Primitivas de segurança: Argon2id, tokens, CSRF e rate limit.

Senhas: Argon2id (argon2-cffi) com parâmetros explícitos. O hash resultante
tem o formato ``$argon2id$v=19$m=65536,t=3,p=4$...`` e inclui salt aleatório,
portanto duas senhas iguais geram hashes diferentes.

Tokens de sessão/recuperação: gerados com ``secrets`` (CSPRNG) e guardados no
banco somente como SHA-256. Quem ler o banco não consegue se passar por um
usuário logado.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import threading
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Parâmetros recomendados pela OWASP (Argon2id): 64 MiB, 3 iterações, 4 lanes.
# Podem ser ajustados por variável de ambiente sem mudar o formato do hash.
HASHER = PasswordHasher(
    time_cost=int(os.environ.get("TOR_SUICA_ARGON_TIME", "3")),
    memory_cost=int(os.environ.get("TOR_SUICA_ARGON_MEMORY", "65536")),
    parallelism=int(os.environ.get("TOR_SUICA_ARGON_PARALLELISM", "4")),
    hash_len=32,
    salt_len=16,
)

# Hash descartável usado para gastar o mesmo tempo quando o usuário não existe
# (evita descobrir contas válidas medindo o tempo da resposta).
_DUMMY_HASH = HASHER.hash("dummy-password-used-only-for-timing")

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

MIN_PASSWORD_LEN = 12
MAX_PASSWORD_BYTES = 1024

COMMON_PASSWORDS = {
    "password", "password123", "123456789012", "qwertyuiopas",
    "senha123456789", "administrador", "adminadmin123",
}


class PolicyError(ValueError):
    """Senha/usuário/e-mail fora da política."""


def hash_password(password: str) -> str:
    if not isinstance(password, str):
        raise PolicyError("senha invalida")
    return HASHER.hash(password)


def verify_password(stored_hash: str, password: str) -> tuple[bool, bool]:
    """Retorna (senha_ok, precisa_rehash). Nunca levanta em senha errada."""
    try:
        HASHER.verify(stored_hash, password)
        return True, HASHER.check_needs_rehash(stored_hash)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, False


def burn_password_check(password: str) -> None:
    """Gasta tempo equivalente à verificação para usuário inexistente."""
    try:
        HASHER.verify(_DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


def validate_username(username: str) -> str:
    if not isinstance(username, str):
        raise PolicyError("usuario invalido")
    username = username.strip()
    if not USERNAME_RE.match(username):
        raise PolicyError(
            "usuario deve ter 3-64 caracteres: letras, numeros, ponto, hifen ou _"
        )
    return username


def validate_email(email: str) -> str:
    if not isinstance(email, str):
        raise PolicyError("email invalido")
    email = email.strip()
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise PolicyError("email invalido")
    return email


def validate_password(password: str, *, username: str | None = None) -> str:
    if not isinstance(password, str):
        raise PolicyError("senha invalida")
    if len(password) < MIN_PASSWORD_LEN:
        raise PolicyError(f"a senha precisa ter pelo menos {MIN_PASSWORD_LEN} caracteres")
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise PolicyError("senha muito longa")
    if password.lower() in COMMON_PASSWORDS:
        raise PolicyError("senha muito comum; escolha outra")
    if username and username.lower() in password.lower():
        raise PolicyError("a senha nao pode conter o nome de usuario")
    classes = sum((
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ))
    if classes < 3:
        raise PolicyError(
            "use ao menos 3 tipos: minuscula, maiuscula, numero e simbolo"
        )
    return password


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


class RateLimiter:
    """Janela deslizante em memória, protegida por lock.

    Simples de propósito: o painel é loopback e um único processo. Serve para
    frear força bruta; o bloqueio persistente fica na tabela users.
    """

    def __init__(self) -> None:
        self._events: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, *, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            events = [t for t in self._events.get(key, []) if t >= cutoff]
            if len(events) >= limit:
                self._events[key] = events
                return False
            events.append(now)
            self._events[key] = events
            # Poda oportunista para não crescer sem limite.
            if len(self._events) > 4096:
                for k in [k for k, v in self._events.items() if not v or v[-1] < cutoff]:
                    self._events.pop(k, None)
            return True

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)

    def clear(self) -> None:
        """Zera a janela (usado em testes e ao trocar de configuração)."""
        with self._lock:
            self._events.clear()


LOGIN_LIMITER = RateLimiter()
RECOVERY_LIMITER = RateLimiter()
