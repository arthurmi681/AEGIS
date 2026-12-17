# -*- coding: utf-8 -*-
"""Camada de banco de dados do painel tor-suica.

Decisões de segurança aplicadas aqui:

* SQLite em modo WAL (leitura e escrita concorrentes, menos "database is locked").
* Todas as consultas usam prepared statements (placeholders ``?``); nunca há
  concatenação de valores na string SQL.
* Operações que mudam mais de uma linha usam transação explícita
  (``BEGIN IMMEDIATE`` / ``COMMIT`` / ``ROLLBACK``).
* O arquivo do banco, o diretório e os arquivos auxiliares (-wal/-shm) ficam
  com permissões restritas (0700 no diretório, 0600 nos arquivos), invisíveis
  para outros usuários do Linux.
* Backup consistente via API de backup do SQLite e criptografado com
  AES-256-GCM; a chave fica em arquivo separado 0600.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

DB_ENV = "TOR_SUICA_DB"
BACKUP_DIR_ENV = "TOR_SUICA_BACKUP_DIR"
BACKUP_KEY_ENV = "TOR_SUICA_BACKUP_KEY"

# Tudo fica dentro da pasta do projeto (painel-web/data): banco, backups e a
# chave de backup. Nada em /var/lib ou /etc. O diretório nasce 0700 e os
# arquivos 0600.
PANEL_DIR = Path(__file__).resolve().parent
DATA_DIR = PANEL_DIR / "data"
DEFAULT_DB = str(DATA_DIR / "panel.db")
DEFAULT_BACKUP_DIR = str(DATA_DIR / "backups")
DEFAULT_BACKUP_KEY = str(DATA_DIR / "backup.key")

SCHEMA_VERSION = 4

BACKUP_MAGIC = b"TSSB1\x00"
BACKUP_AAD = b"tor-suica-panel-backup-v1"

# ---------------------------------------------------------------------------
# Perfis e permissões
# ---------------------------------------------------------------------------

ALL_PERMISSIONS = {
    "panel.view",
    "tor.control",
    "dns.control",
    "mac.control",
    "bridge.control",
    "lan.control",
    "firewall.control",
    "users.manage",
    "backup.manage",
    "audit.view",
    "duo.manage",
}

DEFAULT_ROLE_PERMISSIONS = {
    "admin": ALL_PERMISSIONS,
    "operator": {
        "panel.view",
        "tor.control",
        "dns.control",
        "mac.control",
        "bridge.control",
        "lan.control",
        "audit.view",
        "duo.manage",
    },
    "viewer": {"panel.view"},
}

# Três níveis hierárquicos. Quem está num nível só pode administrar contas de
# nível estritamente menor:
#   3 admin    = administrador principal (criado pelo manage.py/install.sh)
#   2 operator = administrador mediano (opera a rede, não mexe em contas)
#   1 viewer   = usuário (somente leitura)
ROLE_LABELS = {
    "admin": "Administrador principal",
    "operator": "Administrador mediano",
    "viewer": "Usuário",
}
ROLE_LEVELS = {"admin": 3, "operator": 2, "viewer": 1}


def role_label(role: str) -> str:
    return ROLE_LABELS.get(role, role)


def role_level(role: str) -> int:
    return ROLE_LEVELS.get(role, 0)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def utcnow() -> str:
    """Data/hora UTC em ISO-8601 (comparável lexicograficamente)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_after(seconds: int = 0, minutes: int = 0, hours: int = 0) -> str:
    delta = timedelta(seconds=seconds, minutes=minutes, hours=hours)
    return (datetime.now(timezone.utc) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except PermissionError:
        # Se não for dono, não falha: o processo pode rodar como root e já
        # ter acesso ao diretório.
        pass


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except FileNotFoundError:
        pass


def _restrict_umask():
    """Umask temporário 077: arquivos novos nascem sem acesso de grupo/outros."""

    @contextlib.contextmanager
    def _ctx():
        old = os.umask(0o077)
        try:
            yield
        finally:
            os.umask(old)

    return _ctx()


def db_path(path: str | os.PathLike | None = None) -> Path:
    return Path(path or os.environ.get(DB_ENV, DEFAULT_DB)).expanduser()


def backup_dir(path: str | os.PathLike | None = None) -> Path:
    return Path(path or os.environ.get(BACKUP_DIR_ENV, DEFAULT_BACKUP_DIR)).expanduser()


def backup_key_path(path: str | os.PathLike | None = None) -> Path:
    return Path(path or os.environ.get(BACKUP_KEY_ENV, DEFAULT_BACKUP_KEY)).expanduser()


# ---------------------------------------------------------------------------
# Conexão / schema
# ---------------------------------------------------------------------------

SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version    INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        id                   INTEGER PRIMARY KEY AUTOINCREMENT,
        username             TEXT NOT NULL COLLATE NOCASE,
        email                TEXT NOT NULL COLLATE NOCASE,
        password_hash        TEXT NOT NULL,
        role                 TEXT NOT NULL DEFAULT 'viewer',
        is_active            INTEGER NOT NULL DEFAULT 1,
        approval_pending     INTEGER NOT NULL DEFAULT 0,
        must_change_password INTEGER NOT NULL DEFAULT 0,
        failed_attempts      INTEGER NOT NULL DEFAULT 0,
        locked_until         TEXT,
        password_changed_at  TEXT NOT NULL,
        last_login_at        TEXT,
        last_login_ip        TEXT,
        mfa_state            TEXT NOT NULL DEFAULT 'disabled',
        mfa_verified_at      TEXT,
        created_at           TEXT NOT NULL,
        updated_at           TEXT NOT NULL,
        CHECK (role IN ('admin', 'operator', 'viewer')),
        CHECK (is_active IN (0, 1)),
        CHECK (approval_pending IN (0, 1)),
        CHECK (must_change_password IN (0, 1)),
        CHECK (mfa_state IN ('disabled', 'pending', 'active'))
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email)",
    """
    CREATE TABLE IF NOT EXISTS sessions (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        token_hash   TEXT NOT NULL UNIQUE,
        user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        csrf_hash    TEXT NOT NULL,
        created_at   TEXT NOT NULL,
        expires_at   TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        ip           TEXT,
        user_agent   TEXT,
        revoked_at   TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)",
    """
    CREATE TABLE IF NOT EXISTS mfa_challenges (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        ip         TEXT,
        attempts   INTEGER NOT NULL DEFAULT 0,
        used_at    TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_mfa_challenges_user ON mfa_challenges(user_id)",
    """
    CREATE TABLE IF NOT EXISTS role_permissions (
        role       TEXT NOT NULL,
        permission TEXT NOT NULL,
        PRIMARY KEY (role, permission)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        at             TEXT NOT NULL,
        actor_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
        actor_username TEXT,
        action         TEXT NOT NULL,
        target         TEXT,
        ip             TEXT,
        user_agent     TEXT,
        detail         TEXT,
        success        INTEGER NOT NULL DEFAULT 1,
        CHECK (success IN (0, 1))
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at)",
    "CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id)",
    """
    CREATE TABLE IF NOT EXISTS duo_enrollments (
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id          INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
        duo_user_id      TEXT UNIQUE,
        duo_username     TEXT,
        phone_e164       TEXT,
        email            TEXT,
        status           TEXT NOT NULL DEFAULT 'pending',
        enrolled_at      TEXT,
        last_verified_at TEXT,
        last_error       TEXT,
        created_at       TEXT NOT NULL,
        updated_at       TEXT NOT NULL,
        CHECK (status IN ('pending', 'active', 'disabled', 'error'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS recovery_requests (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash      TEXT NOT NULL UNIQUE,
        purpose         TEXT NOT NULL DEFAULT 'account_recovery',
        status          TEXT NOT NULL DEFAULT 'pending',
        requested_at    TEXT NOT NULL,
        expires_at      TEXT NOT NULL,
        duo_verified_at TEXT,
        used_at         TEXT,
        ip              TEXT,
        CHECK (status IN ('pending', 'verified', 'used', 'expired', 'denied'))
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_requests(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_recovery_status ON recovery_requests(status)",
    """
    CREATE TABLE IF NOT EXISTS app_settings (
        key        TEXT PRIMARY KEY,
        value      TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
]


def connect(path: str | os.PathLike | None = None) -> sqlite3.Connection:
    """Abre uma conexão já endurecida (WAL, FK, timeout, arquivo 0600)."""
    p = db_path(path)
    _ensure_private_dir(p.parent)
    with _restrict_umask():
        conn = sqlite3.connect(
            str(p),
            timeout=10.0,
            isolation_level=None,  # controle explícito de transações
            check_same_thread=False,
        )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = FULL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA secure_delete = ON")
    for suffix in ("", "-wal", "-shm"):
        _chmod_private(Path(str(p) + suffix))
    return conn


@contextlib.contextmanager
def transaction(conn: sqlite3.Connection):
    """Transação explícita com rollback em qualquer erro."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise


def init_db(path: str | os.PathLike | None = None, *, create_admin: bool = False) -> Path:
    """Cria/migra o schema e semeia as permissões padrão."""
    p = db_path(path)
    conn = connect(p)
    try:
        with transaction(conn):
            for stmt in SCHEMA_STATEMENTS:
                conn.execute(stmt)
            # Migração 1 -> 2: e-mail usado no convite do Cisco Duo.
            duo_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(duo_enrollments)")
            }
            if "email" not in duo_cols:
                conn.execute("ALTER TABLE duo_enrollments ADD COLUMN email TEXT")
            # Migração 2 -> 3: segundo fator (Cisco Duo) por conta.
            user_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(users)")
            }
            if "mfa_state" not in user_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN mfa_state "
                    "TEXT NOT NULL DEFAULT 'disabled'"
                )
                if os.environ.get("TOR_SUICA_REQUIRE_DUO", "1") not in {
                    "0", "false", "no"
                }:
                    # Upgrade: contas antigas passam a aguardar o registro Duo.
                    conn.execute("UPDATE users SET mfa_state = 'pending'")
            if "mfa_verified_at" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN mfa_verified_at TEXT")
            # Migração 3 -> 4: diferencia "aguardando aprovacao" de "desativada
            # pelo administrador", para o autocadastro poder ser liberado
            # sozinho depois do Duo quando a aprovacao manual esta desligada.
            if "approval_pending" not in user_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN approval_pending "
                    "INTEGER NOT NULL DEFAULT 0"
                )
                # Contas inativas que ja confirmaram o Duo vieram do
                # autocadastro antigo (que exigia aprovacao manual): entram
                # como pendentes de aprovacao em vez de parecerem desativadas.
                conn.execute(
                    "UPDATE users SET approval_pending = 1 "
                    "WHERE is_active = 0 AND role != 'admin' "
                    "AND mfa_state = 'active'"
                )
            # Quem já tinha registro ativo no Duo passa a exigir segundo fator.
            conn.execute(
                "UPDATE users SET mfa_state = 'active' "
                "WHERE mfa_state = 'disabled' AND id IN "
                "(SELECT user_id FROM duo_enrollments WHERE status = 'active')"
            )
            for role, perms in DEFAULT_ROLE_PERMISSIONS.items():
                for perm in sorted(perms):
                    conn.execute(
                        "INSERT OR IGNORE INTO role_permissions (role, permission) "
                        "VALUES (?, ?)",
                        (role, perm),
                    )
            current = conn.execute("PRAGMA user_version").fetchone()[0]
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            if current < SCHEMA_VERSION:
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) "
                    "VALUES (?, ?)",
                    (SCHEMA_VERSION, utcnow()),
                )
    finally:
        conn.close()
    _chmod_private(p)
    return p


def integrity_check(path: str | os.PathLike | None = None) -> str:
    conn = sqlite3.connect(str(db_path(path)), timeout=10.0)
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
        return row[0] if row else "sem resultado"
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Backup / restauração
# ---------------------------------------------------------------------------

def load_or_create_backup_key(path: str | os.PathLike | None = None) -> bytes:
    """Carrega a chave AES-256 do backup ou cria uma nova com 0600."""
    p = backup_key_path(path)
    if p.exists():
        raw = p.read_bytes()
        if len(raw) == 32:
            return raw
        # Aceita chave em hex/base64 de tamanhos variados sem quebrar.
        return hashlib.sha256(raw).digest()
    _ensure_private_dir(p.parent)
    key = secrets.token_bytes(32)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    _chmod_private(p)
    return key


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:  # pragma: no cover - dependência opcional
        raise RuntimeError(
            "cryptography nao instalado: apt install python3-cryptography"
        ) from exc
    return AESGCM


def create_backup(
    path: str | os.PathLike | None = None,
    *,
    out_dir: str | os.PathLike | None = None,
    key_path: str | os.PathLike | None = None,
    keep: int = 14,
) -> Path:
    """Gera um snapshot consistente e criptografado do banco."""
    src_path = db_path(path)
    if not src_path.exists():
        raise FileNotFoundError(f"banco nao encontrado: {src_path}")

    dest_dir = backup_dir(out_dir)
    _ensure_private_dir(dest_dir)
    key = load_or_create_backup_key(key_path)

    created = datetime.now(timezone.utc)
    stamp = created.strftime("%Y%m%d-%H%M%S")
    out_path = dest_dir / f"panel-{stamp}.db.enc"

    # Snapshot consistente mesmo com escritas concorrentes (API de backup).
    fd, tmp_name = tempfile.mkstemp(prefix=".snapshot-", suffix=".db", dir=dest_dir)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        src = connect(src_path)
        dst = sqlite3.connect(str(tmp_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

        plaintext = tmp_path.read_bytes()
        nonce = secrets.token_bytes(12)
        ciphertext = _aesgcm()(key).encrypt(nonce, plaintext, BACKUP_AAD)
        with open(out_path, "wb") as fh:
            fh.write(BACKUP_MAGIC + nonce + ciphertext)
        _chmod_private(out_path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp_path.unlink()

    _prune_backups(dest_dir, keep)
    return out_path


def _prune_backups(dest_dir: Path, keep: int) -> None:
    if keep <= 0:
        return
    backups = sorted(dest_dir.glob("panel-*.db.enc"), key=lambda p: p.name, reverse=True)
    for old in backups[keep:]:
        with contextlib.suppress(FileNotFoundError):
            old.unlink()


def list_backups(out_dir: str | os.PathLike | None = None) -> list[dict]:
    dest_dir = backup_dir(out_dir)
    if not dest_dir.is_dir():
        return []
    items = []
    for p in sorted(dest_dir.glob("panel-*.db.enc"), key=lambda x: x.name, reverse=True):
        try:
            st = p.stat()
        except FileNotFoundError:
            continue
        items.append({
            "name": p.name,
            "path": str(p),
            "size": st.st_size,
            "modified": datetime.fromtimestamp(
                st.st_mtime, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
    return items


def restore_backup(
    backup_file: str | os.PathLike,
    path: str | os.PathLike | None = None,
    *,
    key_path: str | os.PathLike | None = None,
) -> Path:
    """Restaura um backup criptografado, validando autenticidade e integridade.

    Recomenda-se parar o serviço antes de restaurar:
        sudo systemctl stop tor-suica-panel
        sudo python3 manage.py restore /opt/tor-suica/painel-web/data/backups/panel-....db.enc
        sudo systemctl start tor-suica-panel
    """
    src_file = Path(backup_file)
    blob = src_file.read_bytes()
    if not blob.startswith(BACKUP_MAGIC):
        raise ValueError("arquivo nao parece um backup do painel")
    nonce = blob[len(BACKUP_MAGIC):len(BACKUP_MAGIC) + 12]
    ciphertext = blob[len(BACKUP_MAGIC) + 12:]
    key = load_or_create_backup_key(key_path)

    try:
        plaintext = _aesgcm()(key).decrypt(nonce, ciphertext, BACKUP_AAD)
    except Exception as exc:
        raise ValueError("falha ao autenticar/decifrar backup (chave errada?)") from exc
    if not plaintext.startswith(b"SQLite format 3\x00"):
        raise ValueError("conteudo decifrado nao e um banco SQLite")

    dest_path = db_path(path)
    _ensure_private_dir(dest_path.parent)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".restore-", suffix=".db", dir=dest_path.parent
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(plaintext)
        _chmod_private(tmp_path)

        check = sqlite3.connect(str(tmp_path))
        try:
            result = check.execute("PRAGMA integrity_check").fetchone()
            if not result or result[0] != "ok":
                raise ValueError(f"backup corrompido: {result[0] if result else '?'}")
        finally:
            check.close()

        source = sqlite3.connect(str(tmp_path))
        target = sqlite3.connect(str(dest_path))
        try:
            source.backup(target)
            target.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            target.close()
            source.close()
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp_path.unlink()

    _chmod_private(dest_path)
    # Aplica migrações futuras, se o backup for de uma versão anterior.
    init_db(dest_path)
    return dest_path


# ---------------------------------------------------------------------------
# Configurações simples (chave/valor)
# ---------------------------------------------------------------------------

def get_setting(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
        "updated_at = excluded.updated_at",
        (key, value, utcnow()),
    )
