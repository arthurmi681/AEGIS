# -*- coding: utf-8 -*-
"""Leitura do ``panel.env`` que fica dentro da pasta do projeto.

O systemd carrega esse arquivo via ``EnvironmentFile``. Para rodar o painel
manualmente (``python3 server.py``) e o ``manage.py``, este módulo faz a mesma
leitura, sem sobrescrever variáveis já definidas no ambiente.

Formato aceito: ``CHAVE=valor``, uma por linha, ``#`` para comentário,
aspas simples/duplas opcionais e prefixo ``export`` opcional. A senha do
arquivo continua sendo do sistema de arquivos: ``0600``.
"""

from __future__ import annotations

import os
from pathlib import Path

PANEL_DIR = Path(__file__).resolve().parent
DEFAULT_ENV = PANEL_DIR / "panel.env"


def default_path() -> Path:
    override = os.environ.get("TOR_SUICA_ENV", "").strip()
    return Path(override).expanduser() if override else DEFAULT_ENV


def load(path: str | os.PathLike | None = None) -> dict[str, str]:
    """Carrega o arquivo de ambiente e devolve só as chaves aplicadas."""
    target = Path(path).expanduser() if path else default_path()
    if not target.is_file():
        return {}

    loaded: dict[str, str] = {}
    try:
        text = target.read_text(encoding="utf-8")
    except OSError:
        return {}

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value
            loaded[key] = value
    return loaded
