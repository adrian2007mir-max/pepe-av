"""Lectura de claves de API: variable de entorno primero y, si no está, el archivo .env local.

Las claves nunca se imprimen, ni se guardan en reportes, caché o mensajes de error.
"""

import os
from collections.abc import Iterable
from pathlib import Path


def read_secret(names: Iterable[str], env_file: Path) -> str | None:
    names = tuple(names)
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    try:
        from dotenv import dotenv_values

        if Path(env_file).is_file():
            values = dotenv_values(env_file)
            for name in names:
                value = (values.get(name) or "").strip().strip("\"'").strip()
                if value:
                    return value
    except Exception:  # noqa: BLE001 - un .env ilegible equivale a "sin clave"
        pass
    return None
