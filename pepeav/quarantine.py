"""Cuarentena: MUEVE un archivo peligroso a la carpeta del programa y deja un registro para restaurarlo.

Nada se borra: se copia a `quarantine/<id>.quar` (sin la extensión original, para que no se pueda ejecutar por
accidente), se comprueba que la copia es idéntica (SHA-256) y solo entonces se quita el original. Si algo falla
en cualquier punto, el original queda donde estaba y se limpia la copia a medias. El registro
(`quarantine/registry.json`) guarda de dónde vino cada archivo, su hash y por qué se aisló.
Restaurar lo devuelve a su ruta original y se niega a pisar un archivo que ya exista allí.
"""

import hashlib
import json
import os
import shutil
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from pepeav.config import Config

REGISTRY = "registry.json"


class QuarantineError(Exception):
    pass


@dataclass(frozen=True)
class QuarantineEntry:
    id: str
    original_path: str
    stored_name: str
    sha256: str
    size: int
    date: str
    verdict: str
    reason: str


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _registry_path(config: Config) -> Path:
    return Path(config.quarantine_dir) / REGISTRY


def list_entries(config: Config) -> list[QuarantineEntry]:
    try:
        data = json.loads(_registry_path(config).read_text(encoding="utf-8"))
        return [QuarantineEntry(**e) for e in data if isinstance(e, dict)]
    except (OSError, ValueError, TypeError):
        return []


def _save(config: Config, entries: list[QuarantineEntry]) -> None:
    path = _registry_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps([e.__dict__ for e in entries], ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def quarantine_file(path: Path, config: Config, verdict: str, reason: str) -> QuarantineEntry:
    """Aísla un archivo. Lanza QuarantineError (y deja el original intacto) si algo sale mal."""
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise QuarantineError(f"No es un archivo normal: {path}")
    qdir = Path(config.quarantine_dir)
    entry_id = uuid.uuid4().hex[:12]
    stored = f"{entry_id}.quar"
    dest = qdir / stored
    try:
        qdir.mkdir(parents=True, exist_ok=True)
        before = _sha256(path)
        shutil.copyfile(path, dest)
        if _sha256(dest) != before:
            raise QuarantineError("La copia en cuarentena no coincide con el original; no se movió nada.")
        entry = QuarantineEntry(entry_id, str(path.resolve()), stored, before, dest.stat().st_size,
                                datetime.now(timezone.utc).isoformat(timespec="seconds"), verdict, reason[:300])
        previous = list_entries(config)
        _save(config, previous + [entry])  # primero el registro: si falla, el original sigue en su sitio
        try:
            path.unlink()
        except OSError:
            _save(config, previous)  # no se pudo quitar el original (en uso, sin permiso): se deshace todo
            raise
        return entry
    except QuarantineError:
        dest.unlink(missing_ok=True)
        raise
    except OSError as e:
        dest.unlink(missing_ok=True)
        raise QuarantineError(f"No se pudo mover a cuarentena ({e.strerror or e}); el original sigue en su sitio.") from None


def restore(entry_id: str, config: Config) -> Path:
    """Devuelve el archivo a su ruta original. No pisa nada."""
    entries = list_entries(config)
    entry = next((e for e in entries if e.id == entry_id), None)
    if entry is None:
        raise QuarantineError(f"No hay nada en cuarentena con el id «{entry_id}».")
    stored = Path(config.quarantine_dir) / entry.stored_name
    target = Path(entry.original_path)
    if not stored.is_file():
        raise QuarantineError("El archivo en cuarentena ya no existe.")
    if target.exists():
        raise QuarantineError(f"Ya existe un archivo en {target}: no se pisa. Muévelo o renómbralo y reintenta.")
    if _sha256(stored) != entry.sha256:
        raise QuarantineError("El archivo en cuarentena cambió desde que se aisló; por seguridad no se restaura.")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(stored, target)
        if _sha256(target) != entry.sha256:
            target.unlink(missing_ok=True)
            raise QuarantineError("La copia restaurada no coincide; no se tocó la cuarentena.")
        _save(config, [e for e in entries if e.id != entry_id])
        stored.unlink()
    except OSError as e:
        target.unlink(missing_ok=True)  # el destino no existía antes: no queda una copia a medias
        raise QuarantineError(f"No se pudo restaurar ({e.strerror or e}); el archivo sigue en cuarentena.") from None
    return target


def quarantine_dangerous(result, config: Config, confirm) -> list[tuple[Path, QuarantineEntry | str]]:
    """Ofrece aislar los archivos PELIGROSOS del resultado. `confirm(ruta, razón) -> bool` decide archivo por archivo
    (sin confirmación no se mueve nada). Devuelve (ruta, entrada) o (ruta, mensaje de error / de omisión)."""
    out: list[tuple[Path, QuarantineEntry | str]] = []
    for f in result.files:
        if f.final is None or f.final.label != "PELIGROSO":
            continue
        reason = f.final.reasons[0] if f.final.reasons else "peligroso"
        if not confirm(f.path, reason):
            out.append((f.path, "no se movió (sin confirmación)"))
            continue
        try:
            out.append((f.path, quarantine_file(f.path, config, f.final.label, reason)))
        except QuarantineError as e:
            out.append((f.path, str(e)))
    return out
