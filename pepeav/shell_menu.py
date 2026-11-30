"""Opción «Analizar con Pepe AV» en el menú de clic derecho del Explorador (archivos y carpetas).

Se registra en el perfil del usuario (HKCU), sin permisos de administrador, y se quita con `quitar()`: solo borra lo
que él mismo creó (comprueba que el comando sea el de Pepe AV). Es un verbo clásico del Explorador: en Windows 11 el
menú nuevo solo muestra opciones de aplicaciones empaquetadas, así que esta aparece en «Mostrar más opciones»
(o con Mayús + clic derecho, o la tecla de menú). No se cambia ningún ajuste de Windows.

Con varios archivos seleccionados el Explorador abriría una ventana por archivo: por eso la opción solo aparece con UNA
selección (MultiSelectModel = Single); para varios, se arrastran a la ventana.
"""

import sys
from pathlib import Path

try:
    import winreg
except ImportError:  # no es Windows
    winreg = None  # type: ignore[assignment]

BASE_KEY = r"Software\Classes"
VERB = "PepeAV"
LABEL = "Analizar con Pepe AV"
TARGETS = ("*", "Directory")  # todos los archivos y todas las carpetas
LAUNCHER_NAME = "pepeav_gui.pyw"
PROJECT_DIR = Path(__file__).resolve().parent.parent


class MenuError(Exception):
    pass


def _pythonw() -> Path:
    exe = Path(sys.executable)
    candidate = exe.with_name("pythonw.exe")
    return candidate if candidate.exists() else exe


def build_command(pythonw: Path | None = None, launcher: Path | None = None) -> str:
    pythonw = pythonw or _pythonw()
    launcher = launcher or PROJECT_DIR / LAUNCHER_NAME
    return f'"{pythonw}" "{launcher}" "%1"'


def _require_windows() -> None:
    if winreg is None:
        raise MenuError("El menú de clic derecho solo existe en Windows.")


def _verb_path(base: str, target: str) -> str:
    return rf"{base}\{target}\shell\{VERB}"


def _is_ours(base: str, target: str) -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _verb_path(base, target) + r"\command") as k:
            return LAUNCHER_NAME in winreg.QueryValue(k, None)
    except OSError:
        return False


def instalar(base: str = BASE_KEY, command: str | None = None) -> list[str]:
    """Registra la opción para archivos y carpetas. Devuelve las claves creadas."""
    _require_windows()
    command = command or build_command()
    launcher = PROJECT_DIR / LAUNCHER_NAME
    if command == build_command() and not launcher.exists():
        raise MenuError(f"Falta {launcher}")
    created = []
    for target in TARGETS:
        path = _verb_path(base, target)
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, None, 0, winreg.REG_SZ, LABEL)
            winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, f'"{_pythonw()}",0')
            winreg.SetValueEx(key, "MultiSelectModel", 0, winreg.REG_SZ, "Single")
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path + r"\command", 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, None, 0, winreg.REG_SZ, command)
        created.append(rf"HKCU\{path}")
    return created


def quitar(base: str = BASE_KEY) -> list[str]:
    """Quita la opción. Solo borra las claves de Pepe AV; si hay otra con el mismo nombre, no la toca."""
    _require_windows()
    removed = []
    for target in TARGETS:
        path = _verb_path(base, target)
        if not _is_ours(base, target):
            continue
        for sub in (path + r"\command", path):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except FileNotFoundError:
                pass
        removed.append(rf"HKCU\{path}")
    return removed


def estado(base: str = BASE_KEY) -> dict[str, bool]:
    """Para cada destino (archivos, carpetas): ¿está la opción de Pepe AV instalada?"""
    _require_windows()
    return {t: _is_ours(base, t) for t in TARGETS}
