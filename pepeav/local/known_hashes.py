"""Lista local de hashes de malware conocido (un archivo de texto que el usuario mantiene a mano).

Formato (flexible): una línea por muestra; cualquier token de 32, 40 o 64 caracteres hexadecimales
cuenta como MD5, SHA-1 o SHA-256; el resto de la línea es la etiqueta (nombre o familia).
Las líneas vacías y las que empiezan con `#` se ignoran. Sirven tal cual las listas de solo
SHA-256 (una por línea) y las filas CSV que traen varios hashes: todos se registran.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

from pepeav.config import Config
from pepeav.local.hashing import Hashes

_TOKEN_RE = re.compile(r"[^\s,;\"'|]+")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_ALGO_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256"}


@dataclass(frozen=True)
class KnownHashMatch:
    algorithm: str  # sha256 | sha1 | md5
    label: str


@dataclass
class KnownHashes:
    path: Path | None = None
    entries: dict[str, str] = field(default_factory=dict)  # hash en minúsculas -> etiqueta
    lines_ignored: int = 0  # líneas con contenido pero sin ningún hash válido

    def __len__(self) -> int:
        return len(self.entries)

    def lookup(self, hashes: Hashes) -> KnownHashMatch | None:
        for algo, value in (("sha256", hashes.sha256), ("sha1", hashes.sha1), ("md5", hashes.md5)):
            label = self.entries.get(value.lower())
            if label is not None:
                return KnownHashMatch(algo, label)
        return None


_cache: dict[str, tuple[int, int, KnownHashes]] = {}


def clear_cache() -> None:
    _cache.clear()


def parse_hash_list(text: str) -> KnownHashes:
    known = KnownHashes()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        hashes, rest = [], []
        for tok in _TOKEN_RE.findall(line):
            if len(tok) in _ALGO_BY_LEN and _HEX_RE.fullmatch(tok):
                hashes.append(tok.lower())
            else:
                rest.append(tok)
        if not hashes:
            known.lines_ignored += 1
            continue
        label = " ".join(rest)[:80]
        for h in hashes:
            known.entries.setdefault(h, label)
    return known


def load_known_hashes(config: Config) -> KnownHashes:
    """Carga la lista (con caché por fecha y tamaño). Si el archivo no existe, la lista queda vacía."""
    path = config.hashes_file
    try:
        st = path.stat()
    except OSError:
        return KnownHashes(path=None)
    key = str(path)
    cached = _cache.get(key)
    if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
        return cached[2]
    known = parse_hash_list(path.read_text(encoding="utf-8", errors="replace"))
    known.path = path
    _cache[key] = (st.st_mtime_ns, st.st_size, known)
    return known
