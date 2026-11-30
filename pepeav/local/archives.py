"""Comprimidos (zip, tar, gzip, bzip2, xz): se abren EN MEMORIA, nunca se extraen a disco.

Defensas contra bombas de descompresión: tope de profundidad, de cantidad de archivos, de tamaño
por archivo y de total descomprimido (compartido con los comprimidos anidados), razón de
compresión extrema, entradas solapadas (kaboom) y lecturas siempre acotadas. Un archivo con
contraseña no se puede inspeccionar y se marca como sospechoso (no se intenta adivinar la clave).
"""

import bz2
import gzip
import io
import lzma
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from pepeav.config import Config
from pepeav.local.filetype import DANGEROUS_EXTS, KINDS
from pepeav.local.findings import ALTO, BAJO, INFO, MEDIO, SEVERITY_ORDER, Finding
from pepeav.local.hashing import Hashes

ARCHIVE_KINDS = frozenset({"zip", "tar", "gzip", "bzip2", "xz"})
UNSUPPORTED_KINDS = frozenset({"rar", "7z", "cab"})

# (nombre, datos, profundidad, presupuesto) -> ContentResult
MemberAnalyzer = Callable[[str, bytes, int, "ArchiveBudget"], Any]


@dataclass
class ArchiveBudget:
    remaining_bytes: int


@dataclass
class MemberInfo:
    name: str
    size: int
    compressed_size: int
    encrypted: bool = False
    hashes: Hashes | None = None
    description: str = ""
    worst: str = INFO
    n_findings: int = 0
    note: str | None = None  # por qué no se inspeccionó, si es el caso


@dataclass
class ArchiveAnalysis:
    format: str
    members: list[MemberInfo] = field(default_factory=list)
    total_declared: int = 0
    encrypted: bool = False
    findings: list[Finding] = field(default_factory=list)


@dataclass
class _Entry:
    name: str
    size: int
    csize: int
    encrypted: bool
    is_dir: bool
    link: bool
    read: Callable[[int], bytes]


class _TooBig(Exception):
    """El flujo descomprimido superó el tope total."""


class _Limited:
    """Envuelve un flujo y falla si se leen más bytes que el tope (defensa contra bombas)."""

    def __init__(self, fobj, limit: int):
        self.f = fobj
        self.left = limit

    def read(self, n: int | None = -1) -> bytes:
        n = 1 << 20 if n is None or n < 0 else n
        chunk = self.f.read(min(n, self.left + 1))
        self.left -= len(chunk)
        if self.left < 0:
            raise _TooBig
        return chunk


def unsupported_finding(kind: str) -> Finding:
    desc = KINDS[kind].description
    return Finding(BAJO, "arc_no_soportado",
                   f"{desc}: aún no se inspecciona su contenido, así que no se puede dar por limpio.")


def _ext(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def _is_traversal(name: str) -> bool:
    n = name.replace("\\", "/")
    return n.startswith("/") or (len(n) > 1 and n[1] == ":") or ".." in n.split("/")


def _zip_entries(zf: zipfile.ZipFile, a: ArchiveAnalysis) -> Iterator[_Entry]:
    infos = zf.infolist()
    # Entradas solapadas (zip bomb tipo "kaboom"): los datos de una caen dentro de otra.
    spans = sorted((i.header_offset, i.header_offset + 30 + len(i.filename.encode()) + i.compress_size) for i in infos)
    if any(spans[k][1] > spans[k + 1][0] for k in range(len(spans) - 1)):
        a.findings.append(Finding(ALTO, "arc_solapado", "Las entradas del zip se solapan entre sí (técnica de zip bomb)."))

    def reader(info: zipfile.ZipInfo) -> Callable[[int], bytes]:
        def read(limit: int) -> bytes:
            with zf.open(info) as f:
                return f.read(limit)

        return read

    for i in infos:
        yield _Entry(i.filename, i.file_size, i.compress_size, bool(i.flag_bits & 0x1), i.is_dir(), False, reader(i))


def _tar_entries(stream) -> Iterator[_Entry]:
    with tarfile.open(fileobj=stream, mode="r|") as tf:
        for m in tf:
            link = m.issym() or m.islnk()
            skip = m.isdir() or not (m.isfile() or link)

            def read(limit: int, m=m) -> bytes:
                f = tf.extractfile(m)
                return f.read(limit) if f else b""

            yield _Entry(m.name, m.size, 0, False, skip, link, read)


def _decompressor(kind: str, data: bytes):
    raw = io.BytesIO(data)
    if kind == "gzip":
        return gzip.GzipFile(fileobj=raw)
    if kind == "bzip2":
        return bz2.BZ2File(raw)
    return lzma.LZMAFile(raw)


_BROKEN = (tarfile.TarError, EOFError, OSError, zlib.error, lzma.LZMAError, zipfile.BadZipFile, RuntimeError, NotImplementedError)


def analyze_archive(
    name: str,
    data: bytes,
    kind: str,
    config: Config,
    depth: int,
    budget: ArchiveBudget | None,
    analyze_member: MemberAnalyzer,
) -> ArchiveAnalysis:
    a = ArchiveAnalysis(format=kind)
    budget = budget or ArchiveBudget(config.max_archive_total_bytes)
    if depth > config.max_archive_depth:
        a.findings.append(Finding(MEDIO, "arc_profundidad",
                                  f"Comprimidos anidados a más de {config.max_archive_depth} niveles: no se abre (posible bomba)."))
        return a

    entries: Iterator[_Entry]
    try:
        if kind == "zip":
            zf = zipfile.ZipFile(io.BytesIO(data))
            a.total_declared = sum(i.file_size for i in zf.infolist())
            entries = _zip_entries(zf, a)
        elif kind == "tar":
            entries = _tar_entries(_Limited(io.BytesIO(data), config.max_archive_total_bytes + (4 << 20)))
        else:  # gzip / bzip2 / xz: puede contener un tar o un solo archivo
            head = _decompressor(kind, data).read(512)
            if head[257:262] == b"ustar":
                limited = _Limited(_decompressor(kind, data), config.max_archive_total_bytes + (4 << 20))
                entries = _tar_entries(limited)
            else:
                entries = iter([_single_entry(kind, name, data, config)])
    except _BROKEN as e:
        a.findings.append(Finding(BAJO, "arc_danado", f"No se pudo abrir el comprimido ({type(e).__name__}): dañado o hecho a mano."))
        return a

    _process(a, entries, config, depth, budget, analyze_member)
    return a


def _single_entry(kind: str, name: str, data: bytes, config: Config) -> _Entry:
    inner = name
    for suffix in (".gz", ".bz2", ".xz"):
        if inner.lower().endswith(suffix):
            inner = inner[: -len(suffix)]
            break
    else:
        inner = inner + ".out"

    content = _decompressor(kind, data).read(config.max_member_bytes + 1)  # siempre acotado
    if len(content) > config.max_member_bytes:
        # Demasiado grande: se anota como tal y no se inspecciona (la razón de compresión ya lo delata).
        return _Entry(inner, len(content), len(data), False, False, False, lambda limit: b"")
    return _Entry(inner, len(content), len(data), False, False, False, lambda limit: content[:limit])


def _process(a: ArchiveAnalysis, entries: Iterator[_Entry], config: Config, depth: int,
             budget: ArchiveBudget, analyze_member: MemberAnalyzer) -> None:
    enc_names: list[str] = []
    traversal: list[str] = []
    bombs: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []
    active: list[str] = []
    member_findings: list[Finding] = []
    truncated = False
    count = 0

    try:
        for e in entries:
            if e.is_dir:
                continue
            count += 1
            if count > config.max_archive_entries:
                truncated = True
                break
            info = MemberInfo(e.name, e.size, e.csize, e.encrypted)
            a.members.append(info)
            if _is_traversal(e.name):
                traversal.append(e.name)
            if e.encrypted:
                info.note = "con contraseña"
                enc_names.append(e.name)
                if _ext(e.name) in DANGEROUS_EXTS:
                    active.append(e.name)
                continue
            if e.link:
                info.note = "enlace"
                continue
            if e.csize and e.size > config.ratio_min_member_bytes and e.size / max(e.csize, 1) > config.max_compression_ratio:
                info.note = "razón de compresión extrema"
                bombs.append(e.name)
                continue
            if e.size > config.max_member_bytes or e.size > budget.remaining_bytes:
                info.note = "demasiado grande para inspeccionar"
                skipped.append(e.name)
                continue
            try:
                content = e.read(e.size + 1)
            except _TooBig:
                raise
            except _BROKEN as exc:
                info.note = f"error de lectura ({type(exc).__name__})"
                errors.append(e.name)
                continue
            budget.remaining_bytes -= len(content)

            res = analyze_member(e.name, content, depth + 1, budget)
            info.hashes = res.hashes
            info.description = res.filetype.description
            info.n_findings = len(res.findings)
            info.worst = min((f.severity for f in res.findings), key=SEVERITY_ORDER.get, default=INFO)
            if KINDS.get(res.filetype.kind) and KINDS[res.filetype.kind].executable or _ext(e.name) in DANGEROUS_EXTS:
                active.append(e.name)
            member_findings.extend(Finding(f.severity, f.code, f"[{e.name}] {f.message}") for f in res.findings)
    except _TooBig:
        a.findings.append(Finding(MEDIO, "arc_bomba",
                                  f"Al descomprimir se supera el tope de {config.max_archive_total_bytes >> 20} MB (posible bomba de descompresión)."))
    except _BROKEN as exc:
        a.findings.append(Finding(BAJO, "arc_danado", f"El comprimido se corta o está dañado ({type(exc).__name__})."))

    a.encrypted = bool(enc_names)
    f = a.findings
    if enc_names:
        dangerous = [n for n in enc_names if _ext(n) in DANGEROUS_EXTS]
        listed = ", ".join(enc_names[:3])
        if dangerous:
            f.append(Finding(ALTO, "arc_cifrado_peligroso",
                             f"Comprimido con contraseña que contiene ejecutables o scripts ({', '.join(dangerous[:3])}): no se puede inspeccionar."))
        else:
            f.append(Finding(MEDIO, "arc_cifrado", f"Comprimido con contraseña ({len(enc_names)} archivo(s): {listed}): no se puede inspeccionar."))
    if traversal:
        f.append(Finding(MEDIO, "arc_ruta_peligrosa", f"Nombres con rutas fuera de la carpeta ({', '.join(traversal[:3])}): se usan para escribir donde no deben."))
    if bombs:
        f.append(Finding(MEDIO, "arc_bomba_razon", f"Razón de compresión mayor de {config.max_compression_ratio}:1 en {', '.join(bombs[:3])} (posible bomba)."))
    if truncated:
        f.append(Finding(BAJO, "arc_muchos_archivos", f"Más de {config.max_archive_entries} archivos: solo se inspeccionaron los primeros."))
    if a.total_declared > config.max_archive_total_bytes:
        f.append(Finding(BAJO, "arc_incompleto", f"Descomprimido declarado de {a.total_declared >> 20} MB: se inspecciona solo lo que cabe en el límite."))
    if skipped:
        f.append(Finding(BAJO, "arc_no_inspeccionado", f"{len(skipped)} archivo(s) no se inspeccionaron por tamaño o límite total."))
    if errors:
        f.append(Finding(BAJO, "arc_error_lectura", f"No se pudieron leer {len(errors)} archivo(s) del comprimido."))
    if active:
        f.append(Finding(BAJO, "arc_contenido_activo", f"Contiene ejecutables o scripts: {', '.join(active[:5])}."))

    member_findings.sort(key=lambda x: SEVERITY_ORDER[x.severity])
    extra = len(member_findings) - config.max_member_findings
    f.extend(member_findings[: config.max_member_findings])
    if extra > 0:
        f.append(Finding(BAJO, "arc_mas_hallazgos", f"… y {extra} hallazgo(s) más dentro del comprimido."))
