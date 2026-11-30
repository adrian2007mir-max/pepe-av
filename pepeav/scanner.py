"""Recorre una carpeta (o un archivo) y aplica el análisis local a cada archivo.

Solo lee bytes: nunca ejecuta ni modifica nada de lo analizado.
"""

import os
import urllib.parse
from collections.abc import Callable, Iterator
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from itertools import repeat
from dataclasses import dataclass, field
from pathlib import Path

from pepeav.ai_review import (
    NO_DISPONIBLE, OMITIDO, SIN_RESPUESTA, AiResult, Filter2Decision, decide, deception_finding,
    detect_deception, build_report, get_api_key, review_file,
)
from pepeav.ai_providers import endpoint, key_env_names, make_llm
from pepeav.net import has_connection
from pepeav.config import Config
from pepeav.pipeline import FinalVerdict, assign_verdicts
from pepeav.virustotal import (
    CUOTA, NO_DISPONIBLE as VT_NO_DISPONIBLE, OMITIDO as VT_OMITIDO, ConfirmUpload, Filter3Decision, VirusTotalClient,
    VtResult, decide_vt, get_vt_key,
)
from pepeav.local.archives import ArchiveAnalysis
from pepeav.local.content import ContentResult, analyze_content, apply_signatures
from pepeav.local.known_hashes import KnownHashes, KnownHashMatch, load_known_hashes
from pepeav.local.scoring import INDETERMINADO, KNOWN_CODES, Filter1Result, evaluate_filter1
from pepeav.local.signature import ALTERADA, NO_CONFIABLE, SignatureInfo, verify_signatures
from pepeav.local.yara_scan import RuleSet, YaraMatch, load_ruleset
from pepeav.local.filetype import FileTypeResult, check_file_type
from pepeav.local.findings import BAJO, SEVERITY_ORDER, Finding
from pepeav.local.hashing import Hashes, compute_hashes
from pepeav.local.office_pdf import OfficeAnalysis, PdfAnalysis
from pepeav.local.pe_analysis import PEAnalysis, analyze_pe
from pepeav.local.script_analysis import ScriptAnalysis
from pepeav.local.strings_scan import StringScan, scan_file_strings


@dataclass
class FileResult:
    path: Path
    size: int = 0
    hashes: Hashes | None = None
    content: ContentResult | None = None  # resultado del análisis de contenido
    error: str | None = None  # si no se pudo leer (permisos, archivo en uso, etc.)
    signature: SignatureInfo | None = None  # firma digital validada (solo ejecutables en disco)
    filter1: Filter1Result | None = None  # decisión del filtro 1
    ai: AiResult | None = None  # respuesta de la IA (solo archivos indeterminados)
    filter2: Filter2Decision | None = None  # decisión del filtro 2
    vt: VtResult | None = None  # resultado de VirusTotal (solo lo que los filtros 1 y 2 no resolvieron)
    filter3: Filter3Decision | None = None  # decisión del filtro 3
    final: FinalVerdict | None = None  # veredicto final unificado

    # Atajos al contenido (None si el archivo no se pudo leer o no aplica ese análisis).
    @property
    def filetype(self) -> FileTypeResult | None:
        return self.content.filetype if self.content else None

    @property
    def pe(self) -> PEAnalysis | None:
        return self.content.pe if self.content else None

    @property
    def strings(self) -> StringScan | None:
        return self.content.strings if self.content else None

    @property
    def script(self) -> ScriptAnalysis | None:
        return self.content.script if self.content else None

    @property
    def office(self) -> OfficeAnalysis | None:
        return self.content.office if self.content else None

    @property
    def pdf(self) -> PdfAnalysis | None:
        return self.content.pdf if self.content else None

    @property
    def archive(self) -> ArchiveAnalysis | None:
        return self.content.archive if self.content else None

    @property
    def known_hash(self) -> KnownHashMatch | None:
        return self.content.known_hash if self.content else None

    @property
    def yara(self) -> list[YaraMatch]:
        return self.content.yara if self.content else []

    @property
    def findings(self) -> list[Finding]:
        """Todos los hallazgos, de mayor a menor severidad."""
        return self.content.findings if self.content else []


@dataclass
class ScanResult:
    root: Path
    files: list[FileResult] = field(default_factory=list)
    skipped_links: list[Path] = field(default_factory=list)
    dir_errors: list[str] = field(default_factory=list)
    truncated: bool = False  # se alcanzó el tope de archivos y quedaron sin analizar
    ruleset: RuleSet | None = None  # reglas YARA usadas (y errores de carga)
    known_hashes: KnownHashes | None = None  # lista local de hashes usada
    ai_hint: str | None = None  # aviso para el usuario si la IA no se pudo consultar (p. ej. falta la clave)
    vt_hint: str | None = None  # ídem para VirusTotal
    vt_usage: dict | None = None  # consumo de cuota de VirusTotal (esta corrida, hoy y este mes)


def _walk(root: Path, result: ScanResult) -> Iterator[Path]:
    """Recorre en profundidad sin seguir enlaces simbólicos ni uniones (evita bucles)."""

    def on_error(err: OSError) -> None:
        result.dir_errors.append(f"{err.filename}: {err.strerror}")

    for dirpath, dirnames, filenames in os.walk(root, onerror=on_error, followlinks=False):
        current = Path(dirpath)
        # os.walk lista los enlaces a carpetas en dirnames pero no entra con followlinks=False.
        # En Windows las uniones (junctions) tampoco se siguen, pero hay que registrarlas.
        for name in dirnames:
            candidate = current / name
            if candidate.is_symlink() or candidate.is_junction():
                result.skipped_links.append(candidate)
        dirnames[:] = sorted(
            n for n in dirnames if not (current / n).is_symlink() and not (current / n).is_junction()
        )
        for name in sorted(filenames):
            file_path = current / name
            if file_path.is_symlink():
                result.skipped_links.append(file_path)
                continue
            yield file_path


def _read_bytes(path: Path) -> bytes:
    return path.read_bytes()


def _analyze_large(path: Path, size: int, config: Config) -> tuple[Hashes, ContentResult]:
    """Archivos mayores que el límite de memoria: hashes por bloques y, si es PE, análisis por ruta."""
    with open(path, "rb") as f:
        head = f.read(config.header_size)
    ft = check_file_type(path.name, head)
    hashes = compute_hashes(path, config.hash_chunk_size)
    res = ContentResult(name=path.name, size=size, filetype=ft, hashes=hashes)
    if ft.severity != "info":
        res.findings.append(Finding(ft.severity, ft.status, ft.detail))
    apply_signatures(res, config, path=path)
    if ft.kind == "pe":
        res.pe = analyze_pe(path, config)
        res.strings = scan_file_strings(path, config)
        res.findings.extend(res.pe.findings)
        res.findings.extend(res.strings.findings)
    else:
        res.findings.append(Finding(
            BAJO, "contenido_no_analizado",
            f"Archivo de {size >> 20} MB: supera el límite de {config.max_content_bytes >> 20} MB para el análisis "
            "de contenido; solo se calcularon hashes y tipo."))
    res.findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return hashes, res


# Atributos de Windows de los archivos que viven solo en la nube (OneDrive "Archivos a petición"): leerlos los descargaría.
_CLOUD_ONLY = 0x1000 | 0x40000 | 0x400000  # OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS


def analyze_file(path: Path, config: Config) -> FileResult:
    """Análisis local de un archivo. Ningún fallo de un archivo detiene el análisis de los demás."""
    res = FileResult(path=path)
    try:
        st = path.stat()
        res.size = st.st_size
        if getattr(st, "st_file_attributes", 0) & _CLOUD_ONLY:
            res.error = "archivo solo en la nube (p. ej. OneDrive): no se descargó para no gastar datos ni espacio"
            return res
        if res.size <= config.max_content_bytes:
            data = _read_bytes(path)
            res.content = analyze_content(path.name, data, config)
            res.hashes = res.content.hashes
        else:
            res.hashes, res.content = _analyze_large(path, res.size, config)
    except OSError as e:
        res.error = e.strerror or str(e)
        res.content = None
    except Exception as e:  # noqa: BLE001 - un archivo raro nunca debe tumbar toda la corrida
        res.error = f"fallo inesperado del análisis ({type(e).__name__})"
        res.content = None
    return res


ProgressCallback = Callable[[str, int, int, str], None]  # (tipo, hechos, total, texto); tipo: "archivos" | "fase"


def _worker_count(config: Config, n: int) -> int:
    if n < config.parallel_min_files:
        return 1
    workers = config.workers or max(1, min(os.cpu_count() or 2, 6))
    return max(1, min(workers, n))


def _analyze_many(paths: list[Path], config: Config, on_progress: ProgressCallback | None = None) -> list[FileResult]:
    """Analiza los archivos en procesos paralelos (los hilos no ayudan por el GIL: con 4 procesos va ~6x más rápido).
    Si el grupo de procesos falla, lo que falta se hace en este mismo proceso."""
    n = len(paths)
    results: list[FileResult | None] = [None] * n
    done = 0

    def advance(i: int, r: FileResult) -> None:
        nonlocal done
        results[i] = r
        done += 1
        if on_progress:
            on_progress("archivos", done, n, r.path.name)

    workers = _worker_count(config, n)
    if workers > 1:
        ex = ProcessPoolExecutor(max_workers=workers)
        try:
            chunk = max(1, min(16, n // (workers * 8)))
            for i, r in enumerate(ex.map(analyze_file, paths, repeat(config), chunksize=chunk)):
                advance(i, r)
        except BrokenProcessPool:
            pass  # un proceso murió: lo que falte se analiza abajo
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
    for i, p in enumerate(paths):
        if results[i] is None:
            advance(i, analyze_file(p, config))
    return [r for r in results if r is not None]


def _attach_signature_info(result: ScanResult, config: Config) -> None:
    """Carga las firmas una vez al principio, para que el reporte diga qué se usó (y qué falló)."""
    result.ruleset = load_ruleset(config)
    result.known_hashes = load_known_hashes(config)


def _needs_signature_check(f: FileResult) -> bool:
    """Solo los ejecutables que aún pueden salir limpios: con un hallazgo alto o un malware conocido no hace falta."""
    c = f.content
    if c is None or c.filetype.kind != "pe":
        return False
    return not any(x.severity == "alto" or x.code in KNOWN_CODES for x in c.findings)


def finalize(result: ScanResult, config: Config) -> None:
    """Valida firmas (en un solo lote) y calcula el puntaje y la decisión del filtro 1 de cada archivo."""
    rs, kh = result.ruleset, result.known_hashes
    signatures_loaded = bool((rs and rs.files_loaded) or (kh and len(kh)))
    if config.verify_signatures:
        candidates = [f for f in result.files if _needs_signature_check(f)]
        infos = verify_signatures([f.path for f in candidates]) if candidates else {}
        for f in candidates:
            f.signature = infos.get(f.path)
            if f.signature and f.signature.status == ALTERADA:
                f.content.findings.append(Finding(
                    "alto", "firma_alterada", "Tiene firma digital pero el archivo cambió después de firmarse."))
            elif f.signature and f.signature.status == NO_CONFIABLE:
                f.content.findings.append(Finding(
                    "bajo", "firma_no_confiable", "Su firma digital no llega a una autoridad de confianza de Windows."))
            f.content.findings.sort(key=lambda x: SEVERITY_ORDER[x.severity])
    for f in result.files:
        if f.content is not None:
            f.filter1 = evaluate_filter1(f.content, f.signature, signatures_loaded)


def run_filter2(result: ScanResult, config: Config, client=None) -> None:
    """Segunda opinión de la IA para los archivos indeterminados, de mayor a menor puntaje y con tope por corrida."""
    pending = [f for f in result.files if f.filter1 and f.filter1.outcome == INDETERMINADO]
    if not pending:
        return
    pending.sort(key=lambda f: -f.filter1.score)
    if client is None:
        key = get_api_key(config)
        if key is not None and not has_connection(*endpoint(config)):
            result.ai_hint = "Sin conexión a internet: la IA (filtro 2) no se consultó."
            for f in pending:
                f.ai = AiResult(OMITIDO, error="sin conexión a internet")
                f.filter2 = decide(f.ai, f.filter1, f.content, config)
            return
        if key is None:
            result.ai_hint = (f"No hay clave de API para la IA ({config.ai_provider}): ponla en {key_env_names(config)[0]} "
                              "como variable de entorno o en un archivo .env local.")
            for f in pending:
                f.ai = AiResult(NO_DISPONIBLE)
                f.filter2 = decide(f.ai, f.filter1, f.content, config)
            return
        client = make_llm(config, key)

    failures = 0  # fallos seguidos: si la clave no sirve o no hay red, no se insiste archivo por archivo
    for i, f in enumerate(pending):
        if i >= config.ai_max_files:
            f.ai = AiResult(OMITIDO, error=f"tope de {config.ai_max_files} consultas por corrida")
        elif failures >= 3:
            f.ai = AiResult(OMITIDO, error="la consulta anterior falló y se dejó de insistir")
        else:
            f.ai = review_file(f.content, f.filter1, f.signature, config, client)
            failures = failures + 1 if f.ai.status == SIN_RESPUESTA else 0
            if f.ai.error_kind in ("connection", "auth", "permission"):
                failures = 3  # sin red o con una clave que no sirve, insistir archivo por archivo no tiene sentido
            if f.ai.tried_to_deceive:
                _, texts = build_report(f.content, f.filter1, f.signature, config)
                f.content.findings.append(deception_finding(detect_deception(texts)))
        f.filter2 = decide(f.ai, f.filter1, f.content, config)


def run_filter3(
    result: ScanResult,
    config: Config,
    client: VirusTotalClient | None = None,
    confirm_upload: ConfirmUpload | None = None,
    on_wait=None,
) -> None:
    """VirusTotal (juez final) para lo que los filtros 1 y 2 no resolvieron: consulta por hash, y solo si VirusTotal
    no lo conoce y el usuario lo autoriza, se sube. De mayor a menor puntaje y con tope de consultas por corrida."""
    pending = [
        f for f in result.files
        if f.filter1 and f.filter1.outcome == INDETERMINADO and not (f.filter2 and f.filter2.decided) and f.hashes
    ]
    if not pending:
        return
    pending.sort(key=lambda f: -f.filter1.score)
    if client is None:
        key = get_vt_key(config)
        if key is None:
            result.vt_hint = ("No hay clave de VirusTotal: ponla en VT_API_KEY como variable de entorno o en el "
                              "archivo .env local.")
            for f in pending:
                f.vt = VtResult(VT_NO_DISPONIBLE)
                f.filter3 = decide_vt(f.vt, config)
            return
        parts = urllib.parse.urlsplit(config.vt_base_url)
        if not has_connection(parts.hostname or "www.virustotal.com", parts.port or 443):
            result.vt_hint = "Sin conexión a internet: VirusTotal (filtro 3) no se consultó."
            for f in pending:
                f.vt = VtResult(VT_OMITIDO, error="sin conexión a internet")
                f.filter3 = decide_vt(f.vt, config)
            return
        client = VirusTotalClient(key, config, on_wait=on_wait)

    used = 0
    for f in pending:
        network = used < config.vt_max_files
        f.vt = client.check(f.hashes.sha256, f.path, f.size, confirm_upload, network=network)
        if network and not f.vt.cached and f.vt.status != VT_OMITIDO:
            used += 1
        f.filter3 = decide_vt(f.vt, config)
    result.vt_usage = client.quota.snapshot()


def _common_root(roots: list[Path]) -> Path:
    try:
        return Path(os.path.commonpath([str(r) for r in roots]))
    except ValueError:  # unidades distintas
        return roots[0]


def scan_paths(targets: list[Path], config: Config | None = None, confirm_upload: ConfirmUpload | None = None,
               on_wait=None, on_progress: ProgressCallback | None = None) -> ScanResult:
    """Analiza uno o varios archivos y carpetas (p. ej. lo que se arrastra a la ventana) en una sola corrida."""
    config = config or Config()
    targets = [Path(t) for t in targets]
    for t in targets:
        if not t.exists():
            raise FileNotFoundError(f"No existe la ruta: {t}")

    def phase(text: str) -> None:
        if on_progress:
            on_progress("fase", 0, 0, text)

    roots = [t if t.is_dir() else t.parent for t in targets]
    result = ScanResult(root=roots[0] if len(set(roots)) == 1 else _common_root(roots))
    paths: list[Path] = []
    seen: set[Path] = set()
    phase("Buscando archivos…")
    for target in targets:
        candidates = [target] if target.is_file() else _walk(target, result)
        for file_path in candidates:
            if file_path in seen:
                continue
            if len(paths) >= config.max_files:
                result.truncated = True
                break
            seen.add(file_path)
            paths.append(file_path)
    _attach_signature_info(result, config)
    result.files = _analyze_many(paths, config, on_progress)
    phase("Validando firmas digitales…")
    finalize(result, config)
    if config.use_ai:
        phase("Consultando a la IA…")
        run_filter2(result, config)
    if config.use_vt:
        phase("Consultando VirusTotal…")
        run_filter3(result, config, confirm_upload=confirm_upload, on_wait=on_wait)
    assign_verdicts(result)
    return result


def scan_path(target: Path, config: Config | None = None, confirm_upload: ConfirmUpload | None = None,
              on_wait=None, on_progress: ProgressCallback | None = None) -> ScanResult:
    return scan_paths([Path(target)], config, confirm_upload, on_wait, on_progress)
