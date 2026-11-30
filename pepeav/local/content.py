"""Análisis de contenido en memoria: decide qué analizadores aplicar según el tipo REAL del archivo.

Sirve igual para un archivo suelto y para cada archivo dentro de un comprimido (recursivo,
con los límites de `archives`). Todo se hace sobre bytes: nada se ejecuta ni se escribe en disco.
"""

import re
from dataclasses import dataclass, field

from pepeav.config import Config
from pepeav.local.archives import (
    ARCHIVE_KINDS,
    UNSUPPORTED_KINDS,
    ArchiveAnalysis,
    ArchiveBudget,
    analyze_archive,
    unsupported_finding,
)
from pepeav.local import yara_scan
from pepeav.local.filetype import INFO, FileTypeResult, check_file_type, name_findings
from pepeav.local.findings import ALTO, BAJO, MEDIO, SEVERITY_ORDER, Finding
from pepeav.local.hashing import Hashes, hash_bytes
from pepeav.local.known_hashes import KnownHashMatch, load_known_hashes
from pepeav.local.office_pdf import (
    OOXML_EXTS,
    OfficeAnalysis,
    PdfAnalysis,
    analyze_office,
    analyze_pdf,
    analyze_rtf,
)
from pepeav.local.pe_analysis import PEAnalysis, analyze_pe
from pepeav.local.script_analysis import SCRIPT_EXTS, ScriptAnalysis, analyze_script
from pepeav.local.strings_scan import StringScan, extract_text, scan_data, scan_text

_INTERPRETERS = re.compile(r"\b(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?\b", re.I)
_LNK_ARGS = re.compile(r"-e(?:nc|ncodedcommand)\b|-w(?:indowstyle)?\s+hidden|-nop\b|\s/c\s|https?://|-ep\s+bypass", re.I)


@dataclass
class ContentResult:
    name: str
    size: int
    filetype: FileTypeResult
    hashes: Hashes | None = None
    pe: PEAnalysis | None = None
    strings: StringScan | None = None
    script: ScriptAnalysis | None = None
    office: OfficeAnalysis | None = None
    pdf: PdfAnalysis | None = None
    archive: ArchiveAnalysis | None = None
    known_hash: KnownHashMatch | None = None  # coincidencia con la lista local de malware
    yara: list[yara_scan.YaraMatch] = field(default_factory=list)  # reglas YARA que saltaron
    findings: list[Finding] = field(default_factory=list)


def known_hash_finding(match: KnownHashMatch) -> Finding:
    return Finding(
        ALTO, "hash_conocido",
        f"El {match.algorithm.upper()} coincide con malware conocido de la lista local: «{match.label or 'sin nombre'}».")


def apply_signatures(res: ContentResult, config: Config, data: bytes | None = None, path=None) -> None:
    """Filtro de firmas: lista local de hashes y reglas YARA (sobre los bytes o sobre la ruta)."""
    if res.hashes is not None:
        res.known_hash = load_known_hashes(config).lookup(res.hashes)
        if res.known_hash:
            res.findings.append(known_hash_finding(res.known_hash))
    ruleset = yara_scan.load_ruleset(config)
    if data is not None:
        res.yara, found = yara_scan.scan_data(ruleset, data, config)
    else:
        res.yara, found = yara_scan.scan_file(ruleset, path, config)
    res.findings.extend(found)


def _analyze_lnk(data: bytes, config: Config) -> list[Finding]:
    text = extract_text(data)
    findings = list(scan_text(text, config).findings)
    interp = _INTERPRETERS.search(text)
    if interp:
        risky = _LNK_ARGS.search(text)
        findings.append(Finding(
            MEDIO if risky else BAJO, "lnk_interprete",
            f"El acceso directo ejecuta un intérprete ({interp.group(0)})" + (" con argumentos sospechosos." if risky else ".")))
    if len(data) > 100_000:
        findings.append(Finding(MEDIO, "lnk_enorme", f"Acceso directo de {len(data) // 1024} KB: puede llevar un programa o script incrustado."))
    return findings


def analyze_content(
    name: str,
    data: bytes,
    config: Config,
    depth: int = 0,
    budget: ArchiveBudget | None = None,
    hashes: Hashes | None = None,
) -> ContentResult:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    ft = check_file_type(base, data[: config.header_size])
    res = ContentResult(name=name, size=len(data), filetype=ft, hashes=hashes or hash_bytes(data))
    res.findings.extend(name_findings(base))
    if ft.severity != INFO:
        res.findings.append(Finding(ft.severity, ft.status, ft.detail))
    apply_signatures(res, config, data=data)
    kind, ext = ft.kind, ft.extension

    def guarded(label: str, fn):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - un archivo raro no debe tumbar todo el análisis
            res.findings.append(Finding(
                BAJO, "analisis_fallido",
                f"Falló el análisis de {label} ({type(e).__name__}: {str(e)[:80]}): ese filtro no pudo revisar el archivo."))
            return None

    def run_archive() -> None:
        def member(n: str, d: bytes, dep: int, bud: ArchiveBudget) -> ContentResult:
            return analyze_content(n, d, config, dep, bud)

        res.archive = guarded("comprimido", lambda: analyze_archive(base, data, kind, config, depth, budget, member))
        if res.archive:
            res.findings.extend(res.archive.findings)

    if kind == "pe":
        res.pe = analyze_pe(data, config)  # no lanza: los errores quedan en parse_error
        res.findings.extend(res.pe.findings)
        res.strings = scan_data(data, config)
        res.findings.extend(res.strings.findings)
    elif kind == "text" and ext in SCRIPT_EXTS:
        res.script = guarded("script", lambda: analyze_script(base, data, config))
        if res.script:
            res.findings.extend(res.script.findings)
    elif kind == "ole" or (kind == "zip" and ext in OOXML_EXTS):
        res.office = guarded("documento de Office", lambda: analyze_office(base, data, ext, config))
        if res.office:
            res.findings.extend(res.office.findings)
            if not res.office.valid:
                res.findings.append(Finding(BAJO, "ofc_invalido", f"Tiene extensión .{ext} pero no es un documento de Office válido."))
        if kind == "zip" and (res.office is None or not res.office.valid):
            run_archive()
    elif kind == "pdf":
        res.pdf = guarded("PDF", lambda: analyze_pdf(data, config))
        if res.pdf:
            res.findings.extend(res.pdf.findings)
    elif kind == "rtf":
        rtf = guarded("RTF", lambda: analyze_rtf(data, config))
        if rtf:
            res.findings.extend(rtf.findings)
    elif kind == "lnk":
        res.findings.extend(guarded("acceso directo", lambda: _analyze_lnk(data, config)) or [])
    elif kind in ARCHIVE_KINDS:
        run_archive()
    elif kind in UNSUPPORTED_KINDS:
        res.findings.append(unsupported_finding(kind))

    res.findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return res
