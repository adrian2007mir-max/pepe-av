"""Documentos: Office (OLE y OpenXML con oletools), PDF y RTF. Solo lee bytes; nunca abre ni ejecuta nada.

El PDF se revisa buscando nombres clave (/JavaScript, /OpenAction, /Launch...) al estilo de pdfid,
incluidos los que van dentro de flujos de objetos comprimidos (con tope de tamaño).
"""

import io
import re
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field

from pepeav.config import Config
from pepeav.local.findings import ALTO, BAJO, MEDIO, Finding

OOXML_EXTS = frozenset(
    "docx docm dotx dotm xlsx xlsm xltx xltm xlsb pptx pptm potx potm ppsx ppsm".split()
)
_DANGEROUS_EMBED_EXTS = (".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".lnk", ".jar")
_STRONG_MACRO = (
    "shell", "run", "exec", "powershell", "urldownloadtofile", "createobject", "wscript.shell",
    "environ", "xmlhttp", "adodb.stream", "savetofile",
)
_OBFUSCATION_KEYS = ("hex strings", "base64 strings", "dridex strings", "vba obfuscated strings")


@dataclass
class OfficeAnalysis:
    container: str = ""  # OLE, OpenXML, ...
    has_macros: bool = False
    encrypted: bool = False
    xlm_macros: bool = False
    macro_keywords: dict[str, list[str]] = field(default_factory=dict)  # tipo -> palabras (NO CONFIABLES)
    embedded: list[str] = field(default_factory=list)
    external_links: list[str] = field(default_factory=list)
    valid: bool = True  # False si es un zip con extensión de Office que no tiene estructura de Office
    error: str | None = None
    findings: list[Finding] = field(default_factory=list)


def _clip(s: str, n: int = 120) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


# --- Office -----------------------------------------------------------------


def _scan_macros(vp, a: OfficeAnalysis) -> None:
    results = vp.analyze_macros()
    for kind, keyword, _desc in results:
        items = a.macro_keywords.setdefault(kind, [])
        if keyword not in items and len(items) < 30:
            items.append(str(keyword))
    autoexec = a.macro_keywords.get("AutoExec", [])
    suspicious = a.macro_keywords.get("Suspicious", [])
    strong = sorted({k for k in suspicious if any(s in k.lower() for s in _STRONG_MACRO)})
    obfuscated = [k for k in suspicious if k.lower() in _OBFUSCATION_KEYS] + [
        k for t in ("Hex String", "Base64 String", "Dridex String") for k in a.macro_keywords.get(t, [])
    ]
    iocs = a.macro_keywords.get("IOC", [])

    a.findings.append(Finding(BAJO, "ofc_macros", "El documento contiene macros VBA."))
    if autoexec and strong:
        a.findings.append(Finding(
            ALTO, "ofc_macro_autoejecuta_peligrosa",
            f"Macro que se ejecuta sola ({', '.join(autoexec[:3])}) y usa {', '.join(strong[:4])}."))
    elif autoexec:
        a.findings.append(Finding(MEDIO, "ofc_macro_autoejecuta",
                                  f"Macro que se ejecuta sola al abrir ({', '.join(autoexec[:3])})."))
    if len(strong) >= 3 and not autoexec:
        a.findings.append(Finding(MEDIO, "ofc_macro_peligrosa", f"Macro con varias llamadas de riesgo: {', '.join(strong[:5])}."))
    elif strong and not autoexec:
        a.findings.append(Finding(BAJO, "ofc_macro_llamadas", f"Macro que usa: {', '.join(strong[:5])}."))
    if obfuscated:
        sev = MEDIO if autoexec else BAJO
        a.findings.append(Finding(sev, "ofc_macro_ofuscada", "La macro tiene cadenas codificadas (hex/base64) que pueden esconder texto."))
    if iocs:
        a.findings.append(Finding(BAJO, "ofc_macro_ioc", f"La macro menciona direcciones o archivos ejecutables: {', '.join(_clip(i, 60) for i in iocs[:3])}."))


_REL_RE = re.compile(r"<Relationship\b[^>]*>", re.I)


def _attr(tag: str, name: str) -> str:
    m = re.search(rf'\b{name}\s*=\s*"([^"]*)"', tag, re.I)
    return m.group(1) if m else ""


def _scan_ooxml_structure(data: bytes, ext: str, a: OfficeAnalysis) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        a.valid = False
        return
    with zf:
        names = zf.namelist()
        if "[Content_Types].xml" not in names:
            a.valid = False
            return
        lower = [n.lower() for n in names]
        if ext in ("docx", "xlsx", "pptx", "dotx", "xltx", "potx", "ppsx") and any(n.endswith("vbaproject.bin") for n in lower):
            a.findings.append(Finding(MEDIO, "ofc_macro_en_formato_sin_macros",
                                      f"Tiene un proyecto de macros pero su extensión (.{ext}) no admite macros."))
        embedded = [n for n in names if "/embeddings/" in n.lower() or "/activex/" in n.lower()]
        a.embedded = embedded[:20]
        if embedded:
            dangerous = [n for n in embedded if n.lower().endswith(_DANGEROUS_EMBED_EXTS)]
            if dangerous:
                a.findings.append(Finding(ALTO, "ofc_incrustado_peligroso",
                                          f"Lleva un archivo ejecutable o script incrustado: {', '.join(dangerous[:3])}."))
            else:
                a.findings.append(Finding(BAJO, "ofc_incrustados", f"Tiene {len(embedded)} objeto(s) incrustado(s) (embeddings/ActiveX)."))
        # Relaciones externas: plantilla remota, objetos OLE remotos, rutas UNC (robo de hash NTLM).
        for n in names:
            if not n.endswith(".rels"):
                continue
            try:
                xml = zf.read(n)[:2_000_000].decode("utf-8", errors="replace")
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error):
                continue
            for tag in _REL_RE.findall(xml):
                if _attr(tag, "TargetMode").lower() != "external":
                    continue
                rtype = _attr(tag, "Type").lower()
                target = _attr(tag, "Target")
                unc = target.startswith(("\\\\", "file:", "//"))
                remote = target.lower().startswith(("http://", "https://", "ftp://")) or unc
                if rtype.endswith("/attachedtemplate"):
                    a.external_links.append(target)
                    a.findings.append(Finding(ALTO if remote else MEDIO, "ofc_plantilla_remota",
                                              f"Carga una plantilla externa (inyección de plantilla): «{_clip(target)}»."))
                elif rtype.endswith(("/oleobject", "/frame", "/subdocument")):
                    a.external_links.append(target)
                    a.findings.append(Finding(ALTO, "ofc_objeto_remoto",
                                              f"Enlaza un objeto externo que se carga al abrir: «{_clip(target)}»."))
                elif unc and rtype.endswith("/image"):
                    a.external_links.append(target)
                    a.findings.append(Finding(MEDIO, "ofc_unc",
                                              f"Una imagen apunta a una ruta de red (puede filtrar el hash NTLM): «{_clip(target)}»."))
        # Campos DDE en Word.
        for n in [n for n in names if n.startswith("word/") and n.endswith(".xml")][:20]:
            try:
                xml = zf.read(n)[:5_000_000].decode("utf-8", errors="replace")
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error):
                continue
            if re.search(r"<w:instrText[^>]*>[^<]{0,300}\bDDE(?:AUTO)?\b|w:instr=\"[^\"]{0,300}\bDDE(?:AUTO)?\b", xml, re.I):
                a.findings.append(Finding(ALTO, "ofc_dde", "Contiene un campo DDE (ejecuta comandos al abrir el documento)."))
                break


def _scan_ole_structure(data: bytes, a: OfficeAnalysis) -> None:
    try:
        import olefile

        if not olefile.isOleFile(data):
            return
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception:  # noqa: BLE001 - un OLE roto no debe frenar el análisis
        return
    try:
        streams = ["/".join(s) for s in ole.listdir(streams=True, storages=False)]
    finally:
        ole.close()
    joined = "\n".join(streams)
    if "EncryptedPackage" in streams:
        a.encrypted = True
    if "Equation Native" in joined:
        a.findings.append(Finding(MEDIO, "ofc_equation", "Usa el Editor de Ecuaciones antiguo (vector de ataques conocidos, p. ej. CVE-2017-11882)."))
    embedded = [s for s in streams if "ObjectPool" in s or "Ole10Native" in s]
    if embedded:
        a.embedded = embedded[:20]
        a.findings.append(Finding(BAJO, "ofc_incrustados", f"Tiene {len(embedded)} objeto(s) OLE incrustado(s)."))


def analyze_office(name: str, data: bytes, ext: str, config: Config) -> OfficeAnalysis:
    from oletools.olevba import VBA_Parser

    a = OfficeAnalysis()
    if data.startswith(b"PK"):
        _scan_ooxml_structure(data, ext, a)
        if not a.valid:
            return a
    else:
        _scan_ole_structure(data, a)
        if a.encrypted:
            a.findings.append(Finding(MEDIO, "ofc_cifrado", "Documento cifrado con contraseña: no se puede inspeccionar por dentro."))
            return a

    vp = None
    try:
        vp = VBA_Parser(name, data=data)
        a.container = vp.type
        if vp.detect_is_encrypted():
            a.encrypted = True
            a.findings.append(Finding(MEDIO, "ofc_cifrado", "Documento cifrado con contraseña: no se puede inspeccionar por dentro."))
            return a
        a.has_macros = bool(vp.detect_vba_macros())
        if a.has_macros:
            _scan_macros(vp, a)
            try:
                stomped = vp.detect_vba_stomping()
                if isinstance(stomped, tuple):
                    stomped = stomped[0]
                if stomped:
                    a.findings.append(Finding(ALTO, "ofc_vba_stomping", "El código de las macros fue manipulado (VBA stomping): lo que se ve no es lo que se ejecuta."))
            except Exception:  # noqa: BLE001
                pass
        try:
            if vp.detect_xlm_macros():
                a.xlm_macros = True
                a.findings.append(Finding(MEDIO, "ofc_xlm", "Contiene macros XLM (Excel 4.0), muy usadas por malware."))
        except Exception:  # noqa: BLE001
            pass
    except Exception as e:  # noqa: BLE001 - oletools lanza errores variados con archivos rotos
        a.error = f"{type(e).__name__}: {e}"
        a.findings.append(Finding(BAJO, "ofc_ilegible", f"No se pudo leer como documento de Office ({_clip(a.error, 80)})."))
    finally:
        if vp is not None:
            vp.close()
    return a


# --- PDF --------------------------------------------------------------------

_WATCH = (
    "JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI", "SubmitForm",
    "ImportData", "RichMedia", "XFA", "Encrypt", "ObjStm", "GoToR", "GoToE", "Movie", "Sound",
    "U3D", "JBIG2Decode",
)
_NAME_RE = re.compile(rb"/([A-Za-z0-9#_.\-]{1,40})")
_HEX_ESC_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_URI_RE = re.compile(rb"/URI\s*\(([^)]{1,300})\)")
_PAYLOAD_EXTS = (".exe", ".dll", ".ps1", ".bat", ".vbs", ".hta", ".scr", ".msi", ".zip", ".js")


@dataclass
class PdfAnalysis:
    version: str = ""
    keywords: dict[str, int] = field(default_factory=dict)
    hex_obfuscated: int = 0  # nombres clave escritos con #xx
    object_streams_scanned: int = 0
    encrypted: bool = False
    uris: list[str] = field(default_factory=list)  # DATOS NO CONFIABLES
    findings: list[Finding] = field(default_factory=list)


def _count_names(blob: bytes, counts: Counter, obf: list[int]) -> None:
    for m in _NAME_RE.finditer(blob):
        raw = m.group(1)
        name = _HEX_ESC_RE.sub(lambda h: bytes([int(h.group(1), 16)]), raw).decode("latin-1")
        if name == "OpenAction" and blob[m.end():m.end() + 20].lstrip().startswith(b"["):
            continue  # /OpenAction [pág /XYZ ...] es solo el zoom inicial, no una acción
        if name in _WATCH:
            counts[name] += 1
            if raw != name.encode("latin-1"):
                obf[0] += 1


def _object_streams(data: bytes, limit_total: int = 32 * 1024 * 1024, limit_streams: int = 50):
    """Descomprime (con tope) los flujos /ObjStm para buscar nombres clave escondidos dentro."""
    total = 0
    pos = 0
    for _ in range(limit_streams):
        pos = data.find(b"/ObjStm", pos)
        if pos < 0:
            return
        start = data.find(b"stream", pos)
        if start < 0:
            return
        start += len(b"stream")
        if data[start:start + 2] == b"\r\n":
            start += 2
        elif data[start:start + 1] in (b"\n", b"\r"):
            start += 1
        end = data.find(b"endstream", start)
        pos += 7
        if end < 0:
            continue
        try:
            out = zlib.decompressobj().decompress(data[start:end], min(8 * 1024 * 1024, limit_total - total))
        except zlib.error:
            continue
        total += len(out)
        yield out
        if total >= limit_total:
            return


def analyze_pdf(data: bytes, config: Config) -> PdfAnalysis:
    a = PdfAnalysis()
    m = re.match(rb"%PDF-(\d\.\d)", data)
    a.version = m.group(1).decode() if m else ""
    scan = data[: config.max_scan_bytes]
    counts: Counter = Counter()
    obf = [0]
    _count_names(scan, counts, obf)
    for stream in _object_streams(scan):
        a.object_streams_scanned += 1
        _count_names(stream, counts, obf)
    a.keywords = dict(counts)
    a.hex_obfuscated = obf[0]
    a.encrypted = counts["Encrypt"] > 0
    for m in _URI_RE.finditer(scan):
        uri = m.group(1).decode("latin-1")
        if uri not in a.uris and len(a.uris) < config.max_strings_per_category:
            a.uris.append(_clip(uri, config.max_string_length))

    js = counts["JavaScript"] + counts["JS"]
    auto = counts["OpenAction"]  # /AA (acciones de campos y páginas) es habitual en formularios legítimos
    add = a.findings.append
    if js:
        if auto:
            sev = ALTO if (counts["Launch"] or counts["EmbeddedFile"] or obf[0]) else MEDIO
            add(Finding(sev, "pdf_js_auto", "Tiene JavaScript que se ejecuta al abrir el PDF"
                        + (" y además lanza programas, trae archivos incrustados u oculta nombres." if sev == ALTO else ".")))
        else:
            add(Finding(BAJO, "pdf_js", "Contiene JavaScript (los formularios legítimos también lo usan)."))
    if counts["Launch"]:
        add(Finding(ALTO if auto else MEDIO, "pdf_launch", "Puede lanzar programas externos (/Launch)."))
    if counts["EmbeddedFile"]:
        add(Finding(MEDIO if (js or auto) else BAJO, "pdf_incrustado", "Lleva archivos incrustados."))
    if obf[0]:
        add(Finding(MEDIO, "pdf_nombres_ofuscados", f"{obf[0]} nombre(s) clave escritos en hexadecimal para esconderse (ofuscación)."))
    if counts["RichMedia"] or counts["Movie"] or counts["Sound"] or counts["U3D"]:
        add(Finding(BAJO, "pdf_multimedia", "Contiene contenido multimedia activo (RichMedia/Movie/Sound/U3D)."))
    if counts["SubmitForm"] or counts["ImportData"]:
        add(Finding(BAJO, "pdf_formulario", "Puede enviar o importar datos de formularios."))
    if counts["XFA"]:
        add(Finding(BAJO, "pdf_xfa", "Usa formularios XFA (dinámicos)."))
    if a.encrypted:
        add(Finding(BAJO, "pdf_cifrado", "El PDF está cifrado: parte de su contenido no se puede inspeccionar."))
    payload = [u for u in a.uris if u.lower().split("?")[0].endswith(_PAYLOAD_EXTS)]
    if payload:
        add(Finding(MEDIO, "pdf_uri_payload", f"Un enlace apunta a un archivo descargable: «{_clip(payload[0])}»."))
    if b"%%EOF" not in data[-2048:]:
        add(Finding(BAJO, "pdf_truncado", "No termina con %%EOF: el PDF está incompleto o manipulado."))
    return a


# --- RTF --------------------------------------------------------------------


@dataclass
class RtfAnalysis:
    findings: list[Finding] = field(default_factory=list)


def analyze_rtf(data: bytes, config: Config) -> RtfAnalysis:
    a = RtfAnalysis()
    scan = data[: config.max_scan_bytes].decode("latin-1")
    low = scan.lower()
    objdata = "\\objdata" in low
    equation = re.search(r"\\objclass\s+equation", low) is not None
    linked = "\\objautlink" in low or "\\objlink" in low
    update = "\\objupdate" in low
    if objdata:
        a.findings.append(Finding(MEDIO, "rtf_objeto", "Lleva un objeto OLE incrustado (\\objdata)."))
    if equation:
        a.findings.append(Finding(ALTO, "rtf_equation", "Incrusta un objeto del Editor de Ecuaciones (vector de CVE-2017-11882)."))
    if update:
        a.findings.append(Finding(ALTO if (linked or objdata) else MEDIO, "rtf_objupdate",
                                  "Actualiza objetos automáticamente al abrir (\\objupdate): se usa en ataques de documentos."))
    if linked:
        a.findings.append(Finding(MEDIO, "rtf_enlazado", "Tiene un objeto enlazado (puede cargarse desde un servidor externo)."))
    return a
