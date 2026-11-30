"""Análisis estático de scripts (.ps1 .bat .cmd .vbs .js y parientes). Solo lee texto; nunca ejecuta.

Busca ofuscación (base64 largo, caracteres armados, backticks...), descarga y ejecución remota,
manipulación de Windows Defender y los patrones clásicos de cada lenguaje. Los fragmentos
guardados vienen del archivo: son DATOS NO CONFIABLES.
"""

import base64
import binascii
import re
from dataclasses import dataclass, field

from pepeav.config import Config
from pepeav.local.findings import ALTO, BAJO, MEDIO, Finding
from pepeav.local.strings_scan import scan_text

# extensión -> lenguaje
SCRIPT_LANGS = {
    "ps1": "powershell", "psm1": "powershell",
    "bat": "batch", "cmd": "batch",
    "vbs": "vbscript", "vbe": "vbscript",
    "js": "javascript", "jse": "javascript",
    "wsf": "wsh", "wsh": "wsh", "hta": "hta",
}
SCRIPT_EXTS = frozenset(SCRIPT_LANGS)

_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
_SUSPICIOUS_DECODED = re.compile(
    r"https?://|\biex\b|invoke-|downloadstring|new-object|createobject|wscript|cmd(?:\.exe)? /c|powershell|-nop\b",
    re.I,
)


@dataclass
class ScriptAnalysis:
    language: str
    length: int
    truncated: bool = False
    indicators: dict[str, list[str]] = field(default_factory=dict)  # DATOS NO CONFIABLES
    findings: list[Finding] = field(default_factory=list)


def decode_script(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    if len(data) >= 4 and data[1:2] == b"\x00" and data.count(b"\x00") > len(data) // 4:
        return data.decode("utf-16-le", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def _count(pattern: str, text: str) -> int:
    return len(re.findall(pattern, text, re.I))


def _has(pattern: str, text: str) -> bool:
    return re.search(pattern, text, re.I) is not None


def _clip(s: str, n: int = 120) -> str:
    s = s.strip().replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"


def _decode_b64(blob: str) -> bytes | None:
    blob = blob[: len(blob) // 4 * 4]
    try:
        return base64.b64decode(blob, validate=False)
    except (binascii.Error, ValueError):
        return None


def _generic(text: str, add) -> None:
    # Bloques base64 largos y qué esconden.
    blobs = _BASE64_RE.findall(text)
    if blobs:
        longest = max(blobs, key=len)
        decoded = _decode_b64(longest) or b""
        as_text = decoded.decode("utf-16-le", errors="ignore") + "\n" + decoded.decode("latin-1")
        if decoded.startswith(b"MZ"):
            add(ALTO, "scr_b64_ejecutable", f"Un bloque base64 de {len(longest)} caracteres es un ejecutable de Windows (MZ).")
        elif decoded.startswith(b"\x1f\x8b"):
            add(MEDIO, "scr_b64_comprimido", f"Un bloque base64 de {len(longest)} caracteres esconde datos comprimidos (gzip).")
        elif _SUSPICIOUS_DECODED.search(as_text):
            add(ALTO, "scr_b64_script", f"Un bloque base64 de {len(longest)} caracteres decodifica a código con palabras sospechosas.")
        else:
            add(MEDIO, "scr_b64_largo", f"Contiene un bloque base64 de {len(longest)} caracteres.")
    if any(len(line) > 10_000 for line in text.splitlines()):
        add(BAJO, "scr_linea_larga", "Tiene líneas de más de 10 000 caracteres (típico de código minimizado u ofuscado).")
    if _has(r"set-mppreference\s+-disable\w+\s+\$?(?:true|1)|add-mppreference\s+-exclusion|disableantispyware"
            r"|sc(?:\.exe)?\s+(?:stop|config)\s+windefend", text):
        add(ALTO, "scr_defender", "Intenta desactivar Windows Defender o añadir exclusiones.")
    if _has(r"taskkill.{0,30}(?:msmpeng|mbam|avgui|avastsvc|mcshield|bdagent|ekrn|egui|avp\.exe)", text):
        add(ALTO, "scr_mata_antivirus", "Intenta terminar procesos de antivirus.")
    if _has(r"wbadmin\s+delete|fsutil\s+usn\s+deletejournal", text):
        add(ALTO, "scr_borra_respaldos", "Borra respaldos o el diario del sistema de archivos (típico de ransomware).")


def _powershell(text: str, add) -> None:
    # Un backtick antes de una letra que no es secuencia de escape (`n `t `r...) no hace nada: solo ofusca.
    if (n := _count(r"[A-Za-z]`(?![0abefnrtvu])[A-Za-z]", text)) >= 4:
        add(MEDIO, "scr_ps_backticks", f"{n} backticks innecesarios en medio de palabras (ofuscación de PowerShell).")
    if (n := _count(r"\[char\]\s*(?:0x[0-9a-f]+|\d+)", text)) >= 10:
        add(MEDIO, "scr_ps_char", f"Texto armado con {n} conversiones [char] (ofuscación).")
    if (n := _count(r"'\s*\+\s*'", text)) >= 40:
        add(MEDIO, "scr_ps_concat", f"{n} cadenas partidas con '+' (ofuscación).")
    elif n >= 15:
        add(BAJO, "scr_ps_concat", f"{n} cadenas partidas con '+'.")
    if _has(r"\{\d+\}\{\d+\}\{\d+\}.{0,15}-f\b", text):
        add(BAJO, "scr_ps_formato", "Usa el operador -f con muchos marcadores seguidos (ofuscación).")
    if _has(r"righttoleft|\[array\]::reverse", text):
        add(BAJO, "scr_ps_reverso", "Invierte texto o arreglos (puede ser ofuscación, pero también es habitual).")
    if _has(r"-bxor\b", text):
        add(BAJO, "scr_ps_xor", "Usa -bxor (posible decodificación XOR).")
    if _has(r"frombase64string\s*\(", text) and _has(
        r"\b(?:iex|invoke-expression)\b|\[scriptblock\]::create|\[reflection\.assembly\]::load", text
    ):
        add(ALTO, "scr_ps_decodifica_ejecuta", "Decodifica base64 y ejecuta el resultado.")
    if _has(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|start-bitstransfer|net\.webclient", text) \
            and _has(r"\b(?:iex|invoke-expression)\b|start-process|invoke-item", text):
        add(MEDIO, "scr_ps_descarga_ejecuta",
            "Descarga contenido y lo ejecuta (también lo hacen algunos instaladores legítimos).")
    if _has(r"amsiutils|amsiinitfailed|amsiscanbuffer|amsicontext", text):
        add(ALTO, "scr_ps_amsi", "Intenta desactivar AMSI (el escáner de scripts de Windows).")
    if _has(r"virtualalloc", text) and _has(r"createthread|memmove|marshal\]::copy", text) and _has(r"add-type|dllimport", text):
        add(ALTO, "scr_ps_shellcode", "Reserva memoria y ejecuta código nativo desde PowerShell (cargador de shellcode).")


def _batch(text: str, add) -> None:
    if (n := _count(r"%[A-Za-z0-9_]+:~-?\d+(?:,-?\d+)?%", text)) >= 10:
        add(MEDIO, "scr_bat_subcadenas", f"{n} expansiones de subcadenas de variables (ofuscación de batch).")
    if _has(r"del\s+(?:/\w\s+)*\"?%~(?:f0|dpnx0)", text):
        add(BAJO, "scr_bat_autoborrado", "El script se borra a sí mismo al terminar.")
    if _has(r"attrib\s+\+[hs]\s+\+[hs]", text):
        add(BAJO, "scr_bat_oculta", "Oculta archivos con attrib +h +s.")


_XMLHTTP = r"msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest"
_SHELL_RUN = r"wscript\.shell|shell\.application|\.shellexecute"  # sin ".exec(": en JS es RegExp.exec


def _vbs_js_common(text: str, add) -> None:
    has_http = _has(_XMLHTTP, text)
    has_stream = _has(r"adodb\.stream", text)
    has_run = _has(_SHELL_RUN, text)
    if has_http and has_stream and has_run:
        add(ALTO, "scr_wsh_descargador", "Descarga un archivo, lo guarda y lo ejecuta (XMLHTTP + ADODB.Stream + Shell).")
    elif has_http and has_run:
        add(MEDIO, "scr_wsh_descarga_ejecuta", "Combina descarga HTTP con ejecución de comandos.")
    if _has(r"winmgmts", text) and _has(r"win32_process", text) and _has(r"\.create\b", text):
        add(MEDIO, "scr_wsh_wmi", "Crea procesos a través de WMI.")


def _vbscript(text: str, add) -> None:
    chr_hits = _count(r"\bchrw?\s*\(\s*\d+", text)
    if chr_hits >= 20:
        add(MEDIO, "scr_vbs_chr", f"Texto armado con {chr_hits} llamadas a Chr() (ofuscación).")
    reverse_hits = _count(r"strreverse\s*\(", text)
    if reverse_hits >= 3:
        add(MEDIO, "scr_vbs_strreverse", f"Invierte texto {reverse_hits} veces con StrReverse (ofuscación).")
    if _has(r"(?<![.\w])(?:executeglobal|execute|eval)\s*\(", text):
        sev = MEDIO if chr_hits >= 20 or reverse_hits >= 3 else BAJO
        add(sev, "scr_vbs_execute", "Ejecuta texto como código (Execute/Eval).")
    _vbs_js_common(text, add)


def _javascript(text: str, add) -> None:
    if (n := _count(r"fromcharcode", text)) >= 10:
        add(MEDIO, "scr_js_fromcharcode", f"Texto armado con {n} llamadas a fromCharCode (ofuscación).")
    n_hex, n_uni = _count(r"\\x[0-9a-f]{2}", text), _count(r"\\u[0-9a-f]{4}", text)
    if n_hex >= 100 or n_uni >= 2000:  # las tablas de idiomas legítimas usan muchos \u
        add(MEDIO, "scr_js_escapes", f"{n_hex + n_uni} secuencias de escape hexadecimal/unicode (ofuscación).")
    if (n := _count(r"\b_0x[0-9a-f]{4,6}\b", text)) >= 10:
        add(MEDIO, "scr_js_ofuscador", f"{n} nombres del tipo _0x1a2b (firma de ofuscadores).")
    if _has(r"\beval\s*\(", text):
        sev = MEDIO if _has(r"unescape|\batob\b|fromcharcode|decodeuricomponent", text) else BAJO
        add(sev, "scr_js_eval", "Usa eval() sobre texto construido." if sev == MEDIO else "Usa eval().")
    if _has(r"activexobject", text) and _has(r"wscript\.shell", text):
        add(BAJO, "scr_js_wscript", "Usa ActiveXObject con WScript.Shell.")
    _vbs_js_common(text, add)


def analyze_script(name: str, data: bytes, config: Config) -> ScriptAnalysis:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    language = SCRIPT_LANGS.get(ext, "desconocido")
    truncated = len(data) > config.max_script_bytes
    if truncated:
        data = data[: config.max_script_bytes]
    result = ScriptAnalysis(language=language, length=len(data), truncated=truncated)

    def add(sev: str, code: str, message: str) -> None:
        result.findings.append(Finding(sev, code, message))

    if data.startswith(b"#@~^"):
        add(MEDIO, "scr_codificado", "Codificado con Script Encoder (.vbe/.jse): el código real está oculto.")

    text = decode_script(data)
    _generic(text, add)
    _powershell(text, add)  # PowerShell aparece embebido en todos los demás lenguajes
    if language == "batch":
        _batch(text, add)
    if language in ("vbscript", "wsh", "hta"):
        _vbscript(text, add)
    if language in ("javascript", "wsh", "hta"):
        _javascript(text, add)

    # Reglas comunes de strings (URLs, IPs, PowerShell codificado, claves de registro, comandos).
    scan = scan_text(text, config)
    result.indicators = scan.indicators
    existing = {f.code for f in result.findings}
    result.findings.extend(f for f in scan.findings if f.code not in existing)
    return result
