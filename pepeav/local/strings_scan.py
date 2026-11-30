"""Busca indicadores sospechosos en los strings de un archivo binario.

Extrae strings ASCII y UTF-16LE (como `strings`), los junta en un solo texto y aplica
reglas sobre ese texto. Solo lee bytes. Los fragmentos guardados vienen del archivo
analizado: son DATOS NO CONFIABLES (el filtro 2 debe tratarlos así).
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from pepeav.config import Config
from pepeav.local.findings import ALTO, BAJO, MEDIO, Finding

_ASCII_RE = re.compile(rb"[\x20-\x7e]{6,}")
_WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")

_URL_RE = re.compile(r"https?://[^\s\"'<>\\^`{}|]{4,200}", re.I)
_IP_RE = re.compile(
    r"(?<![\d.])((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?![\d.])(:\d{1,5})?"
)

# Dominios de esquemas XML, autoridades de certificación y Microsoft: sus URLs son ruido normal.
_BENIGN_DOMAINS = (
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "w3.org", "xmlsoap.org",
    "openxmlformats.org", "purl.org", "digicert.com", "verisign.com", "globalsign.com",
    "sectigo.com", "comodoca.com", "usertrust.com", "entrust.net", "godaddy.com",
    "letsencrypt.org", "symcb.com", "symcd.com", "thawte.com",
)
_PAYLOAD_EXTS = (".exe", ".dll", ".ps1", ".bat", ".vbs", ".hta", ".scr", ".msi", ".zip", ".rar", ".7z")


@dataclass(frozen=True)
class _Rule:
    category: str
    code: str
    severity: str
    pattern: re.Pattern
    message: str


def _r(category: str, code: str, severity: str, regex: str, message: str) -> _Rule:
    return _Rule(category, code, severity, re.compile(regex, re.I), message)


_RULES: tuple[_Rule, ...] = (
    # PowerShell sospechoso (con paréntesis o argumentos reales: los nombres de métodos .NET
    # sueltos aparecen en cualquier programa y no cuentan).
    _r("powershell", "ps_encoded", MEDIO, r"-e(?:nc|ncodedcommand)\s+[A-Za-z0-9+/=]{20,}",
       "PowerShell con comando codificado en base64"),
    _r("powershell", "ps_hidden", MEDIO, r"-w(?:indowstyle)?\s+hidden", "PowerShell con ventana oculta"),
    _r("powershell", "ps_bypass", BAJO, r"-(?:ep|executionpolicy)\s+bypass",
       "PowerShell que se salta la política de ejecución"),
    _r("powershell", "ps_iex", BAJO, r"\b(?:iex|invoke-expression)\b\s*[\(\$]", "PowerShell que ejecuta texto como código (IEX)"),
    _r("powershell", "ps_download", MEDIO, r"download(?:string|file)\s*\(|new-object\s+net\.webclient",
       "PowerShell que descarga contenido"),
    # Persistencia por registro / carpeta de inicio.
    _r("registro", "reg_run", BAJO, r"software\\microsoft\\windows\\currentversion\\run(?:once)?\b",
       "Referencia a las claves de inicio automático (Run)"),
    _r("registro", "reg_winlogon", BAJO, r"\\winlogon\\(?:shell|userinit)", "Referencia a Winlogon Shell/Userinit"),
    _r("registro", "reg_ifeo", BAJO, r"image file execution options", "Referencia a Image File Execution Options"),
    _r("registro", "reg_startup", BAJO, r"\\start menu\\programs\\startup", "Referencia a la carpeta de inicio"),
    # Comandos del sistema usados por malware.
    _r("comandos", "cmd_shadow", ALTO, r"vssadmin(?:\.exe)?\s+(?:delete|resize)\s+shadow",
       "Borra copias de sombra (típico de ransomware)"),
    _r("comandos", "cmd_bcdedit", ALTO, r"bcdedit.{0,60}recoveryenabled\s+no",
       "Desactiva la recuperación de Windows (típico de ransomware)"),
    _r("comandos", "cmd_wevtutil", MEDIO, r"wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b", "Borra registros de eventos"),
    _r("comandos", "cmd_certutil", MEDIO, r"certutil.{0,40}-(?:urlcache|decode|decodehex)",
       "certutil usado para descargar o decodificar"),
    _r("comandos", "cmd_bitsadmin", MEDIO, r"bitsadmin.{0,40}/transfer", "bitsadmin usado para descargar"),
    _r("comandos", "cmd_mshta", MEDIO, r"mshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)", "mshta ejecutando contenido remoto o script"),
    _r("comandos", "cmd_regsvr", MEDIO, r"regsvr32.{0,40}/i:https?:", "regsvr32 cargando un script remoto"),
    _r("comandos", "cmd_netuser", MEDIO, r"net1?\s+user\s+\S+\s+\S+\s+/add", "Crea una cuenta de usuario"),
    _r("comandos", "cmd_firewall", MEDIO, r"netsh\s+advfirewall\s+set\s+\w+\s+state\s+off", "Apaga el firewall"),
    _r("comandos", "cmd_wmic", MEDIO, r"wmic.{0,40}process\s+call\s+create", "wmic creando procesos"),
    _r("comandos", "cmd_schtasks", BAJO, r"schtasks(?:\.exe)?\s+/create", "Crea tareas programadas"),
)


@dataclass
class StringScan:
    # categoría -> fragmentos encontrados (truncados, sin repetir). DATOS NO CONFIABLES.
    indicators: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    scanned_bytes: int = 0
    truncated: bool = False


def extract_text(data: bytes) -> str:
    """Strings ASCII y UTF-16LE de los bytes, uno por línea."""
    ascii_part = b"\n".join(_ASCII_RE.findall(data)).decode("latin-1")
    wide_part = b"\n\x00".join(_WIDE_RE.findall(data)).decode("utf-16le", errors="ignore")
    return ascii_part + "\n" + wide_part


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_benign_host(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in _BENIGN_DOMAINS)


def _clip(text: str, n: int) -> str:
    text = text.strip()
    return text if len(text) <= n else text[: n - 1] + "…"


def _add(scan: StringScan, category: str, item: str, config: Config) -> None:
    items = scan.indicators.setdefault(category, [])
    item = _clip(item, config.max_string_length)
    if item not in items and len(items) < config.max_strings_per_category:
        items.append(item)


def _ip_is_noise(ip: str) -> bool:
    octets = [int(o) for o in ip.split(".")]
    if octets[0] in (0, 127, 255):
        return True
    # Cadenas de versión como 1.0.0.0 o 10.0.0.1 son ambiguas: se descartan.
    return octets.count(0) >= 2


def scan_text(text: str, config: Config) -> StringScan:
    scan = StringScan()

    payload_urls: list[str] = []
    ip_host_urls: list[str] = []
    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;)")
        host = _host(url)
        if not host or _is_benign_host(host):
            continue
        _add(scan, "urls", url, config)
        path = urlsplit(url).path.lower() if "://" in url else ""
        if path.endswith(_PAYLOAD_EXTS):
            payload_urls.append(url)
        if _IP_RE.fullmatch(host):
            ip_host_urls.append(url)
    if payload_urls:
        scan.findings.append(
            Finding(MEDIO, "str_url_payload", f"URL que apunta a un archivo descargable: «{_clip(payload_urls[0], 120)}»")
        )
    if ip_host_urls:
        scan.findings.append(
            Finding(BAJO, "str_url_ip", f"URL con dirección IP en lugar de dominio: «{_clip(ip_host_urls[0], 120)}»")
        )

    ips: list[str] = []
    for m in _IP_RE.finditer(text):
        if not _ip_is_noise(m.group(1)):
            full = m.group(0)
            ips.append(full)
            _add(scan, "ips", full, config)
    if ips:
        scan.findings.append(
            Finding(BAJO, "str_ip", f"Contiene direcciones IP incrustadas: «{_clip(ips[0], 60)}»")
        )

    ps_hits = 0
    ps_codes: set[str] = set()
    for rule in _RULES:
        matches = list(rule.pattern.finditer(text))
        if not matches:
            continue
        for m in matches[: config.max_strings_per_category]:
            _add(scan, rule.category, m.group(0), config)
        scan.findings.append(
            Finding(rule.severity, rule.code, f"{rule.message}: «{_clip(matches[0].group(0), 120)}»")
        )
        if rule.category == "powershell":
            ps_hits += 1
            ps_codes.add(rule.code)
    # Solo sube a ALTO con combinaciones típicas de ataque; bypass o iex sueltos son comunes en scripts legítimos.
    if ("ps_encoded" in ps_codes and len(ps_codes) > 1) or (
        "ps_hidden" in ps_codes and ps_codes & {"ps_download", "ps_iex"}
    ):
        scan.findings.append(
            Finding(ALTO, "ps_combinado", f"Varias técnicas de PowerShell sospechoso juntas ({ps_hits})")
        )
    return scan


def scan_data(data: bytes, config: Config) -> StringScan:
    truncated = len(data) > config.max_scan_bytes
    if truncated:
        data = data[: config.max_scan_bytes]
    scan = scan_text(extract_text(data), config)
    scan.scanned_bytes = len(data)
    scan.truncated = truncated
    return scan


def scan_file_strings(path: Path, config: Config) -> StringScan:
    with open(path, "rb") as f:
        return scan_data(f.read(config.max_scan_bytes + 1), config)
