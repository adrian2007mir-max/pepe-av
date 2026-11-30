"""Análisis estático de ejecutables y DLL de Windows con pefile.

Nunca ejecuta ni carga el archivo: solo interpreta sus cabeceras y bytes.
La firma digital se detecta (presente/ausente) pero NO se valida: una tabla de firma
pegada a mano también cuenta como "presente". La validación llega en una fase posterior.
"""

import math
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import pefile

from pepeav.config import Config
from pepeav.local.findings import BAJO, MEDIO, Finding

_IMAGE_SCN_CNT_CODE = 0x00000020
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_WRITE = 0x80000000
_DIR_SECURITY = 4
_DIR_COM_DESCRIPTOR = 14

_MACHINES = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0x1C4: "ARMv7", 0xAA64: "ARM64", 0x200: "IA-64"}

_PACKER_SECTIONS = {
    "upx0", "upx1", "upx2", ".aspack", ".adata", "aspack", ".themida", ".vmp0", ".vmp1",
    ".petite", ".nsp0", ".nsp1", ".nsp2", "mpress1", "mpress2", ".enigma1", ".enigma2",
    ".mew", "fsg!", ".perplex", ".pec",
}

# Familias de APIs de Windows. Los nombres van sin sufijo A/W.
_API_FAMILIES: dict[str, frozenset[str]] = {
    "inyeccion": frozenset({
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "SetThreadContext", "NtSetContextThread",
        "QueueUserAPC", "NtQueueApcThread", "RtlCreateUserThread", "NtWriteVirtualMemory",
        "NtCreateThreadEx",
    }),
    "descarga_directa": frozenset({"URLDownloadToFile", "URLDownloadToCacheFile"}),
    "red": frozenset({
        "InternetOpenUrl", "InternetReadFile", "HttpSendRequest", "WinHttpSendRequest",
        "WinHttpReadData", "InternetOpen", "InternetConnect",
    }),
    "ejecucion": frozenset({
        "ShellExecute", "ShellExecuteEx", "WinExec", "CreateProcess", "CreateProcessAsUser",
        "CreateProcessWithLogon", "CreateProcessWithToken",
    }),
    "persistencia": frozenset({
        "CreateService", "ChangeServiceConfig", "RegSetValueEx", "RegCreateKeyEx", "RegSetKeyValue",
    }),
    "antidepuracion": frozenset({
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "ZwQueryInformationProcess", "NtSetInformationThread", "ZwSetInformationThread",
        "OutputDebugString",
    }),
    "teclado": frozenset({
        "GetAsyncKeyState", "SetWindowsHookEx", "GetKeyboardState", "GetRawInputData",
        "RegisterRawInputDevices",
    }),
    "carga_dinamica": frozenset({
        "GetProcAddress", "LoadLibrary", "LoadLibraryEx", "LdrLoadDll", "LdrGetProcedureAddress",
    }),
}
_ALL_APIS = frozenset().union(*_API_FAMILIES.values())


@dataclass
class SectionInfo:
    name: str  # con los bytes no imprimibles cambiados por "?"
    odd_name: bool  # vacío o con bytes no imprimibles
    rva: int
    virtual_size: int
    raw_size: int
    raw_offset: int
    entropy: float | None
    executable: bool
    writable: bool


@dataclass
class PEAnalysis:
    parse_error: str | None = None
    machine: str = ""
    is_dll: bool = False
    is_dotnet: bool = False
    timestamp: int = 0
    entry_point: int = 0
    sections: list[SectionInfo] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)  # dll -> funciones
    import_count: int = 0
    api_families: dict[str, list[str]] = field(default_factory=dict)  # familia -> APIs importadas
    signature_present: bool = False
    signature_size: int = 0
    overlay_size: int = 0
    overlay_entropy: float | None = None
    warnings: list[str] = field(default_factory=list)  # advertencias de pefile
    findings: list[Finding] = field(default_factory=list)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return max(0.0, -sum(c / n * math.log2(c / n) for c in Counter(data).values()))


def _canon(name: str) -> str | None:
    """Nombre canónico (sin sufijo A/W) si la API está en alguna familia vigilada."""
    if name in _ALL_APIS:
        return name
    if name and name[-1] in "AW" and name[:-1] in _ALL_APIS:
        return name[:-1]
    return None


def _safe_name(raw: bytes) -> tuple[str, bool]:
    raw = raw.rstrip(b"\x00")
    odd = not raw or any(b < 0x20 or b > 0x7E for b in raw)
    return "".join(chr(b) if 0x20 <= b <= 0x7E else "?" for b in raw), odd


def _collect_imports(pe: "pefile.PE") -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []) or []:
            dll = entry.dll.decode("latin-1", errors="replace").lower() if entry.dll else "?"
            funcs = result.setdefault(dll, [])
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("latin-1", errors="replace"))
                else:
                    funcs.append(f"ordinal {imp.ordinal}")
    return result


def _analyze_sections(pe: "pefile.PE", file_size: int, config: Config) -> list[SectionInfo]:
    data = pe.__data__
    out = []
    for s in pe.sections:
        name, odd = _safe_name(s.Name)
        entropy = None
        if s.SizeOfRawData and s.PointerToRawData < file_size:
            start = s.PointerToRawData
            end = start + min(s.SizeOfRawData, config.max_entropy_bytes)
            entropy = shannon_entropy(bytes(data[start:min(end, file_size)]))
        out.append(
            SectionInfo(
                name=name,
                odd_name=odd,
                rva=s.VirtualAddress,
                virtual_size=s.Misc_VirtualSize,
                raw_size=s.SizeOfRawData,
                raw_offset=s.PointerToRawData,
                entropy=entropy,
                executable=bool(s.Characteristics & (_IMAGE_SCN_MEM_EXECUTE | _IMAGE_SCN_CNT_CODE)),
                writable=bool(s.Characteristics & _IMAGE_SCN_MEM_WRITE),
            )
        )
    return out


def _section_at(sections: list[SectionInfo], rva: int) -> int | None:
    for i, s in enumerate(sections):
        if s.rva <= rva < s.rva + max(s.virtual_size, s.raw_size):
            return i
    return None


def _build_findings(a: PEAnalysis) -> list[Finding]:
    f: list[Finding] = []

    for s in a.sections:
        if s.executable and s.writable:
            f.append(Finding(MEDIO, "pe_seccion_wx",
                             f"La sección «{s.name}» es escribible y ejecutable a la vez (típico de código que se modifica solo)."))
        if s.executable and s.entropy is not None and s.raw_size >= 1024 and s.entropy >= 7.0:
            f.append(Finding(MEDIO, "pe_entropia_codigo",
                             f"La sección de código «{s.name}» tiene entropía {s.entropy:.2f}: probablemente empaquetada o cifrada."))
        elif (not s.executable and s.raw_size >= 64 * 1024 and s.entropy is not None
              and s.entropy >= 7.5 and s.name.lower() != ".rsrc"):
            f.append(Finding(BAJO, "pe_entropia_datos",
                             f"La sección de datos «{s.name}» tiene entropía {s.entropy:.2f}: puede esconder datos cifrados o comprimidos."))
        if s.executable and s.raw_size == 0 and s.virtual_size >= 0x1000:
            f.append(Finding(MEDIO, "pe_seccion_vacia",
                             f"La sección ejecutable «{s.name}» no tiene datos en disco pero reserva memoria (típico de empaquetadores)."))
        if s.name.lower() in _PACKER_SECTIONS:
            f.append(Finding(MEDIO, "pe_empaquetador",
                             f"Nombre de sección de empaquetador conocido: «{s.name}»."))
        elif s.odd_name:
            f.append(Finding(BAJO, "pe_seccion_nombre_raro", "Una sección tiene nombre vacío o con caracteres no imprimibles."))

    if a.entry_point and a.sections:
        idx = _section_at(a.sections, a.entry_point)
        if idx is None:
            f.append(Finding(MEDIO, "pe_ep_fuera",
                             "El punto de entrada no cae dentro de ninguna sección."))
        else:
            sec = a.sections[idx]
            if not sec.executable:
                f.append(Finding(MEDIO, "pe_ep_no_ejecutable",
                                 f"El punto de entrada está en la sección «{sec.name}», que no es de código."))
            elif (idx == len(a.sections) - 1 and len(a.sections) >= 3
                  and sec.name.lower() not in (".text", ".code", "text")):
                f.append(Finding(BAJO, "pe_ep_ultima_seccion",
                                 f"El punto de entrada está en la última sección («{sec.name}»), típico de empaquetadores."))

    fam = a.api_families
    inj = fam.get("inyeccion", [])
    if len(inj) >= 3:
        # Solo MEDIO: depuradores, antivirus y hasta kernel32.dll importan estas mismas APIs.
        # El puntaje (fase 5) lo sube si se combina con empaquetado, sin firma, etc.
        f.append(Finding(MEDIO, "pe_api_inyeccion",
                         f"Importa varias APIs de inyección de procesos: {', '.join(inj[:6])} "
                         "(también las usan depuradores y herramientas de seguridad)."))
    elif len(inj) == 2:
        f.append(Finding(BAJO, "pe_api_inyeccion",
                         f"Importa APIs que permiten tocar otros procesos: {', '.join(inj)}."))
    if fam.get("descarga_directa"):
        f.append(Finding(MEDIO, "pe_api_descarga",
                         f"Importa APIs de descarga directa de archivos: {', '.join(fam['descarga_directa'])}."))
    if (fam.get("red") or fam.get("descarga_directa")) and fam.get("ejecucion") and fam.get("persistencia"):
        f.append(Finding(BAJO, "pe_api_descargador",
                         "Combina red, ejecución de procesos y persistencia (patrón de descargador; también lo usan actualizadores legítimos)."))
    anti = [x for x in fam.get("antidepuracion", []) if x != "IsDebuggerPresent"]
    if len(anti) >= 2:
        f.append(Finding(BAJO, "pe_api_antidepuracion", f"Importa APIs de antidepuración: {', '.join(anti)}."))
    if len(fam.get("teclado", [])) >= 2:
        f.append(Finding(MEDIO, "pe_api_teclado",
                         f"Importa varias APIs de captura de teclado: {', '.join(fam['teclado'])}."))

    if not a.is_dotnet and not a.is_dll:
        if a.import_count == 0:
            f.append(Finding(MEDIO, "pe_sin_importaciones",
                             "Es un ejecutable sin ninguna importación: suele indicar empaquetado o código suelto."))
        elif (a.import_count <= 10 and "GetProcAddress" in fam.get("carga_dinamica", [])
              and any(n.startswith(("LoadLibrary", "LdrLoadDll")) for n in fam.get("carga_dinamica", []))):
            f.append(Finding(MEDIO, "pe_pocas_importaciones",
                             f"Solo {a.import_count} importaciones y resuelve el resto en ejecución (GetProcAddress/LoadLibrary): típico de empaquetado."))

    if a.signature_size and not a.signature_present:
        f.append(Finding(BAJO, "pe_firma_inconsistente",
                         "La tabla de firma digital apunta fuera del archivo."))
    return f


def analyze_pe(source: Path | bytes, config: Config) -> PEAnalysis:
    """Analiza un PE (ruta o bytes en memoria). Los errores de interpretación quedan en
    `parse_error` y como hallazgo."""
    a = PEAnalysis()
    pe = None
    try:
        if isinstance(source, (bytes, bytearray)):
            file_size = len(source)
            pe = pefile.PE(data=bytes(source), fast_load=True)
        else:
            file_size = os.path.getsize(source)
            pe = pefile.PE(str(source), fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            ]
        )
        a.machine = _MACHINES.get(pe.FILE_HEADER.Machine, f"0x{pe.FILE_HEADER.Machine:04x}")
        a.is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        a.timestamp = pe.FILE_HEADER.TimeDateStamp
        a.entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        a.is_dotnet = len(dirs) > _DIR_COM_DESCRIPTOR and dirs[_DIR_COM_DESCRIPTOR].VirtualAddress != 0
        a.sections = _analyze_sections(pe, file_size, config)
        a.imports = _collect_imports(pe)
        a.import_count = sum(len(v) for v in a.imports.values())

        families: dict[str, set[str]] = {}
        for funcs in a.imports.values():
            for name in funcs:
                canon = _canon(name)
                if canon:
                    for fam, members in _API_FAMILIES.items():
                        if canon in members:
                            families.setdefault(fam, set()).add(canon)
        a.api_families = {k: sorted(v) for k, v in families.items()}

        if len(dirs) > _DIR_SECURITY and dirs[_DIR_SECURITY].Size:
            off, size = dirs[_DIR_SECURITY].VirtualAddress, dirs[_DIR_SECURITY].Size  # offset en archivo
            a.signature_size = size
            a.signature_present = 0 < off and off + size <= file_size

        sections_end = max((s.raw_offset + s.raw_size for s in a.sections), default=0)
        overlay_end = file_size
        if a.signature_present and a.signature_size and dirs[_DIR_SECURITY].VirtualAddress >= sections_end:
            overlay_end = dirs[_DIR_SECURITY].VirtualAddress
        a.overlay_size = max(0, overlay_end - sections_end)
        if a.overlay_size:
            chunk = bytes(pe.__data__[sections_end:sections_end + min(a.overlay_size, config.max_entropy_bytes)])
            a.overlay_entropy = shannon_entropy(chunk)

        a.warnings = [w for w in pe.get_warnings()][:20]
        a.findings = _build_findings(a)
    except Exception as e:  # pefile lanza errores muy variados con archivos corruptos o hechos a mano
        a.parse_error = f"{type(e).__name__}: {e}"
        a.findings = [
            Finding(MEDIO, "pe_invalido",
                    f"Parece un ejecutable pero su cabecera PE no se puede interpretar ({a.parse_error[:120]}).")
        ]
    finally:
        if pe is not None:
            pe.close()
    return a
