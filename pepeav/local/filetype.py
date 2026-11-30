"""Tipo real del archivo por sus bytes (magic numbers) frente a su extensión.

Solo se marca una discrepancia cuando el contenido se identificó con seguridad.
Si no se reconoce, el estado es "no_verificable": no es una alerta por sí mismo.
"""

import re
from dataclasses import dataclass

# Estados posibles del resultado.
COHERENTE = "coherente"
SIN_EXTENSION = "sin_extension"
DISCREPANCIA = "discrepancia"  # el contenido es de otro tipo que el que dice la extensión
DISFRAZADO = "disfrazado"  # contenido ejecutable con extensión de algo inofensivo
NO_VERIFICABLE = "no_verificable"  # contenido no reconocido
VACIO = "vacio"

from pepeav.local.findings import ALTO, BAJO, INFO, MEDIO, Finding  # noqa: F401 (se reexportan)


@dataclass(frozen=True)
class FileKind:
    key: str
    description: str
    extensions: frozenset[str]  # extensiones legítimas para este contenido (sin punto)
    executable: bool = False


def _kind(key: str, description: str, exts: str, executable: bool = False) -> FileKind:
    return FileKind(key, description, frozenset(exts.split()), executable)


PE_EXTS = "exe dll sys scr ocx cpl drv efi mui ax acm com tlb pyd node"
ZIP_EXTS = (
    "zip docx xlsx pptx docm xlsm pptm dotx xltx potx jar war apk odt ods odp epub "
    "xpi whl nupkg vsix msix appx appxbundle msixbundle xap"
)
OLE_EXTS = "doc xls ppt dot xlt pps pot msi msp mst msg vsd pub xla"

KINDS: dict[str, FileKind] = {
    k.key: k
    for k in (
        _kind("pe", "Ejecutable de Windows (PE)", PE_EXTS, executable=True),
        _kind("elf", "Ejecutable ELF (Linux)", "elf so o bin out", executable=True),
        _kind("macho", "Ejecutable Mach-O (macOS)", "dylib bin o", executable=True),
        _kind("zip", "Archivo ZIP (o formato basado en ZIP)", ZIP_EXTS),
        _kind("ole", "Documento OLE2 (Office antiguo / MSI)", OLE_EXTS),
        _kind("pdf", "Documento PDF", "pdf"),
        _kind("rtf", "Documento RTF", "rtf doc"),
        _kind("png", "Imagen PNG", "png"),
        _kind("jpeg", "Imagen JPEG", "jpg jpeg jpe jfif"),
        _kind("gif", "Imagen GIF", "gif"),
        _kind("bmp", "Imagen BMP", "bmp dib"),
        _kind("webp", "Imagen WebP", "webp"),
        _kind("rar", "Archivo RAR", "rar"),
        _kind("7z", "Archivo 7-Zip", "7z"),
        _kind("gzip", "Archivo GZIP", "gz tgz"),
        _kind("bzip2", "Archivo BZIP2", "bz2 tbz2 tbz"),
        _kind("xz", "Archivo XZ", "xz txz"),
        _kind("tar", "Archivo TAR", "tar"),
        _kind("cab", "Archivo CAB", "cab"),
        _kind("lnk", "Acceso directo de Windows (LNK)", "lnk"),
        _kind(
            "text",
            "Texto / script",
            "txt log md csv json xml html htm css ini cfg conf yml yaml toml "
            "ps1 psm1 bat cmd vbs vbe js jse wsf wsh hta py sh reg inf url sql tex",
        ),
    )
}

# Extensiones que prometen un contenido binario concreto. Si el contenido
# resulta ser texto, es una discrepancia.
_BINARY_CLAIM_EXTS = frozenset().union(
    *(k.extensions for k in KINDS.values() if k.key != "text")
)

_HARMLESS_EXTS = frozenset().union(
    *(k.extensions for k in KINDS.values() if k.key not in ("pe", "elf", "macho", "lnk"))
)

_PE_MAGIC = b"MZ"
_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "elf"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),  # zip vacío
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"%PDF-", "pdf"),
    (b"{\\rtf", "rtf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"MSCF", "cab"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
)


@dataclass(frozen=True)
class FileTypeResult:
    kind: str  # clave de KINDS, o "desconocido" / "vacio"
    description: str
    extension: str  # sin punto, en minúsculas ("" si no tiene)
    status: str
    severity: str
    detail: str  # explicación breve en español


def _is_pe(head: bytes) -> bool:
    if not head.startswith(_PE_MAGIC):
        return False
    if len(head) < 0x40:
        return False
    offset = int.from_bytes(head[0x3C:0x40], "little")
    if offset + 4 <= len(head):
        return head[offset : offset + 4] == b"PE\x00\x00"
    # El encabezado PE está más allá de lo leído: se acepta "MZ" con tabla DOS completa.
    return True


def _is_pe_dll(head: bytes) -> bool:
    offset = int.from_bytes(head[0x3C:0x40], "little")
    if offset + 24 <= len(head):
        characteristics = int.from_bytes(head[offset + 22 : offset + 24], "little")
        return bool(characteristics & 0x2000)
    return False


def _looks_like_text(head: bytes) -> bool:
    if not head:
        return False
    if head.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        # Un corte en medio de un carácter multibyte al final de la lectura no cuenta.
        if e.start >= len(head) - 3:
            return True
    # Texto en codificación antigua (cp1252/latin-1): casi todo imprimible.
    printable = sum(1 for b in head if b in (9, 10, 13) or 32 <= b < 127 or b >= 160)
    return printable / len(head) > 0.95


def detect_kind(head: bytes) -> tuple[str, str]:
    """Devuelve (clave, descripción) según los bytes iniciales."""
    if not head:
        return "vacio", "Archivo vacío"
    if _is_pe(head):
        desc = "Biblioteca de Windows (DLL)" if _is_pe_dll(head) else KINDS["pe"].description
        return "pe", desc
    for magic, key in _MAGICS:
        if head.startswith(magic):
            return key, KINDS[key].description
    if head.startswith(b"BZh") and head[3:4] in b"123456789" and len(head) > 3:
        return "bzip2", KINDS["bzip2"].description
    if head[257:262] == b"ustar":
        return "tar", KINDS["tar"].description
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "webp", KINDS["webp"].description
    if head.startswith(b"BM") and len(head) >= 14 and head[6:10] == b"\x00\x00\x00\x00":
        return "bmp", KINDS["bmp"].description
    if _looks_like_text(head):
        return "text", KINDS["text"].description
    return "desconocido", "Tipo no reconocido"


def _extension(name: str) -> str:
    if "." not in name:
        return ""
    ext = name.rsplit(".", 1)[1].lower()
    return ext.strip()


def check_file_type(filename: str, head: bytes) -> FileTypeResult:
    """Compara el tipo real (por bytes) con la extensión del nombre de archivo."""
    ext = _extension(filename)
    key, description = detect_kind(head)

    def result(status: str, severity: str, detail: str) -> FileTypeResult:
        return FileTypeResult(key, description, ext, status, severity, detail)

    if key == "vacio":
        return result(VACIO, INFO, "El archivo está vacío.")
    if key == "desconocido":
        return result(NO_VERIFICABLE, INFO, "No se reconoce el formato por sus bytes.")

    kind = KINDS[key]
    shown_ext = f".{ext}" if ext else "sin extensión"

    if not ext:
        if kind.executable:
            return result(
                SIN_EXTENSION, MEDIO, f"«{description}» sin extensión: no se ve lo que es."
            )
        return result(SIN_EXTENSION, INFO, "El archivo no tiene extensión.")

    if ext in kind.extensions:
        return result(COHERENTE, INFO, f"El contenido coincide con la extensión {shown_ext}.")

    if kind.executable:
        # ALTO si la extensión promete algo inofensivo (imagen, documento, texto, comprimido);
        # MEDIO si es una extensión rara o técnica (.bin, .dat...).
        harmless = ext in _HARMLESS_EXTS
        return result(
            DISFRAZADO,
            ALTO if harmless else MEDIO,
            f"El contenido es «{description}» pero el archivo se llama {shown_ext}"
            + (": puede estar disfrazado." if harmless else " (extensión inusual para un ejecutable)."),
        )

    if key == "text":
        if ext in _BINARY_CLAIM_EXTS:
            return result(
                DISCREPANCIA,
                BAJO if ext == "doc" else MEDIO,  # los .DOC de texto plano son habituales en software antiguo
                f"La extensión {shown_ext} promete un formato binario pero el contenido es texto.",
            )
        # Texto con una extensión desconocida o de otro tipo de texto: normal.
        return result(COHERENTE, INFO, f"Contenido de texto con extensión {shown_ext}.")

    if ext in _BINARY_CLAIM_EXTS or ext in KINDS["text"].extensions:
        return result(
            DISCREPANCIA,
            BAJO if ext in _BINARY_CLAIM_EXTS else MEDIO,
            f"La extensión {shown_ext} no corresponde al contenido real ({description}).",
        )
    return result(
        DISCREPANCIA, BAJO, f"Extensión {shown_ext} poco común para el contenido real ({description})."
    )


# --- trucos en el nombre del archivo ----------------------------------------

DANGEROUS_EXTS = frozenset(
    "exe scr com pif bat cmd vbs vbe js jse wsf wsh hta ps1 lnk msi jar cpl dll".split()
)
_DECOY_EXTS = frozenset(
    "pdf doc docx xls xlsx ppt pptx txt jpg jpeg png gif bmp mp3 mp4 zip rar csv rtf".split()
)
_BIDI_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def name_findings(filename: str) -> list[Finding]:
    """Trucos del nombre para disfrazar la extensión: RLO, doble extensión, relleno de espacios."""
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    out: list[Finding] = []
    if any(c in _BIDI_CHARS for c in base):
        out.append(Finding(ALTO, "name_bidi",
                           "El nombre tiene caracteres de inversión de texto (RLO): puede mostrar una extensión falsa."))
    parts = [p.strip() for p in base.lower().rstrip(" .").split(".")]
    if len(parts) >= 3 and parts[-1] in DANGEROUS_EXTS and parts[-2] in _DECOY_EXTS:
        out.append(Finding(MEDIO, "name_doble_extension",
                           f"Doble extensión engañosa: parece un .{parts[-2]} pero termina en .{parts[-1]}."))
    if re.search(r" {5,}\.[^.\s]+\s*$", base):
        out.append(Finding(MEDIO, "name_espacios", "El nombre tiene muchos espacios antes de la extensión (oculta la real)."))
    return out
