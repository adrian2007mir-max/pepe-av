"""Constructor de PE (32 bits) mínimos para las pruebas.

Genera archivos con la FORMA de un ejecutable (cabeceras, secciones, tabla de imports) pero
sin código real: no se pueden ejecutar y son inofensivos. Sirven para fabricar rasgos
sospechosos (secciones RWX, entropía alta, imports de inyección) de forma controlada.
"""

import struct

CODE_RX = 0x60000020
DATA_RW = 0xC0000040
RDATA_R = 0x40000040
RWX = 0xE0000060

FILE_ALIGN = 0x200
SEC_ALIGN = 0x1000
HEADERS = 0x400
E_LFANEW = 0x80


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def _build_idata(imports: dict[str, list[str]], base_rva: int) -> bytes:
    buf = bytearray((len(imports) + 1) * 20)
    descs = []
    for dll, funcs in imports.items():
        int_off = len(buf)
        buf += b"\0" * (4 * (len(funcs) + 1))
        iat_off = len(buf)
        buf += b"\0" * (4 * (len(funcs) + 1))
        for j, fn in enumerate(funcs):
            hn_off = len(buf)
            buf += struct.pack("<H", 0) + fn.encode() + b"\0"
            if len(buf) % 2:
                buf += b"\0"
            struct.pack_into("<I", buf, int_off + 4 * j, base_rva + hn_off)
            struct.pack_into("<I", buf, iat_off + 4 * j, base_rva + hn_off)
        name_off = len(buf)
        buf += dll.encode() + b"\0"
        descs.append((base_rva + int_off, base_rva + name_off, base_rva + iat_off))
    for i, (oft, name, ft) in enumerate(descs):
        struct.pack_into("<IIIII", buf, i * 20, oft, 0, 0, name, ft)
    return bytes(buf)


def build_pe(
    sections: list[dict],
    imports: dict[str, list[str]] | None = None,
    *,
    entry_section: int = 0,
    dll: bool = False,
    timestamp: int = 0x5F000000,
    overlay: bytes = b"",
    certificate: bytes = b"",
    bad_certificate: bool = False,
) -> bytes:
    """sections: lista de dicts con name (bytes), data (bytes), flags (int) y vsize opcional."""
    secs = [dict(s) for s in sections]
    idata_idx = None
    if imports:
        secs.append({"name": b".idata", "data": None, "flags": RDATA_R})
        idata_idx = len(secs) - 1

    rva = SEC_ALIGN
    raw_ptr = HEADERS
    for i, s in enumerate(secs):
        s["rva"] = rva
        if s["data"] is None:
            s["data"] = _build_idata(imports, rva)
        s["rawsize"] = _align(len(s["data"]), FILE_ALIGN) if s["data"] else 0
        s["vsize"] = s.get("vsize") or len(s["data"]) or SEC_ALIGN
        s["rawptr"] = raw_ptr if s["rawsize"] else 0
        raw_ptr += s["rawsize"]
        rva += _align(max(s["vsize"], s["rawsize"]), SEC_ALIGN)
    size_of_image = rva
    sections_end = raw_ptr

    cert_offset = sections_end + len(overlay)
    dirs = [(0, 0)] * 16
    if idata_idx is not None:
        dirs[1] = (secs[idata_idx]["rva"], (len(imports) + 1) * 20)
    if certificate:
        dirs[4] = (cert_offset, len(certificate))
    if bad_certificate:
        dirs[4] = (sections_end + len(overlay) + 100_000, 64)

    entry = secs[entry_section]["rva"] if secs and not dll else 0
    opt = struct.pack(
        "<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "HH" + "I" * 6,
        0x10B, 14, 0,
        0x200, 0x200, 0, entry, SEC_ALIGN, 0x2000, 0x400000, SEC_ALIGN, FILE_ALIGN,
        5, 1, 0, 0, 5, 1,
        0, size_of_image, HEADERS, 0,
        3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + b"".join(struct.pack("<II", *d) for d in dirs)
    assert len(opt) == 224

    characteristics = 0x0102 | (0x2000 if dll else 0)
    coff = struct.pack("<HHIIIHH", 0x14C, len(secs), timestamp, 0, 0, len(opt), characteristics)

    dos = bytearray(E_LFANEW)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = struct.pack("<I", E_LFANEW)

    table = b"".join(
        struct.pack(
            "<8sIIIIIIHHI", s["name"].ljust(8, b"\0"), s["vsize"], s["rva"],
            s["rawsize"], s["rawptr"], 0, 0, 0, 0, s["flags"],
        )
        for s in secs
    )
    header = bytes(dos) + b"PE\0\0" + coff + opt + table
    out = bytearray(header.ljust(HEADERS, b"\0"))
    for s in secs:
        if s["rawsize"]:
            out += s["data"].ljust(s["rawsize"], b"\0")
    out += overlay
    out += certificate
    return bytes(out)


def benign_pe(extra_text: bytes = b"") -> bytes:
    """PE de apariencia normal: secciones estándar, entropía baja, imports corrientes."""
    text = (b"\x55\x8b\xec\x90\x90\xc3" * 100) + extra_text
    return build_pe(
        [
            {"name": b".text", "data": text, "flags": CODE_RX},
            {"name": b".rdata", "data": b"Hola, mundo\0" * 20, "flags": RDATA_R},
            {"name": b".data", "data": b"\0" * 64, "flags": DATA_RW},
        ],
        {
            "kernel32.dll": [
                "ExitProcess", "GetStdHandle", "WriteFile", "CreateFileW", "ReadFile", "CloseHandle",
                "GetLastError", "HeapAlloc", "HeapFree", "GetProcessHeap", "GetModuleHandleW",
            ],
        },
    )
