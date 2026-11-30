"""Pruebas de la fase 2: PE fabricados (inofensivos) y ejecutables reales de Windows."""

import os
from pathlib import Path

import pytest

from pe_builder import CODE_RX, DATA_RW, RWX, benign_pe, build_pe
from pepeav.config import Config
from pepeav.local.pe_analysis import analyze_pe, shannon_entropy
from pepeav.local.strings_scan import extract_text, scan_text
from pepeav.scanner import scan_path

CFG = Config()


def analyze_bytes(tmp_path: Path, data: bytes, name: str = "muestra.exe"):
    p = tmp_path / name
    p.write_bytes(data)
    return analyze_pe(p, CFG)


def codes(analysis) -> set[str]:
    return {f.code for f in analysis.findings}


# --- entropía ---------------------------------------------------------------


def test_entropia():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 1000) == 0.0
    assert shannon_entropy(bytes(range(256)) * 4) == pytest.approx(8.0)


# --- PE normal --------------------------------------------------------------


def test_pe_benigno_sin_hallazgos(tmp_path):
    a = analyze_bytes(tmp_path, benign_pe())
    assert a.parse_error is None
    assert a.machine == "x86" and not a.is_dll and not a.is_dotnet
    assert [s.name for s in a.sections] == [".text", ".rdata", ".data", ".idata"]
    assert a.import_count == 11
    assert "ExitProcess" in a.imports["kernel32.dll"]
    assert a.findings == []
    assert not a.signature_present and a.overlay_size == 0


def test_dll_detectada(tmp_path):
    data = build_pe(
        [{"name": b".text", "data": b"\x90" * 300, "flags": CODE_RX}], {"kernel32.dll": ["ExitProcess"]}, dll=True
    )
    a = analyze_bytes(tmp_path, data, "x.dll")
    assert a.is_dll and a.findings == []  # una DLL con pocas importaciones es normal


# --- rasgos sospechosos -----------------------------------------------------


def test_empaquetado_tipo_upx(tmp_path):
    data = build_pe(
        [
            {"name": b"UPX0", "data": b"", "flags": RWX, "vsize": 0x10000},
            {"name": b"UPX1", "data": os.urandom(8000), "flags": RWX},
        ],
        {"kernel32.dll": ["GetProcAddress", "LoadLibraryA"]},
        entry_section=1,
    )
    a = analyze_bytes(tmp_path, data)
    assert {
        "pe_empaquetador", "pe_seccion_wx", "pe_entropia_codigo", "pe_seccion_vacia", "pe_pocas_importaciones",
    } <= codes(a)
    assert all(f.severity == "medio" for f in a.findings)


def test_inyeccion_de_procesos(tmp_path):
    data = build_pe(
        [{"name": b".text", "data": b"\x90" * 300, "flags": CODE_RX}],
        {"kernel32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"] + ["Sleep"] * 8},
    )
    a = analyze_bytes(tmp_path, data)
    inj = [f for f in a.findings if f.code == "pe_api_inyeccion"]
    assert len(inj) == 1 and inj[0].severity == "medio"


def test_sufijos_a_w_se_reconocen(tmp_path):
    data = build_pe(
        [{"name": b".text", "data": b"\x90" * 300, "flags": CODE_RX}],
        {"kernel32.dll": ["CreateProcessW", "ShellExecuteA", "RegSetValueExW", "InternetOpenUrlA"] + ["Sleep"] * 8},
    )
    a = analyze_bytes(tmp_path, data)
    assert set(a.api_families) >= {"ejecucion", "persistencia", "red"}
    assert "pe_api_descargador" in codes(a)


def test_sin_importaciones(tmp_path):
    data = build_pe([{"name": b".text", "data": b"\x90" * 300, "flags": CODE_RX}])
    assert "pe_sin_importaciones" in codes(analyze_bytes(tmp_path, data))


def test_punto_de_entrada_en_seccion_no_ejecutable(tmp_path):
    data = build_pe(
        [
            {"name": b".text", "data": b"\x90" * 300, "flags": CODE_RX},
            {"name": b".data", "data": b"\0" * 300, "flags": DATA_RW},
        ],
        {"kernel32.dll": ["Sleep"] * 12},
        entry_section=1,
    )
    assert "pe_ep_no_ejecutable" in codes(analyze_bytes(tmp_path, data))


def test_nombre_de_seccion_raro(tmp_path):
    data = build_pe(
        [{"name": b"\x01\x02ab", "data": b"\x90" * 300, "flags": CODE_RX}], {"kernel32.dll": ["Sleep"] * 12}
    )
    a = analyze_bytes(tmp_path, data)
    assert "pe_seccion_nombre_raro" in codes(a)
    assert a.sections[0].name == "??ab"


# --- firma y overlay --------------------------------------------------------


def test_firma_presente_no_cuenta_como_overlay(tmp_path):
    data = build_pe(
        [{"name": b".text", "data": b"\x90" * 300, "flags": CODE_RX}],
        {"kernel32.dll": ["Sleep"] * 12},
        overlay=b"A" * 1000,
        certificate=b"\x01" * 64,
    )
    a = analyze_bytes(tmp_path, data)
    assert a.signature_present and a.signature_size == 64
    assert a.overlay_size == 1000


def test_firma_fuera_del_archivo(tmp_path):
    data = build_pe(
        [{"name": b".text", "data": b"\x90" * 300, "flags": CODE_RX}],
        {"kernel32.dll": ["Sleep"] * 12},
        bad_certificate=True,
    )
    a = analyze_bytes(tmp_path, data)
    assert not a.signature_present and "pe_firma_inconsistente" in codes(a)


# --- archivos rotos ---------------------------------------------------------


def test_cabecera_pe_invalida(tmp_path):
    data = bytearray(benign_pe())
    data[0x80:0x84] = b"XX\0\0"  # se rompe la firma "PE\0\0"
    a = analyze_bytes(tmp_path, bytes(data))
    assert a.parse_error is not None
    assert [f.code for f in a.findings] == ["pe_invalido"]


def test_pe_truncado_no_revienta(tmp_path):
    # pefile tolera muchos recortes; lo importante es que nunca lance una excepción.
    for cut in (0x40, 0x84, 0x120, 0x200):
        a = analyze_bytes(tmp_path, benign_pe()[:cut])
        assert a.parse_error is not None or a.findings is not None


# --- strings ----------------------------------------------------------------


def test_strings_sospechosos_en_ascii_y_utf16():
    blob = (
        b"junk\0powershell -nop -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=\0"
        b"http://185.12.34.56/payload.exe\0"
        + "vssadmin delete shadows /all /quiet".encode("utf-16le")
    )
    scan = scan_text(extract_text(blob), CFG)
    got = {f.code for f in scan.findings}
    assert {"ps_encoded", "ps_hidden", "ps_combinado", "str_url_payload", "str_url_ip", "str_ip", "cmd_shadow"} <= got
    assert any("vssadmin" in s for s in scan.indicators["comandos"])


def test_strings_normales_no_alertan():
    blob = (
        b"http://schemas.microsoft.com/win/2004/08/events\0http://www.w3.org/2001/XMLSchema\0"
        b"version 10.0.19041.1\0assembly 1.0.0.0\0ip 0.0.0.0 y 127.0.0.1\0"
        b"Convert.FromBase64String\0DownloadString\0"
    )
    scan = scan_text(extract_text(blob), CFG)
    assert scan.findings == []


def test_indicadores_se_truncan_y_no_se_repiten():
    cfg = Config(max_strings_per_category=3, max_string_length=30)
    blob = b"\0".join(b"http://evil%d.example.net/" % i + b"x" * 100 for i in range(10))
    scan = scan_text(extract_text(blob), cfg)
    assert len(scan.indicators["urls"]) == 3
    assert all(len(u) <= 30 for u in scan.indicators["urls"])


# --- integración con el escáner ---------------------------------------------


def test_escaner_marca_pe_disfrazado_con_hallazgos_de_pe(tmp_path):
    data = build_pe(
        [{"name": b"UPX0", "data": os.urandom(4000), "flags": RWX}],
        {"kernel32.dll": ["GetProcAddress", "LoadLibraryA"]},
    )
    (tmp_path / "foto.jpg").write_bytes(data)
    (tmp_path / "nota.txt").write_bytes(b"hola")
    result = scan_path(tmp_path)
    by_name = {f.path.name: f for f in result.files}
    foto = by_name["foto.jpg"]
    assert foto.pe is not None and foto.strings is not None
    assert foto.findings[0].severity == "alto" and foto.findings[0].code == "disfrazado"
    assert {"pe_empaquetador", "pe_seccion_wx"} <= {f.code for f in foto.findings}
    assert by_name["nota.txt"].pe is None and by_name["nota.txt"].findings == []


# --- ejecutables reales de Windows: deben salir sin hallazgos serios ---------

_SYS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
_REAL_EXE = ["notepad.exe", "cmd.exe", "ping.exe", "ipconfig.exe", "findstr.exe", "tasklist.exe"]
# Bibliotecas del propio sistema: implementan las APIs de inyección, así que importarlas/reexportarlas
# les da un hallazgo MEDIO esperado (el puntaje de la fase 5 lo equilibrará). Nunca ALTO.
_REAL_DLL = ["kernel32.dll", "user32.dll", "ntdll.dll"]


def _scan_real(name):
    path = _SYS / name
    if not path.exists():
        pytest.skip(f"{path} no existe en este equipo")
    f = scan_path(path).files[0]
    assert f.error is None and f.pe is not None and f.pe.parse_error is None
    return f


@pytest.mark.parametrize("name", _REAL_EXE)
def test_ejecutables_de_windows_sin_hallazgos_serios(name):
    f = _scan_real(name)
    serious = [x for x in f.findings if x.severity in ("alto", "medio")]
    assert serious == [], [(x.code, x.message) for x in serious]


@pytest.mark.parametrize("name", _REAL_DLL)
def test_bibliotecas_de_windows_nunca_alto(name):
    f = _scan_real(name)
    assert [x for x in f.findings if x.severity == "alto"] == []
