"""Pruebas de la fase 5: puntaje y decisión del filtro 1 (tabla de casos con resultado esperado)."""

import io
import itertools
import os
import zipfile
from pathlib import Path

import pytest

import pepeav.scanner as scanner
from pe_builder import CODE_RX, RWX, benign_pe, build_pe
from pepeav.__main__ import main
from pepeav.config import Config
from pepeav.local.content import analyze_content
from pepeav.local.findings import Finding
from pepeav.local.scoring import (
    CONOCIDO_PELIGROSO,
    INDETERMINADO,
    LIMPIO,
    evaluate_filter1,
    risk_score,
)
from pepeav.local.signature import (
    ALTERADA,
    NO_CONFIABLE,
    NO_VERIFICADA,
    SIN_FIRMA,
    VALIDA,
    SignatureInfo,
    verify_signatures,
)
from pepeav.scanner import scan_path

EICAR = b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
CFG = Config()
VALID = SignatureInfo(VALIDA, "catalogo", "Microsoft Windows", "Valid")
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
PDF_OK = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
CT = b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>'


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, c in files.items():
            zf.writestr(n, c)
    return buf.getvalue()


def f1(name: str, data: bytes, sig: SignatureInfo | None = None, cfg: Config = CFG, loaded: bool = True):
    return evaluate_filter1(analyze_content(name, data, cfg), sig, loaded)


# ---------------------------------------------------------------------------
# Tabla de casos: (descripción, nombre, contenido, firma, resultado esperado)
# ---------------------------------------------------------------------------
_ENCRYPTED_ZIP = bytearray(make_zip({"notas.txt": b"hola"}))
for _sig, _off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
    _i = _ENCRYPTED_ZIP.find(_sig)
    while _i >= 0:
        _ENCRYPTED_ZIP[_i + _off] |= 1
        _i = _ENCRYPTED_ZIP.find(_sig, _i + 4)

_UNPACKED_PE_WITH_MEDIO = build_pe(  # empaquetado típico: solo hallazgos MEDIO
    [{"name": b"UPX0", "data": b"", "flags": RWX, "vsize": 0x10000}, {"name": b"UPX1", "data": os.urandom(4000), "flags": RWX}],
    {"kernel32.dll": ["GetProcAddress", "LoadLibraryA"]},
    entry_section=1,
)

_PE_WITH_INJECTION_APIS = build_pe(
    [{"name": b".text", "data": b"\x90" * 300, "flags": CODE_RX}],
    {"kernel32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"] + ["Sleep"] * 8},
)

CASES = [
    # --- conocido peligroso -------------------------------------------------
    ("EICAR suelto", "eicar.com", EICAR, None, CONOCIDO_PELIGROSO),
    ("EICAR dentro de un zip", "a.zip", make_zip({"x/y.txt": EICAR}), None, CONOCIDO_PELIGROSO),
    ("EICAR aunque tenga firma válida", "eicar.exe", EICAR, VALID, CONOCIDO_PELIGROSO),
    # --- limpio con evidencia ----------------------------------------------
    ("texto plano", "nota.txt", b"hola mundo\n", None, LIMPIO),
    ("imagen PNG coherente", "foto.png", PNG, None, LIMPIO),
    ("archivo vacío", "vacio.dat", b"", None, LIMPIO),
    ("script PowerShell sin indicios", "ok.ps1", b"Get-ChildItem C:\\Temp | ForEach-Object { Write-Host $_.Name }\n", None, LIMPIO),
    ("script batch sin indicios", "ok.bat", b"@echo off\r\necho hola\r\n", None, LIMPIO),
    ("PDF sin acciones", "doc.pdf", PDF_OK, None, LIMPIO),
    ("docx sin macros", "carta.docx", make_zip({"[Content_Types].xml": CT, "word/document.xml": b"<w:document/>"}), None, LIMPIO),
    ("zip solo con textos e imágenes", "a.zip", make_zip({"a.txt": b"hola", "b.png": PNG}), None, LIMPIO),
    ("ejecutable normal CON firma válida", "app.exe", benign_pe(), VALID, LIMPIO),
    ("ejecutable con un solo indicio MEDIO (APIs de inyección) CON firma válida", "app.exe", _PE_WITH_INJECTION_APIS, VALID, LIMPIO),
    # --- indeterminado ------------------------------------------------------
    ("ejecutable normal SIN firma", "app.exe", benign_pe(), None, INDETERMINADO),
    ("ejecutable normal, firma 'sin firma'", "app.exe", benign_pe(), SignatureInfo(SIN_FIRMA), INDETERMINADO),
    ("ejecutable normal, firma no verificada", "app.exe", benign_pe(), SignatureInfo(NO_VERIFICADA), INDETERMINADO),
    ("ejecutable empaquetado sin firma", "app.exe", _UNPACKED_PE_WITH_MEDIO, None, INDETERMINADO),
    ("ejecutable empaquetado (varios MEDIO), aun con firma válida", "app.exe", _UNPACKED_PE_WITH_MEDIO, VALID, INDETERMINADO),
    ("ejecutable disfrazado de imagen", "foto.jpg", benign_pe(), None, INDETERMINADO),
    ("ejecutable disfrazado, aunque tenga firma válida", "foto.jpg", benign_pe(), VALID, INDETERMINADO),
    ("script que decodifica y ejecuta (ALTO)", "x.ps1", b"iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SGVsbG8=')))\n", None, INDETERMINADO),
    ("script con ofuscación (MEDIO)", "x.ps1", b"I`nv`ok`e-E`xpr`es`si`on ($x)\n", None, INDETERMINADO),
    ("zip con un ejecutable adentro", "a.zip", make_zip({"setup.exe": benign_pe()}), None, INDETERMINADO),
    ("zip con contraseña", "a.zip", bytes(_ENCRYPTED_ZIP), None, INDETERMINADO),
    ("zip dañado", "a.zip", b"PK\x03\x04" + b"\x99" * 50, None, INDETERMINADO),
    ("RAR (aún no se abre)", "a.rar", b"Rar!\x1a\x07\x00" + b"\0" * 50, None, INDETERMINADO),
    ("PDF con JavaScript", "a.pdf", b"%PDF-1.4\n1 0 obj\n<< /S /JavaScript /JS (x) >>\nendobj\n%%EOF\n", None, INDETERMINADO),
    ("PDF truncado", "a.pdf", b"%PDF-1.4\n1 0 obj\n<< >>\n", None, INDETERMINADO),
    ("datos binarios desconocidos", "x.dat", bytes(range(256)), None, INDETERMINADO),
    ("texto con extensión .exe", "x.exe", b"no soy un programa", None, INDETERMINADO),
    ("JPG que en realidad es PNG", "foto.jpg", PNG, None, INDETERMINADO),
    ("docx con plantilla remota", "c.docx", make_zip({
        "[Content_Types].xml": CT,
        "word/_rels/document.xml.rels": b'<Relationships><Relationship Id="r" Type="x/attachedTemplate" Target="http://e.example/t.dotm" TargetMode="External"/></Relationships>',
    }), None, INDETERMINADO),
]


@pytest.mark.parametrize("desc,name,data,sig,expected", CASES, ids=[c[0] for c in CASES])
def test_tabla_de_casos(desc, name, data, sig, expected):
    r = f1(name, data, sig)
    assert r.outcome == expected, (r.outcome, r.score, r.reasons)
    if expected == LIMPIO:
        assert r.evidence and r.score < 15
    if expected == INDETERMINADO:
        assert r.reasons and not r.evidence
    if expected == CONOCIDO_PELIGROSO:
        assert r.score == 100 and r.reasons


def test_las_razones_explican_cada_bloqueo():
    assert any("firma" in x for x in f1("a.exe", benign_pe()).reasons)
    assert any("ALTO" in x.upper() or "alto" in x for x in f1("foto.jpg", benign_pe()).reasons)
    assert any("contraseña" in x for x in f1("a.zip", bytes(_ENCRYPTED_ZIP)).reasons)
    assert any("análisis local" in x for x in f1("x.dat", bytes(range(256))).reasons)


def test_sin_firmas_cargadas_nunca_es_limpio():
    r = f1("nota.txt", b"hola", loaded=False)
    assert r.outcome == INDETERMINADO and any("firmas" in x for x in r.reasons)


def test_docx_con_macros_reales_no_sale_limpio():
    xls = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft Office" / "root" / "Office16" / "SAMPLES" / "SOLVSAMP.XLS"
    if not xls.exists():
        pytest.skip("no está el ejemplo de Solver de Office")
    r = f1(xls.name, xls.read_bytes())
    assert r.outcome == INDETERMINADO and any("macros" in x for x in r.reasons)


def test_el_puntaje_refleja_la_gravedad():
    scores = {c[0]: f1(c[1], c[2], c[3]).score for c in CASES}
    assert scores["texto plano"] == 0
    assert scores["ejecutable normal SIN firma"] == 8  # solo el peso por no tener firma válida
    assert scores["ejecutable con un solo indicio MEDIO (APIs de inyección) CON firma válida"] == 6  # 20 % x 0.3
    assert scores["ejecutable disfrazado de imagen"] >= 55
    assert scores["script que decodifica y ejecuta (ALTO)"] >= 55
    assert scores["script con ofuscación (MEDIO)"] < scores["script que decodifica y ejecuta (ALTO)"]


# ---------------------------------------------------------------------------
# Puntaje (unitario)
# ---------------------------------------------------------------------------


def fin(sev: str, code: str) -> Finding:
    return Finding(sev, code, "x")


def test_puntaje_probabilidad_acumulada():
    assert risk_score([]) == 0
    assert risk_score([fin("alto", "a")]) == 55
    assert risk_score([fin("alto", "a"), fin("alto", "b")]) == 80  # 1 - 0.45 * 0.45
    assert risk_score([fin("medio", "a")]) == 20
    assert risk_score([fin("bajo", "a")]) == 5
    assert risk_score([fin("alto", "a"), fin("medio", "b"), fin("bajo", "c")]) == 66  # 1 - 0.45 * 0.80 * 0.95


def test_un_mismo_codigo_repetido_cuenta_una_sola_vez():
    assert risk_score([fin("medio", "a")] * 10) == risk_score([fin("medio", "a")])


def test_la_firma_valida_baja_el_puntaje_y_la_ausencia_lo_sube():
    base = [fin("medio", "a")]
    assert risk_score(base, VALID, is_pe=True) == round(20 * 0.3)
    assert risk_score(base, None, is_pe=True) > risk_score(base)
    assert risk_score([], SignatureInfo(SIN_FIRMA), is_pe=True) == 8


def test_el_puntaje_siempre_esta_entre_0_y_99_y_nunca_baja_al_agregar_hallazgos():
    pool = [fin(s, f"{s}{i}") for s in ("alto", "medio", "bajo") for i in range(4)]
    prev = 0
    for k in range(len(pool) + 1):
        s = risk_score(pool[:k])
        assert 0 <= s <= 99 and s >= prev
        prev = s
    assert risk_score(pool) == 99
    for combo in itertools.combinations(pool, 3):
        assert 0 <= risk_score(list(combo)) <= 99


# ---------------------------------------------------------------------------
# Integración: finalize (firmas por lote) y CLI
# ---------------------------------------------------------------------------


def test_finalize_valida_solo_los_ejecutables_que_aun_pueden_salir_limpios(tmp_path, monkeypatch):
    (tmp_path / "bien.exe").write_bytes(benign_pe())
    (tmp_path / "disfrazado.jpg").write_bytes(benign_pe())  # hallazgo ALTO: no hace falta validar
    (tmp_path / "nota.txt").write_bytes(b"hola")
    pedidas = []

    def falsa(paths, timeout=180):
        pedidas.extend(p.name for p in paths)
        return {p: VALID for p in paths}

    monkeypatch.setattr(scanner, "verify_signatures", falsa)
    result = scan_path(tmp_path)
    assert pedidas == ["bien.exe"]
    by = {f.path.name: f for f in result.files}
    assert by["bien.exe"].filter1.outcome == LIMPIO and by["bien.exe"].signature == VALID
    assert by["disfrazado.jpg"].filter1.outcome == INDETERMINADO and by["disfrazado.jpg"].signature is None
    assert by["nota.txt"].filter1.outcome == LIMPIO


def test_firma_alterada_agrega_hallazgo_alto_y_no_sale_limpio(tmp_path, monkeypatch):
    (tmp_path / "x.exe").write_bytes(benign_pe())
    monkeypatch.setattr(scanner, "verify_signatures", lambda paths, timeout=180: {p: SignatureInfo(ALTERADA) for p in paths})
    f = scan_path(tmp_path).files[0]
    assert any(x.code == "firma_alterada" and x.severity == "alto" for x in f.findings)
    assert f.filter1.outcome == INDETERMINADO and f.filter1.score >= 55


def test_firma_no_confiable_agrega_hallazgo_bajo(tmp_path, monkeypatch):
    (tmp_path / "x.exe").write_bytes(benign_pe())
    monkeypatch.setattr(scanner, "verify_signatures", lambda paths, timeout=180: {p: SignatureInfo(NO_CONFIABLE) for p in paths})
    f = scan_path(tmp_path).files[0]
    assert any(x.code == "firma_no_confiable" for x in f.findings) and f.filter1.outcome == INDETERMINADO


def test_se_puede_apagar_la_validacion_de_firmas(tmp_path, monkeypatch):
    (tmp_path / "x.exe").write_bytes(benign_pe())

    def prohibida(paths, timeout=180):
        raise AssertionError("no debería llamarse")

    monkeypatch.setattr(scanner, "verify_signatures", prohibida)
    f = scan_path(tmp_path, Config(verify_signatures=False)).files[0]
    assert f.signature is None and f.filter1.outcome == INDETERMINADO


def test_cli_muestra_el_resultado_del_filtro_1(tmp_path, capsys):
    (tmp_path / "nota.txt").write_bytes(b"hola")
    (tmp_path / "foto.jpg").write_bytes(benign_pe())
    assert main([str(tmp_path), "--sin-firmas"]) == 0
    out = " ".join(capsys.readouterr().out.split())  # la consola parte líneas largas
    assert "LIMPIO" in out and "INDETERMINADO" in out and "Filtro 1" in out
    assert "1 limpio(s)" in out and "1 indeterminado(s)" in out and "0 peligroso(s)" in out


def test_cli_detalle_muestra_la_evidencia_de_los_limpios(tmp_path, capsys):
    (tmp_path / "nota.txt").write_bytes(b"hola")
    main([str(tmp_path), "--sin-firmas", "--detalle"])
    assert "El tipo real coincide con la extensión" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Firmas reales de Windows (PowerShell de verdad)
# ---------------------------------------------------------------------------

_SYS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
needs_windows = pytest.mark.skipif(not (_SYS / "notepad.exe").exists(), reason="requiere Windows")


@needs_windows
@pytest.mark.real_signature
def test_firma_real_por_catalogo_y_ejecutable_limpio_de_windows():
    info = verify_signatures([_SYS / "notepad.exe", _SYS / "kernel32.dll"])
    assert all(i.status == VALIDA and i.kind == "catalogo" for i in info.values())
    f = scan_path(_SYS / "notepad.exe").files[0]
    assert f.signature.status == VALIDA and f.filter1.outcome == LIMPIO
    assert any("Firma digital válida" in e for e in f.filter1.evidence)


@needs_windows
@pytest.mark.real_signature
def test_firma_real_ejecutable_fabricado_sin_firma(tmp_path):
    p = tmp_path / "ñandú programa.exe"  # con tilde y espacio: la ruta viaja segura
    p.write_bytes(benign_pe())
    info = verify_signatures([p, tmp_path / "no_existe.exe"])
    assert info[p].status in (SIN_FIRMA, NO_VERIFICADA)
    assert info[tmp_path / "no_existe.exe"].status == NO_VERIFICADA
    assert scan_path(p).files[0].filter1.outcome == INDETERMINADO


@needs_windows
@pytest.mark.real_signature
def test_firma_real_se_detecta_alteracion(tmp_path):
    import shutil

    copia = tmp_path / "notepad_alterado.exe"
    shutil.copy(_SYS / "notepad.exe", copia)
    data = bytearray(copia.read_bytes())
    data[len(data) // 2] ^= 0xFF  # se cambia un byte: el catálogo ya no coincide
    copia.write_bytes(bytes(data))
    assert verify_signatures([copia])[copia].status != VALIDA
