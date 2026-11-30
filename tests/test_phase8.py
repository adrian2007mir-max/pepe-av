"""Pruebas de la fase 8: veredicto final unificado, reporte HTML y cuarentena."""

import hashlib
import io
import json
import re
import sys
import zipfile
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

import pepeav.__main__ as cli
import pepeav.report_html as report_html
from pe_builder import RWX, benign_pe, build_pe
from pepeav import quarantine
from pepeav.ai_review import AiResult, Filter2Decision
from pepeav.config import Config
from pepeav.local.findings import Finding
from pepeav.local.scoring import CONOCIDO_PELIGROSO, INDETERMINADO, LIMPIO, Filter1Result
from pepeav.pipeline import FILTER_NAMES, assign_verdicts, final_verdict, overall
from pepeav.report import print_report
from pepeav.report_html import build_html, write_html
from pepeav.scanner import run_filter2, run_filter3, scan_path
from pepeav.virustotal import ENCONTRADO, SIN_PERMISO, Filter3Decision, VtResult
from test_phase6 import FakeLLM, reply
from test_phase7 import NOT_FOUND, make_client, vt_file

REAL_WRITE_HTML = write_html  # (conftest reemplaza report_html.write_html; este es el original)
CFG = Config(ai_cache=False)
PACKED = build_pe([{"name": b"UPX0", "data": b"", "flags": RWX, "vsize": 0x10000},
                   {"name": b"UPX1", "data": bytes(range(256)) * 8, "flags": RWX}],
                  {"kernel32.dll": ["GetProcAddress", "LoadLibraryA"]}, entry_section=1)


# ----------------------------- veredicto final (tabla de casos) -------------------


def f1(outcome, score=40, reasons=("razón local",), evidence=()):
    return Filter1Result(outcome, score, reasons, evidence)


def ai(verdict="peligroso", conf=0.95, reasons=("razón de la IA",), doubts=(), status="ok"):
    return AiResult(status, verdict, conf, reasons, doubts, "modelo") if status == "ok" else AiResult(status, error="x")


def d3(verdict, note="nota de VirusTotal"):
    return Filter3Decision(verdict, note)


def fake_file(filter1=None, ai_=None, filter2=None, filter3=None, findings=(), error=None):
    return SimpleNamespace(error=error, filter1=filter1, ai=ai_, filter2=filter2, filter3=filter3, findings=list(findings))


ALTO = Finding("alto", "disfrazado", "ejecutable disfrazado")


CASES = [
    # (descripción, archivo, etiqueta esperada, filtro que decide)
    ("error de lectura", fake_file(error="Acceso denegado"), "SIN CONFIRMAR", 0),
    ("conocido peligroso del filtro 1", fake_file(f1(CONOCIDO_PELIGROSO, 100)), "PELIGROSO", 1),
    ("conocido peligroso: ni la IA ni VirusTotal lo bajan",
     fake_file(f1(CONOCIDO_PELIGROSO, 100), ai("limpio", 0.99), Filter2Decision(True, "limpio", "x"), d3("limpio")), "PELIGROSO", 1),
    ("limpio con evidencia del filtro 1", fake_file(f1(LIMPIO, 0, evidence=("tipo coherente",))), "LIMPIO", 1),
    ("la IA decide peligroso", fake_file(f1(INDETERMINADO), ai("peligroso"), Filter2Decision(True, "peligroso", "decide")), "PELIGROSO", 2),
    ("la IA decide sospechoso", fake_file(f1(INDETERMINADO), ai("sospechoso", 0.9), Filter2Decision(True, "sospechoso", "decide")), "SOSPECHOSO", 2),
    ("la IA decide limpio", fake_file(f1(INDETERMINADO, 20), ai("limpio", 0.95), Filter2Decision(True, "limpio", "decide")), "LIMPIO", 2),
    ("IA dudosa y VirusTotal limpio: manda VirusTotal",
     fake_file(f1(INDETERMINADO), ai("peligroso", 0.6), Filter2Decision(False, None, "baja"), d3("limpio")), "LIMPIO", 3),
    ("VirusTotal sospechoso", fake_file(f1(INDETERMINADO), None, None, d3("sospechoso")), "SOSPECHOSO", 3),
    ("VirusTotal peligroso", fake_file(f1(INDETERMINADO), ai("limpio", 0.5), Filter2Decision(False, None, "x"), d3("peligroso")), "PELIGROSO", 3),
    ("si ambos respondieron, VirusTotal (juez final) manda sobre la IA",
     fake_file(f1(INDETERMINADO), ai("peligroso"), Filter2Decision(True, "peligroso", "x"), d3("limpio")), "LIMPIO", 3),
    ("nada pudo confirmar: sin IA ni VirusTotal", fake_file(f1(INDETERMINADO, 55), None, None, None), "SIN CONFIRMAR", 0),
    ("IA sin clave y VirusTotal sin permiso",
     fake_file(f1(INDETERMINADO), ai(status="no_disponible"), Filter2Decision(False, None, "sin clave"), d3(None, "no se autorizó subirlo"), ), "SIN CONFIRMAR", 0),
    ("IA dudosa y VirusTotal sin resultado: no se usa el veredicto flojo de la IA",
     fake_file(f1(INDETERMINADO), ai("limpio", 0.7), Filter2Decision(False, None, "baja"), d3(None, "cuota agotada")), "SIN CONFIRMAR", 0),
]


@pytest.mark.parametrize("desc,f,label,by", CASES, ids=[c[0] for c in CASES])
def test_regla_del_veredicto_final(desc, f, label, by):
    v = final_verdict(f)
    assert (v.label, v.decided_by) == (label, by), v
    assert v.reasons and v.filter_name == FILTER_NAMES[by]


def test_un_sin_confirmar_nunca_es_limpio_y_conserva_el_puntaje_local():
    v = final_verdict(fake_file(f1(INDETERMINADO, 66, ("hallazgo alto",)), None, None, d3(None, "sin clave de VirusTotal")))
    assert v.label == "SIN CONFIRMAR" and v.score == 66 and "hallazgo alto" in v.reasons and any("sin clave" in r for r in v.reasons)


def test_avisos_de_contradiccion():
    v = final_verdict(fake_file(f1(INDETERMINADO), ai("peligroso", 0.6), Filter2Decision(False, None, "x"), d3("limpio"), [ALTO]))
    assert v.label == "LIMPIO" and len(v.caveats) == 2
    assert any("hallazgos de riesgo alto" in c for c in v.caveats) and any("peligroso" in c and "0.60" in c for c in v.caveats)
    v = final_verdict(fake_file(f1(INDETERMINADO), ai("peligroso", 0.95, doubts=("¿es un depurador?",)), Filter2Decision(True, "peligroso", "x")))
    assert any("depurador" in c for c in v.caveats)


def test_sospechoso_de_virustotal_conserva_las_razones_locales_y_el_limpio_no():
    sosp = final_verdict(fake_file(f1(INDETERMINADO, reasons=("a", "b", "c")), None, None, d3("sospechoso")))
    assert sosp.reasons[1:] == ("a", "b")
    limp = final_verdict(fake_file(f1(INDETERMINADO, reasons=("a", "b")), None, None, d3("limpio")))
    assert limp.reasons == ("nota de VirusTotal",)


def test_resumen_general():
    assert overall({"LIMPIO": 5, "SOSPECHOSO": 0, "PELIGROSO": 0, "SIN CONFIRMAR": 0}) == "LIMPIO"
    assert overall({"LIMPIO": 5, "SOSPECHOSO": 0, "PELIGROSO": 0, "SIN CONFIRMAR": 1}) == "SIN CONFIRMAR"
    assert overall({"LIMPIO": 5, "SOSPECHOSO": 2, "PELIGROSO": 0, "SIN CONFIRMAR": 1}) == "SOSPECHOSO"
    assert overall({"LIMPIO": 0, "SOSPECHOSO": 2, "PELIGROSO": 1, "SIN CONFIRMAR": 1}) == "PELIGROSO"


# ----------------------------- corrida completa con los tres filtros --------------


def _full_scan(tmp_path, with_vt=True):
    (tmp_path / "limpio.txt").write_bytes(b"hola")
    (tmp_path / "conocido.txt").write_bytes(b"muestra")
    (tmp_path / "ia_decide.jpg").write_bytes(PACKED)
    (tmp_path / "vt_decide.exe").write_bytes(benign_pe())
    (tmp_path / "sin_nada.exe").write_bytes(benign_pe() + b"\0\0")
    hashes = tmp_path.parent / f"{tmp_path.name}_h.txt"
    hashes.write_text(f"{hashlib.sha256(b'muestra').hexdigest()} Prueba-Mala\n")
    cfg = replace(CFG, hashes_file=hashes, use_ai=False, use_vt=False)
    result = scan_path(tmp_path, cfg)
    by = {f.path.name: f for f in result.files}

    def responder(call):
        # La IA decide con seguridad solo el archivo disfrazado; los .exe sin firma le dejan dudas.
        return reply("peligroso", 0.97) if "UPX0" in call["user"] else reply("sospechoso", 0.5, dudas=("sin firma",))

    run_filter2(result, cfg, client=FakeLLM(responder))
    sha = {n: f.hashes.sha256 for n, f in by.items()}
    routes = {f"/files/{sha['vt_decide.exe']}": vt_file(malicious=0), f"/files/{sha['sin_nada.exe']}": NOT_FOUND}
    run_filter3(result, cfg, client=make_client(tmp_path.parent / f"{tmp_path.name}_vt", routes))
    assign_verdicts(result)
    return result, by


def test_cada_archivo_termina_con_el_veredicto_que_corresponde(tmp_path):
    result, by = _full_scan(tmp_path)
    got = {n: (f.final.label, f.final.decided_by) for n, f in by.items()}
    assert got == {
        "limpio.txt": ("LIMPIO", 1),
        "conocido.txt": ("PELIGROSO", 1),
        "ia_decide.jpg": ("PELIGROSO", 2),
        "vt_decide.exe": ("LIMPIO", 3),
        "sin_nada.exe": ("SIN CONFIRMAR", 0),
    }
    assert by["sin_nada.exe"].vt.status == SIN_PERMISO and by["conocido.txt"].ai is None and by["limpio.txt"].vt is None


def test_scan_path_asigna_el_veredicto_final_de_todos(tmp_path):
    (tmp_path / "a.txt").write_bytes(b"hola")
    (tmp_path / "b.exe").write_bytes(benign_pe())  # sin firmas de IA ni VirusTotal: nada confirma
    result = scan_path(tmp_path)
    assert {f.path.name: f.final.label for f in result.files} == {"a.txt": "LIMPIO", "b.exe": "SIN CONFIRMAR"}


# ----------------------------- consola ---------------------------------------------


def _console_text(result, **kw):
    out = io.StringIO()
    print_report(result, Console(file=out, width=200), **kw)
    return out.getvalue()


def test_la_consola_muestra_el_veredicto_final_quien_decidio_y_el_resumen(tmp_path):
    result, _ = _full_scan(tmp_path)
    text = _console_text(result)
    assert "Veredicto final" in text and "decidió: Filtro 2 (IA)" in text and "decidió: Filtro 1 (local)" in text
    assert "Resultado final:" in text and "1 limpio(s)" not in text.split("Resultado final:")[0].splitlines()[-1]
    final_line = [l for l in text.splitlines() if "Resultado final:" in l][0]
    assert "2 limpio(s)" in final_line and "2 peligroso(s)" in final_line and "1 sin confirmar" in final_line and "0 sospechoso(s)" in final_line
    assert "PELIGROSO (100)" in text and "LIMPIO (0)" in text and "no reemplaza a Windows Defender" in text


# ----------------------------- reporte HTML ----------------------------------------


class _Audit(HTMLParser):
    ALLOWED = {"html", "head", "meta", "title", "style", "body", "main", "h1", "h2", "h3", "h4", "p", "div", "span", "table", "tr", "th",
               "td", "a", "ul", "li", "b", "details", "summary", "footer", "br"}

    def __init__(self):
        super().__init__()
        self.tags, self.attrs, self.hrefs, self.text = set(), [], [], []

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.attrs += [(tag, k, v) for k, v in attrs]
        self.hrefs += [v for k, v in attrs if k == "href"]

    def handle_data(self, data):
        self.text.append(data)


def audit(html_text):
    a = _Audit()
    a.feed(html_text)
    return a


def test_el_informe_html_tiene_los_tres_filtros_lado_a_lado_y_el_veredicto(tmp_path):
    result, _ = _full_scan(tmp_path)
    page = build_html(result, CFG)
    a = audit(page)
    text = " ".join(a.text)
    assert "Filtro 1 · Local" in text and "Filtro 2 · IA" in text and "Filtro 3 · VirusTotal" in text
    assert "Veredicto final:" in text and "PELIGROSO" in text and "SIN CONFIRMAR" in text and "LIMPIO" in text
    assert "0 de 70 motores" in text and "no reemplaza a Windows Defender" in text and "confianza 0.97" in text
    assert text.count("decidió") >= 5 and "Hallazgos del análisis local" in text and "SHA-256" in text


def test_el_informe_ordena_lo_peor_primero(tmp_path):
    result, _ = _full_scan(tmp_path)
    page = build_html(result, CFG)
    resumen = page.split("<h2>Detalle por archivo</h2>")[0]
    order = [m for m in re.findall(r'<span class="badge \w+">([A-Z ]+)</span></td><td>', resumen)]
    assert order == sorted(order, key=lambda l: {"PELIGROSO": 0, "SOSPECHOSO": 1, "SIN CONFIRMAR": 2, "LIMPIO": 3}[l])


def test_el_informe_no_tiene_scripts_ni_recursos_externos_y_escapa_todo(tmp_path):
    hostil = '"><img src=x onerror=alert(1)><script>alert(2)</script>.exe'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(hostil, PACKED)
    (tmp_path / "paquete.zip").write_bytes(buf.getvalue())
    result = scan_path(tmp_path, replace(CFG, use_ai=False, use_vt=False))
    f = result.files[0]
    f.ai = AiResult("ok", "peligroso", 0.99, ("</li><script>robar()</script>", "<b onmouseover=x>"), ("<iframe src=//evil>",), "m<script>")
    f.filter2 = Filter2Decision(True, "peligroso", "<script>nota()</script>")
    f.vt = VtResult(ENCONTRADO, {"malicious": 6, "harmless": 60, "undetected": 10}, (("<Motor>", "<img src=y onerror=z>"),),
                    link="https://evil.example/" + "a" * 64)
    f.filter3 = Filter3Decision("peligroso", "<script>x</script> 6 de 76")
    assign_verdicts(result)
    page = build_html(result, CFG)
    a = audit(page)
    assert "script" not in a.tags and "img" not in a.tags and "iframe" not in a.tags and a.tags <= _Audit.ALLOWED
    assert not [x for x in a.attrs if x[1].startswith("on")]
    assert "&lt;script&gt;" in page and "&lt;img src=x" in page and "<script" not in page.lower()
    assert all(h.startswith("#f") or re.fullmatch(r"https://www\.virustotal\.com/gui/file/[0-9a-f]{64}", h) for h in a.hrefs)
    assert "Content-Security-Policy" in page and "default-src 'none'" in page and "script-src" not in page
    assert "http://" not in page and not re.search(r"(src|href)=\"(?!#f|https://www\.virustotal\.com)", page)


def test_el_enlace_a_virustotal_solo_con_hash_valido_y_resultado(tmp_path):
    (tmp_path / "x.exe").write_bytes(benign_pe())
    result = scan_path(tmp_path, replace(CFG, use_ai=False, use_vt=False))
    run_filter3(result, CFG, client=make_client(tmp_path.parent / f"{tmp_path.name}_v", {f"/files/{result.files[0].hashes.sha256}": vt_file()}))
    assign_verdicts(result)
    page = build_html(result, CFG)
    assert f"https://www.virustotal.com/gui/file/{result.files[0].hashes.sha256}" in page and 'rel="noopener noreferrer"' in page


def test_informe_de_carpeta_vacia_y_con_archivo_ilegible(tmp_path):
    vacio = tmp_path / "vacio"
    vacio.mkdir()
    page = build_html(scan_path(vacio), CFG)
    assert "No se encontraron archivos" in page and "<h2>Resumen (0 archivo(s))</h2>" in page
    result, _ = _full_scan(tmp_path)
    broken = SimpleNamespace(path=tmp_path / "roto.bin", error="Acceso denegado", content=None, final=None, filetype=None,
                             size=0, hashes=None, signature=None, findings=[])
    result.files.append(broken)
    page = build_html(result, CFG)
    assert "No se pudo analizar: Acceso denegado" in page and "roto.bin" in page


def test_el_informe_avisa_de_reglas_rotas_claves_faltantes_y_topes(tmp_path):
    (tmp_path / "x.exe").write_bytes(benign_pe())
    result = scan_path(tmp_path, replace(CFG, use_ai=True, use_vt=True))  # conftest: sin claves
    result.truncated = True
    result.ruleset.errors.append("mala.yar: error de sintaxis")
    text = " ".join(audit(build_html(result, CFG)).text)
    assert "No hay clave de API para la IA" in text and "No hay clave de VirusTotal" in text
    assert "Regla YARA omitida por error: mala.yar" in text and "tope de archivos" in text


def test_los_miembros_de_un_comprimido_se_recortan_en_el_informe(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(130):
            zf.writestr(f"f{i:03}.txt", b"x")
    (tmp_path / "grande.zip").write_bytes(buf.getvalue())
    page = build_html(scan_path(tmp_path), CFG)
    assert page.count("f129.txt") == 0 and "f099.txt" in page and "y 30 archivo(s) más" in page


def test_write_html_crea_la_carpeta_nombres_unicos_y_sin_restos(tmp_path):
    result = scan_path(tmp_path)
    cfg = replace(CFG, reports_dir=tmp_path / "reportes" / "nueva")
    from datetime import datetime

    now = datetime(2026, 11, 30, 13, 45, 7)
    p1, p2 = REAL_WRITE_HTML(result, cfg, now), REAL_WRITE_HTML(result, cfg, now)
    assert p1.name == "pepeav-20261130-134507.html" and p2.name == "pepeav-20261130-134507-2.html"
    assert p1.read_text(encoding="utf-8").startswith("<!doctype html>") and not list(p1.parent.glob("*.tmp"))


def test_cli_guarda_el_informe_y_respeta_sin_html_y_abrir(tmp_path, monkeypatch, capsys):
    (tmp_path / "x.txt").write_bytes(b"hola")
    written, opened = [], []
    monkeypatch.setattr(report_html, "write_html", lambda result, config, now=None: written.append(result) or tmp_path / "i.html")
    monkeypatch.setattr("os.startfile", lambda p: opened.append(p), raising=False)
    assert cli.main([str(tmp_path), "--sin-firmas", "--sin-ia", "--sin-vt"]) == 0
    assert len(written) == 1 and "Informe HTML:" in capsys.readouterr().out and opened == []
    cli.main([str(tmp_path), "--sin-firmas", "--sin-ia", "--sin-vt", "--abrir"])
    assert len(opened) == 1
    capsys.readouterr()
    cli.main([str(tmp_path), "--sin-firmas", "--sin-ia", "--sin-vt", "--sin-html"])
    assert len(written) == 2 and "Informe HTML" not in capsys.readouterr().out


# ----------------------------- cuarentena ------------------------------------------


@pytest.fixture
def qcfg(tmp_path):
    return replace(CFG, quarantine_dir=tmp_path / "cuarentena")


def make_file(folder: Path, name="malo ñ.exe", data=b"contenido malicioso inventado"):
    folder.mkdir(exist_ok=True)
    p = folder / name
    p.write_bytes(data)
    return p


def test_la_cuarentena_mueve_sin_perder_nada_y_deja_registro(tmp_path, qcfg):
    original = make_file(tmp_path / "carpeta")
    otro = make_file(tmp_path / "carpeta", "bueno.txt", b"no tocar")
    sha = hashlib.sha256(original.read_bytes()).hexdigest()
    e = quarantine.quarantine_file(original, qcfg, "PELIGROSO", "razón")
    assert not original.exists() and otro.read_bytes() == b"no tocar"  # solo se movió ese archivo
    stored = qcfg.quarantine_dir / e.stored_name
    assert stored.suffix == ".quar" and ".exe" not in stored.name and hashlib.sha256(stored.read_bytes()).hexdigest() == sha
    entries = quarantine.list_entries(qcfg)
    assert [x.id for x in entries] == [e.id] and entries[0].sha256 == sha and entries[0].original_path == str(original.resolve())
    assert entries[0].verdict == "PELIGROSO" and entries[0].reason == "razón" and entries[0].size == len(stored.read_bytes())


def test_restaurar_devuelve_el_archivo_identico_y_limpia_el_registro(tmp_path, qcfg):
    original = make_file(tmp_path / "carpeta")
    data = original.read_bytes()
    e = quarantine.quarantine_file(original, qcfg, "PELIGROSO", "r")
    back = quarantine.restore(e.id, qcfg)
    assert back == original.resolve() and original.read_bytes() == data
    assert quarantine.list_entries(qcfg) == [] and not (qcfg.quarantine_dir / e.stored_name).exists()


def test_restaurar_recrea_la_carpeta_original_si_ya_no_existe(tmp_path, qcfg):
    original = make_file(tmp_path / "carpeta")
    e = quarantine.quarantine_file(original, qcfg, "PELIGROSO", "r")
    original.parent.rmdir()
    assert quarantine.restore(e.id, qcfg).read_bytes() == b"contenido malicioso inventado"


def test_restaurar_no_pisa_nada_ni_acepta_archivos_alterados_ni_ids_falsos(tmp_path, qcfg):
    original = make_file(tmp_path / "carpeta")
    e = quarantine.quarantine_file(original, qcfg, "PELIGROSO", "r")
    original.write_bytes(b"otro archivo nuevo en el mismo lugar")
    with pytest.raises(quarantine.QuarantineError, match="no se pisa"):
        quarantine.restore(e.id, qcfg)
    assert original.read_bytes() == b"otro archivo nuevo en el mismo lugar" and len(quarantine.list_entries(qcfg)) == 1
    original.unlink()
    (qcfg.quarantine_dir / e.stored_name).write_bytes(b"manipulado")
    with pytest.raises(quarantine.QuarantineError, match="cambió"):
        quarantine.restore(e.id, qcfg)
    with pytest.raises(quarantine.QuarantineError, match="No hay nada"):
        quarantine.restore("inexistente", qcfg)
    (qcfg.quarantine_dir / e.stored_name).unlink()
    with pytest.raises(quarantine.QuarantineError, match="ya no existe"):
        quarantine.restore(e.id, qcfg)


def test_si_la_copia_no_coincide_el_original_queda_intacto(tmp_path, qcfg, monkeypatch):
    original = make_file(tmp_path / "carpeta")
    real = quarantine._sha256
    monkeypatch.setattr(quarantine, "_sha256", lambda p: real(p) if p == original else "0" * 64)
    with pytest.raises(quarantine.QuarantineError, match="no coincide"):
        quarantine.quarantine_file(original, qcfg, "PELIGROSO", "r")
    assert original.exists() and not list(qcfg.quarantine_dir.glob("*.quar")) and quarantine.list_entries(qcfg) == []


def test_si_no_se_puede_quitar_el_original_se_deshace_todo(tmp_path, qcfg, monkeypatch):
    original = make_file(tmp_path / "carpeta")
    real_unlink = Path.unlink

    def unlink(self, missing_ok=False):
        if self == original:
            raise PermissionError(13, "Acceso denegado")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink)
    with pytest.raises(quarantine.QuarantineError, match="sigue en su sitio"):
        quarantine.quarantine_file(original, qcfg, "PELIGROSO", "r")
    assert original.exists() and quarantine.list_entries(qcfg) == [] and not list(qcfg.quarantine_dir.glob("*.quar"))


def test_no_se_aislan_carpetas_ni_rutas_inexistentes(tmp_path, qcfg):
    for target in (tmp_path, tmp_path / "no_existe"):
        with pytest.raises(quarantine.QuarantineError):
            quarantine.quarantine_file(target, qcfg, "PELIGROSO", "r")


def test_dos_archivos_con_el_mismo_nombre_no_se_pisan_y_un_registro_corrupto_no_rompe(tmp_path, qcfg):
    a = make_file(tmp_path / "uno", "x.exe", b"A" * 10)
    b = make_file(tmp_path / "dos", "x.exe", b"B" * 10)
    ea, eb = quarantine.quarantine_file(a, qcfg, "PELIGROSO", "r"), quarantine.quarantine_file(b, qcfg, "PELIGROSO", "r")
    assert ea.id != eb.id and len(quarantine.list_entries(qcfg)) == 2
    (qcfg.quarantine_dir / quarantine.REGISTRY).write_text("{no es json")
    assert quarantine.list_entries(qcfg) == []
    c = make_file(tmp_path / "tres", "y.exe", b"C")
    quarantine.quarantine_file(c, qcfg, "PELIGROSO", "r")
    assert len(quarantine.list_entries(qcfg)) == 1


def test_solo_se_ofrece_aislar_lo_peligroso_y_solo_con_confirmacion(tmp_path, qcfg):
    (tmp_path / "carpeta").mkdir()
    result, by = _full_scan(tmp_path / "carpeta")
    asked = []

    def decline(path, reason):
        asked.append(path.name)
        return False

    out = quarantine.quarantine_dangerous(result, qcfg, decline)
    assert sorted(asked) == ["conocido.txt", "ia_decide.jpg"] and all(isinstance(o, str) for _, o in out)
    assert all(f.path.exists() for f in result.files) and quarantine.list_entries(qcfg) == []
    out = quarantine.quarantine_dangerous(result, qcfg, lambda p, r: p.name == "conocido.txt")
    moved = {p.name: o for p, o in out}
    assert not by["conocido.txt"].path.exists() and by["ia_decide.jpg"].path.exists()
    assert isinstance(moved["conocido.txt"], quarantine.QuarantineEntry) and isinstance(moved["ia_decide.jpg"], str)
    for name in ("limpio.txt", "vt_decide.exe", "sin_nada.exe"):  # lo que no es PELIGROSO nunca se mueve
        assert by[name].path.exists()


def test_cli_de_cuarentena_pide_confirmacion_lista_y_restaura(tmp_path, monkeypatch, capsys):
    carpeta = tmp_path / "carpeta"
    malo = make_file(carpeta, "malo.txt", b"muestra")
    bueno = make_file(carpeta, "bueno.txt", b"hola")
    hashes = tmp_path / "h.txt"
    hashes.write_text(f"{hashlib.sha256(b'muestra').hexdigest()} Prueba-Mala\n")
    monkeypatch.setattr(cli, "Config", lambda: replace(CFG, hashes_file=hashes, quarantine_dir=tmp_path / "q", data_dir=tmp_path / "d"))
    base = [str(carpeta), "--sin-firmas", "--sin-ia", "--sin-vt", "--sin-html"]

    cli.main(base + ["--cuarentena"])  # pytest no es una terminal: no se mueve nada
    out = " ".join(capsys.readouterr().out.split())
    assert malo.exists() and "sin confirmación" in out

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(Console, "input", lambda self, prompt="": "n")
    cli.main(base + ["--cuarentena"])
    assert malo.exists()

    monkeypatch.setattr(Console, "input", lambda self, prompt="": "s")
    cli.main(base + ["--cuarentena"])
    out = " ".join(capsys.readouterr().out.split())
    assert not malo.exists() and bueno.exists() and "En cuarentena:" in out
    entry = quarantine.list_entries(replace(CFG, quarantine_dir=tmp_path / "q"))[0]

    assert cli.main(["--cuarentena-lista"]) == 0
    assert entry.id in capsys.readouterr().out
    assert cli.main(["--restaurar", "no-existe"]) == 1 and "No hay nada" in capsys.readouterr().out
    assert cli.main(["--restaurar", entry.id]) == 0
    assert malo.read_bytes() == b"muestra" and "Restaurado en" in capsys.readouterr().out
    assert cli.main(["--cuarentena-lista"]) == 0 and "vacía" in capsys.readouterr().out


def test_la_cli_exige_ruta_salvo_para_listar_o_restaurar():
    with pytest.raises(SystemExit):
        cli.main([])
