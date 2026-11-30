"""Fase 9: pruebas de extremo a extremo y de casos extremos.

Carpeta mixta, análisis en paralelo, archivos enormes, rutas largas, archivos solo en la nube, claves ausentes
o inválidas, y sin internet (debe degradar rápido y con elegancia a SIN CONFIRMAR, sin inventar nunca un limpio).
"""

import hashlib
import io
import os
import subprocess
import sys
import time
import tracemalloc
import zipfile
from concurrent.futures.process import BrokenProcessPool
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

import pepeav.__main__ as cli
import pepeav.scanner as scanner
from pe_builder import RWX, benign_pe, build_pe
from pepeav.ai_review import OMITIDO as AI_OMITIDO
from pepeav.config import Config
from pepeav.local.content import analyze_content
from pepeav.local.scoring import INDETERMINADO
from pepeav.net import has_connection
from pepeav.report import print_report
from pepeav.report_html import build_html
from pepeav.scanner import analyze_file, run_filter2, run_filter3, scan_path
from pepeav.virustotal import ERROR as VT_ERROR
from pepeav.virustotal import OMITIDO as VT_OMITIDO
from pepeav.virustotal import VirusTotalClient, VtError
from test_phase6 import FakeLLM, reply
from test_phase7 import NOT_FOUND, FakeVT, make_client, vt_file

CFG = replace(Config(), ai_cache=False, use_ai=False, use_vt=False, verify_signatures=False)
PACKED = build_pe([{"name": b"UPX0", "data": b"", "flags": RWX, "vsize": 0x10000},
                   {"name": b"UPX1", "data": bytes(range(256)) * 8, "flags": RWX}],
                  {"kernel32.dll": ["GetProcAddress", "LoadLibraryA"]}, entry_section=1)


def labels(result) -> dict[str, str]:
    return {str(f.path.relative_to(result.root)): f.final.label for f in result.files}


def mixed_folder(root: Path, n_text=30) -> Path:
    """Carpeta mixta variada: texto, scripts, PE, documentos, comprimidos, vacíos y rarezas."""
    root.mkdir(parents=True, exist_ok=True)
    for i in range(n_text):
        (root / f"nota_{i:03}.txt").write_text(f"nota número {i}\n", encoding="utf-8")
    (root / "vacio.dat").write_bytes(b"")
    (root / "foto.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\0" * 40)
    (root / "limpio.ps1").write_text("Get-ChildItem | Write-Host\n")
    (root / "malo.ps1").write_text("iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SGVsbG8=')))\n")
    (root / "programa.exe").write_bytes(benign_pe())
    (root / "disfrazado.jpg").write_bytes(PACKED)
    (root / "acentuación ñ 日本語.txt").write_text("nombre con caracteres raros\n", encoding="utf-8")
    (root / "documento.pdf").write_bytes(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n")
    (root / "datos.bin").write_bytes(bytes(range(256)))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", b"hola")
        zf.writestr("setup.exe", benign_pe())
    (root / "paquete.zip").write_bytes(buf.getvalue())
    sub = root / "sub" / "mas" / "profundo"
    sub.mkdir(parents=True)
    (sub / "oculto.txt").write_text("en lo profundo\n")
    return root


# ----------------------------- carpeta mixta, de punta a punta ---------------------


def test_carpeta_mixta_completa_sin_claves_ni_internet(tmp_path):
    root = mixed_folder(tmp_path / "mixta")
    result = scan_path(root, replace(CFG, use_ai=True, use_vt=True, verify_signatures=True))  # conftest: sin claves
    got = labels(result)
    assert len(result.files) == 30 + 11
    assert got["nota_000.txt"] == got["vacio.dat"] == got["foto.png"] == got["limpio.ps1"] == got["documento.pdf"] == "LIMPIO"
    assert got["acentuación ñ 日本語.txt"] == "LIMPIO" and got["sub\\mas\\profundo\\oculto.txt"] == "LIMPIO"
    # lo peligroso, sin IA ni VirusTotal, NO se inventa limpio: queda SIN CONFIRMAR con su puntaje local
    for name in ("malo.ps1", "disfrazado.jpg", "programa.exe", "paquete.zip", "datos.bin"):
        assert got[name] == "SIN CONFIRMAR", name
    assert next(f for f in result.files if f.path.name == "disfrazado.jpg").final.score >= 80
    assert "No hay clave de API" in result.ai_hint and "No hay clave de VirusTotal" in result.vt_hint
    assert all(f.final is not None for f in result.files)


def test_la_corrida_completa_con_los_tres_filtros_y_servicios_simulados(tmp_path):
    root = mixed_folder(tmp_path / "mixta", n_text=3)
    result = scan_path(root, CFG)
    llm = FakeLLM(lambda c: reply("peligroso", 0.97) if "UPX0" in c["user"] or "Decodifica base64" in c["user"] else reply("sospechoso", 0.4))
    run_filter2(result, replace(CFG, use_ai=True), client=llm)
    routes = {f"/files/{f.hashes.sha256}": vt_file(malicious=0) for f in result.files if f.vt is None}
    run_filter3(result, replace(CFG, use_vt=True), client=make_client(tmp_path / "vt", routes))
    scanner.assign_verdicts(result)
    got = labels(result)
    assert got["disfrazado.jpg"] == got["malo.ps1"] == "PELIGROSO"  # decidió la IA
    assert got["programa.exe"] == got["datos.bin"] == "LIMPIO"  # la IA dudó; VirusTotal (juez final) los dio por limpios
    assert next(f for f in result.files if f.path.name == "programa.exe").final.decided_by == 3
    # y el informe y la consola se generan sin problemas con todo esto
    assert "Filtro 3 · VirusTotal" in build_html(result, CFG)
    out = io.StringIO()
    print_report(result, Console(file=out, width=200))
    assert "Resultado final:" in out.getvalue()


# ----------------------------- paralelismo -----------------------------------------


def test_el_analisis_paralelo_da_exactamente_lo_mismo_que_el_secuencial(tmp_path):
    root = mixed_folder(tmp_path / "mixta", n_text=40)  # > 24 archivos: se usan procesos
    seq = scan_path(root, replace(CFG, workers=1))
    par = scan_path(root, replace(CFG, workers=2))
    assert [f.path for f in par.files] == [f.path for f in seq.files]  # mismo orden
    sig = lambda r: [(f.hashes.sha256, f.final.label, f.final.score, [(x.code, x.severity) for x in f.findings]) for f in r.files]  # noqa: E731
    assert sig(par) == sig(seq)


def test_los_procesos_se_usan_solo_con_muchos_archivos(monkeypatch):
    cfg = Config()
    assert scanner._worker_count(cfg, 5) == 1 and scanner._worker_count(cfg, 23) == 1
    assert scanner._worker_count(cfg, 500) >= 1 and scanner._worker_count(replace(cfg, workers=1), 500) == 1
    assert scanner._worker_count(replace(cfg, workers=4), 500) == 4 and scanner._worker_count(replace(cfg, workers=99), 30) == 30


def test_si_el_grupo_de_procesos_se_rompe_se_termina_en_este_proceso(tmp_path, monkeypatch):
    root = mixed_folder(tmp_path / "mixta", n_text=40)

    class Roto:
        def __init__(self, *a, **k):
            pass

        def map(self, *a, **k):
            raise BrokenProcessPool("un proceso murió")

        def shutdown(self, *a, **k):
            pass

    monkeypatch.setattr(scanner, "ProcessPoolExecutor", Roto)
    result = scan_path(root, replace(CFG, workers=4))
    assert len(result.files) == 40 + 11 and all(f.final for f in result.files)


def test_un_error_inesperado_en_un_archivo_no_tumba_la_corrida(tmp_path, monkeypatch):
    root = mixed_folder(tmp_path / "mixta", n_text=2)
    real = scanner.analyze_content

    def boom(name, data, config, *a, **k):
        if name == "programa.exe":
            raise RuntimeError("bug raro en un analizador")
        return real(name, data, config, *a, **k)

    monkeypatch.setattr(scanner, "analyze_content", boom)
    result = scan_path(root, CFG)
    by = {f.path.name: f for f in result.files}
    assert "fallo inesperado" in by["programa.exe"].error and by["programa.exe"].final.label == "SIN CONFIRMAR"
    assert by["nota_000.txt"].final.label == "LIMPIO"
    assert len(result.files) == 2 + 11


def test_el_progreso_avisa_de_cada_archivo_y_de_cada_fase(tmp_path):
    root = mixed_folder(tmp_path / "mixta", n_text=3)
    events = []
    scan_path(root, replace(CFG, use_ai=True, use_vt=True), on_progress=lambda *e: events.append(e))
    files = [e for e in events if e[0] == "archivos"]
    assert [e[1] for e in files] == list(range(1, len(files) + 1)) and all(e[2] == len(files) for e in files)
    phases = [e[3] for e in events if e[0] == "fase"]
    assert phases == ["Buscando archivos…", "Validando firmas digitales…", "Consultando a la IA…", "Consultando VirusTotal…"]


# ----------------------------- archivos enormes --------------------------------------


def _sparse(path: Path, size: int, head: bytes = b"") -> Path:
    with open(path, "wb") as f:
        f.write(head)
        f.truncate(size)
    return path


def test_un_archivo_enorme_solo_calcula_hashes_sin_cargarlo_en_memoria(tmp_path):
    big = _sparse(tmp_path / "enorme.bin", 200 * 1024 * 1024)
    expected = hashlib.sha256()
    with open(big, "rb") as f:
        while chunk := f.read(8 * 1024 * 1024):
            expected.update(chunk)
    tracemalloc.start()
    t = time.time()
    r = analyze_file(big, CFG)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert r.hashes.sha256 == expected.hexdigest() and [f.code for f in r.findings] == ["contenido_no_analizado"]
    assert peak < 30 * 1024 * 1024 and time.time() - t < 60  # no se cargó el archivo entero


def test_un_ejecutable_enorme_se_analiza_por_ruta_y_las_reglas_yara_lo_ven(tmp_path):
    big = _sparse(tmp_path / "grande.exe", 70 * 1024 * 1024, benign_pe())
    rules = tmp_path / "reglas"
    rules.mkdir()
    (rules / "r.yar").write_text('rule Cabecera { meta: severity = "bajo" strings: $a = "PE\\x00\\x00" condition: $a }')
    r = analyze_file(big, replace(CFG, rules_dir=rules))
    assert r.pe is not None and r.pe.import_count == 11 and any(m.rule == "Cabecera" for m in r.yara)


def test_una_bomba_de_100_mb_en_un_zip_no_revienta_la_memoria(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomba.bin", b"\0" * (100 * 1024 * 1024))
    assert len(buf.getvalue()) < 400_000
    tracemalloc.start()
    r = analyze_content("bomba.zip", buf.getvalue(), Config(ai_cache=False))
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert "arc_bomba_razon" in {f.code for f in r.findings} and r.archive.members[0].hashes is None
    assert peak < 60 * 1024 * 1024


def test_el_tope_de_archivos_por_corrida_y_los_informes_grandes_se_mantienen_ligeros(tmp_path):
    root = tmp_path / "muchos"
    root.mkdir()
    for i in range(160):
        (root / f"f{i:03}.txt").write_text(f"{i}")
    (root / "malo.ps1").write_text("iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SGVsbG8=')))\n")
    result = scan_path(root, replace(CFG, max_files=150, workers=2))
    assert len(result.files) == 150 and result.truncated
    page = build_html(result, replace(CFG, html_detail_clean_limit=50))
    assert page.count("<details") <= 2 and "se omite para que el informe sea ligero" in page and "tope de archivos" in page
    assert page.count('<a href="#f') == page.count("<details")  # no quedan enlaces rotos
    for i in range(160, 320):
        (root / f"f{i:03}.txt").write_text(f"{i}")
    big = scan_path(root, replace(CFG, max_files=400, workers=2))
    assert len(big.files) == 321 and not big.truncated
    out = io.StringIO()
    print_report(big, Console(file=out, width=200))
    assert "320 archivo(s) no se muestran en la tabla" in out.getvalue() and "f005.txt" not in out.getvalue()
    assert "malo.ps1" in out.getvalue()  # lo que importa sí se muestra
    out = io.StringIO()
    print_report(big, Console(file=out, width=200), show_all=True)
    assert "no se muestran en la tabla" not in out.getvalue() and "f005.txt" in out.getvalue()


# ----------------------------- nombres y rutas raras ----------------------------------


def test_ruta_de_mas_de_260_caracteres(tmp_path):
    deep = tmp_path
    for i in range(10):
        deep = deep / (f"carpeta_con_un_nombre_bastante_largo_{i}" * 2)
    os.makedirs("\\\\?\\" + str(deep))
    Path("\\\\?\\" + str(deep / "dentro.txt")).write_bytes(b"hola")
    assert len(str(deep)) > 300
    result = scan_path(tmp_path, CFG)
    assert [f.path.name for f in result.files] == ["dentro.txt"] and result.files[0].final.label == "LIMPIO"


def test_un_ciclo_de_uniones_no_cuelga_el_recorrido(tmp_path):
    carpeta = tmp_path / "a"
    carpeta.mkdir()
    (carpeta / "x.txt").write_text("hola")
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(carpeta / "ciclo"), str(tmp_path)], capture_output=True)
    if r.returncode != 0:
        pytest.skip("no se pudo crear la unión")
    result = scan_path(tmp_path, CFG)
    assert [f.path.name for f in result.files] == ["x.txt"] and len(result.skipped_links) == 1


def test_una_carpeta_sin_acceso_se_cuenta_y_el_resto_se_analiza(tmp_path, monkeypatch):
    (tmp_path / "bien.txt").write_text("hola")
    real_walk = os.walk

    def walk(top, onerror=None, followlinks=False):
        if onerror:
            onerror(PermissionError(13, "Acceso denegado", str(Path(top) / "secreta")))
        return real_walk(top, onerror=onerror, followlinks=followlinks)

    monkeypatch.setattr(scanner.os, "walk", walk)
    result = scan_path(tmp_path, CFG)
    assert [f.path.name for f in result.files] == ["bien.txt"] and "secreta" in result.dir_errors[0]


def test_archivo_solo_en_la_nube_no_se_descarga(tmp_path, monkeypatch):
    (tmp_path / "nube.docx").write_bytes(b"contenido")
    (tmp_path / "local.txt").write_bytes(b"hola")
    real_stat = Path.stat

    def stat(self, **kw):
        st = real_stat(self, **kw)
        if self.name == "nube.docx":
            return SimpleNamespace(st_size=st.st_size, st_file_attributes=0x400000)  # RECALL_ON_DATA_ACCESS
        return st

    leidos = []
    real_read = scanner._read_bytes
    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setattr(scanner, "_read_bytes", lambda p: leidos.append(p.name) or real_read(p))
    result = scan_path(tmp_path, CFG)
    by = {f.path.name: f for f in result.files}
    assert "solo en la nube" in by["nube.docx"].error and by["nube.docx"].final.label == "SIN CONFIRMAR"
    assert leidos == ["local.txt"] and by["local.txt"].final.label == "LIMPIO"  # el de la nube ni se abrió


# ----------------------------- sin internet / claves --------------------------------


def _indeterminados(tmp_path, n=5):
    for i in range(n):
        (tmp_path / f"p{i}.exe").write_bytes(benign_pe() + bytes([i]) * 3)
    return scan_path(tmp_path, CFG)


def test_sin_internet_ni_siquiera_se_intenta_consultar(tmp_path, monkeypatch):
    result = _indeterminados(tmp_path)
    monkeypatch.setattr(scanner, "get_api_key", lambda c: "clave-de-prueba")
    monkeypatch.setattr(scanner, "get_vt_key", lambda c: "x" * 64)
    monkeypatch.setattr(scanner, "has_connection", lambda host, port=443, timeout=3.0: False)
    llamadas = []
    monkeypatch.setattr(scanner, "make_llm", lambda c, k: llamadas.append("ia"))
    monkeypatch.setattr(scanner, "VirusTotalClient", lambda *a, **k: llamadas.append("vt"))
    run_filter2(result, replace(CFG, use_ai=True))
    run_filter3(result, replace(CFG, use_vt=True))
    scanner.assign_verdicts(result)
    assert llamadas == [] and "Sin conexión" in result.ai_hint and "Sin conexión" in result.vt_hint
    assert all(f.ai.status == AI_OMITIDO and f.vt.status == VT_OMITIDO for f in result.files)
    assert all(f.final.label == "SIN CONFIRMAR" for f in result.files)
    assert all("sin conexión" in " ".join(f.final.reasons).lower() for f in result.files)


def test_si_la_red_se_cae_a_mitad_la_ia_deja_de_insistir_al_primer_fallo(tmp_path):
    from pepeav.ai_providers import LLMError

    result = _indeterminados(tmp_path)
    llm = FakeLLM(lambda c: LLMError("connection", "URLError"))
    run_filter2(result, replace(CFG, use_ai=True), client=llm)
    assert len(llm.calls) == 1 and sorted(f.ai.status for f in result.files).count("omitido") == len(result.files) - 1


@pytest.mark.parametrize("kind", ["auth", "permission"])
def test_una_clave_invalida_se_detecta_con_la_primera_consulta(tmp_path, kind):
    from pepeav.ai_providers import LLMError

    result = _indeterminados(tmp_path)
    llm = FakeLLM(lambda c: LLMError(kind))
    run_filter2(result, replace(CFG, use_ai=True), client=llm)
    assert len(llm.calls) == 1
    first = next(f for f in result.files if f.ai.status == "sin_respuesta")
    assert "clave" in first.ai.error or "permiso" in first.ai.error


def test_virustotal_sin_conexion_corta_de_inmediato_y_todo_queda_sin_confirmar(tmp_path):
    result = _indeterminados(tmp_path)
    caida = VtError("connection", "URLError")
    routes = {f"/files/{f.hashes.sha256}": caida for f in result.files}
    client = make_client(tmp_path / "vt", routes)
    run_filter3(result, replace(CFG, use_vt=True), client=client)
    scanner.assign_verdicts(result)
    assert len(client._transport.calls) == 2  # el intento y su único reintento, nada más
    assert all(f.vt.status == VT_ERROR for f in result.files) and all(f.final.label == "SIN CONFIRMAR" for f in result.files)


def test_el_servidor_de_ia_que_no_responde_no_cuelga_la_corrida(tmp_path):
    """Un servicio que no existe (puerto cerrado en localhost): falla rápido, sin esperar el tiempo máximo."""
    (tmp_path / "p.exe").write_bytes(benign_pe())
    cfg = replace(CFG, use_ai=True, ai_provider="openai", ai_base_url="http://127.0.0.1:9/v1", ai_key_env="MI_CLAVE_X",
                  ai_timeout_seconds=20)
    os.environ["MI_CLAVE_X"] = "abc"
    try:
        import pepeav.scanner as sc
        sc.get_api_key = lambda c: "abc"  # (conftest lo restaura al terminar la prueba)
        t = time.time()
        result = scan_path(tmp_path, cfg)
    finally:
        os.environ.pop("MI_CLAVE_X", None)
    assert time.time() - t < 25 and result.files[0].final.label == "SIN CONFIRMAR"


def test_la_comprobacion_de_conexion_no_se_hace_si_hay_proxy(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalido:3128")
    assert has_connection("host.que.no.existe.invalid") is True  # el proxy decide: no se puede comprobar directo
    monkeypatch.delenv("HTTPS_PROXY")
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.setattr("urllib.request.getproxies", lambda: {})
    assert has_connection("127.0.0.1", 9, timeout=1.0) is False  # puerto cerrado


# ----------------------------- consola y CLI --------------------------------------


def test_la_cli_no_se_cae_si_la_consola_no_sabe_mostrar_un_caracter(tmp_path, monkeypatch):
    (tmp_path / "日本語_ñ.txt").write_text("hola")

    class ConsolaVieja(io.TextIOWrapper):
        def isatty(self):
            return True

    raw = io.BytesIO()
    stdout = ConsolaVieja(raw, encoding="cp1252", errors="strict", write_through=True)
    monkeypatch.setattr(sys, "stdout", stdout)
    assert cli.main([str(tmp_path), "--sin-firmas", "--sin-ia", "--sin-vt", "--sin-html"]) == 0
    stdout.flush()
    assert b"LIMPIO" in raw.getvalue()


def test_ctrl_c_cancela_con_mensaje_y_sin_tocar_nada(tmp_path, monkeypatch, capsys):
    (tmp_path / "x.txt").write_text("hola")
    monkeypatch.setattr(cli, "scan_path", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert cli.main([str(tmp_path)]) == 130
    assert "Cancelado" in capsys.readouterr().out and (tmp_path / "x.txt").read_text() == "hola"


def test_ruta_inexistente_y_pista_de_la_barra_final_en_powershell(tmp_path, capsys):
    assert cli.main([str(tmp_path / "no_existe")]) == 2
    assert "No existe la ruta" in capsys.readouterr().out
    assert cli.main([str(tmp_path) + '"']) == 2
    assert "comilla" in " ".join(capsys.readouterr().out.split())


def test_la_opcion_procesos_llega_a_la_configuracion(tmp_path, monkeypatch):
    (tmp_path / "x.txt").write_text("hola")
    seen = []
    real = cli.scan_path
    monkeypatch.setattr(cli, "scan_path", lambda ruta, config, **k: seen.append(config.workers) or real(ruta, config, **k))
    cli.main([str(tmp_path), "--sin-firmas", "--sin-ia", "--sin-vt", "--sin-html", "--procesos", "3"])
    cli.main([str(tmp_path), "--sin-firmas", "--sin-ia", "--sin-vt", "--sin-html", "--procesos", "0"])
    assert seen == [3, 1]


def test_el_programa_funciona_como_modulo_desde_otra_carpeta(tmp_path):
    """`python -m pepeav` de verdad, en un proceso aparte (como lo usará el usuario)."""
    (tmp_path / "nota.txt").write_text("hola")
    proyecto = Path(__file__).resolve().parent.parent
    r = subprocess.run([sys.executable, "-m", "pepeav", str(tmp_path), "--sin-firmas", "--sin-ia", "--sin-vt", "--sin-html"],
                       capture_output=True, cwd=proyecto, timeout=120)
    out = r.stdout.decode("utf-8", errors="replace")
    assert r.returncode == 0 and "LIMPIO" in out and "Resultado final:" in out and r.stderr.decode() == ""


# ----------------------------- resumen de la consola con muchos archivos ------------


def test_con_muchos_archivos_cada_seccion_de_la_consola_se_resume(tmp_path):
    for i in range(40):
        (tmp_path / f"p{i:02}.exe").write_bytes(benign_pe() + bytes([i]) * 3)  # 40 ejecutables sin firma: ninguno sale limpio
    result = scan_path(tmp_path, replace(CFG, workers=1))
    out = io.StringIO()
    print_report(result, Console(file=out, width=200))
    text = out.getvalue()
    assert text.count("… y 25 más") >= 2  # "Veredicto final" y "Filtro 1": 15 mostrados, 25 resumidos
    assert "p39.exe" in text.split("Veredicto final")[0]  # (en la tabla sí están todos: son 40, menos que el límite)
    assert "no se muestran en la tabla" not in text
    assert text.count("SIN CONFIRMAR p") == 15 and "Resultado final:" in text  # solo 15 en "Veredicto final"
    out = io.StringIO()
    print_report(result, Console(file=out, width=200), show_all=True)
    assert "… y 25 más" not in out.getvalue() and out.getvalue().count("p39.exe") >= 3


def test_las_opciones_max_ia_y_max_vt_llegan_a_la_configuracion(tmp_path, monkeypatch):
    (tmp_path / "x.txt").write_text("hola")
    seen = []
    real = cli.scan_path
    monkeypatch.setattr(cli, "scan_path", lambda ruta, config, **k: seen.append((config.ai_max_files, config.vt_max_files)) or real(ruta, config, **k))
    base = [str(tmp_path), "--sin-firmas", "--sin-html"]
    cli.main(base + ["--max-ia", "5", "--max-vt", "2"])
    cli.main(base)
    assert seen == [(5, 2), (Config().ai_max_files, Config().vt_max_files)]


def test_con_mas_de_100_archivos_la_tabla_muestra_solo_los_50_mas_importantes_peor_primero(tmp_path):
    for i in range(110):
        (tmp_path / f"p{i:03}.exe").write_bytes(benign_pe() + bytes([i % 250]) * 3 + bytes([i // 250]))  # sin firma: SIN CONFIRMAR
    (tmp_path / "disfrazado.jpg").write_bytes(PACKED)  # el más grave
    (tmp_path / "limpio.txt").write_text("hola")
    result = scan_path(tmp_path, replace(CFG, workers=2))
    out = io.StringIO()
    print_report(result, Console(file=out, width=200))
    tabla = out.getvalue().split("Veredicto final")[0]
    assert tabla.count(".exe") == 49 and "disfrazado.jpg" in tabla and "limpio.txt" not in tabla
    assert tabla.index("disfrazado.jpg") < tabla.index(".exe")  # lo peor primero
    assert "62 archivo(s) no se muestran en la tabla" in " ".join(tabla.split())
