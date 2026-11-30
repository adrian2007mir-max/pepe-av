"""Fase 10: ventana de arrastrar y soltar, controlador del análisis y menú de clic derecho de Windows."""

import ctypes
import hashlib
import subprocess
import sys
import threading
import time
import tkinter as tk
import winreg
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

import pepeav.gui as gui
from pe_builder import benign_pe
from pepeav import quarantine, shell_menu
from pepeav import __version__
from pepeav.config import Config
from pepeav.gui import App, TkinterDnD
from pepeav.gui_core import Event, ScanCancelled, ScanController, describe_file, summary_line
from pepeav.report_html import write_html
from pepeav.scanner import ScanResult, scan_path, scan_paths

BASE_CFG = replace(Config(), use_ai=False, use_vt=False, verify_signatures=False, workers=1)


def pump(root, until, timeout=40.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        root.update()
        if until():
            return True
        time.sleep(0.02)
    return False


def wait_events(controller, kinds, timeout=15.0):
    got, end = [], time.time() + timeout
    while time.time() < end:
        got += controller.poll()
        if any(e.kind in kinds for e in got):
            return got
        time.sleep(0.01)
    raise AssertionError(f"no llegó ninguno de {kinds}: {[e.kind for e in got]}")


# ============================ escaneo de varios destinos =========================


def test_scan_paths_acepta_archivos_y_carpetas_sin_repetir(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "uno.txt").write_text("1")
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "dos.txt").write_text("2")
    suelto = tmp_path / "suelto.txt"
    suelto.write_text("3")
    result = scan_paths([tmp_path / "a", suelto, tmp_path / "b", suelto, tmp_path / "a" / "uno.txt"], BASE_CFG)
    assert sorted(f.path.name for f in result.files) == ["dos.txt", "suelto.txt", "uno.txt"]  # sin duplicados
    assert result.root == tmp_path and all(f.final for f in result.files)


def test_scan_paths_raiz_comun_y_errores(tmp_path):
    (tmp_path / "x").mkdir()
    (tmp_path / "x" / "a.txt").write_text("a")
    (tmp_path / "y").mkdir()
    (tmp_path / "y" / "b.txt").write_text("b")
    assert scan_paths([tmp_path / "x" / "a.txt", tmp_path / "y" / "b.txt"], BASE_CFG).root == tmp_path
    assert scan_paths([tmp_path / "x"], BASE_CFG).root == tmp_path / "x"
    assert scan_paths([tmp_path / "x" / "a.txt"], BASE_CFG).root == tmp_path / "x"
    with pytest.raises(FileNotFoundError, match="No existe la ruta"):
        scan_paths([tmp_path / "x", tmp_path / "no_existe"], BASE_CFG)
    assert scan_path(tmp_path / "x", BASE_CFG).root == tmp_path / "x"  # scan_path sigue funcionando igual


def test_el_tope_de_archivos_vale_para_todos_los_destinos(tmp_path):
    for d in "ab":
        (tmp_path / d).mkdir()
        for i in range(4):
            (tmp_path / d / f"{i}.txt").write_text(str(i))
    result = scan_paths([tmp_path / "a", tmp_path / "b"], replace(BASE_CFG, max_files=5))
    assert len(result.files) == 5 and result.truncated


# ============================ controlador (sin ventana) ===========================


def fake_result(n=0):
    return ScanResult(root=Path("."))


def test_controlador_avisa_del_progreso_y_del_fin(tmp_path):
    def scan(targets, config, confirm_upload=None, on_wait=None, on_progress=None):
        on_progress("fase", 0, 0, "Buscando archivos…")
        on_progress("archivos", 1, 2, "a.txt")
        on_progress("archivos", 2, 2, "b.txt")
        return fake_result()

    reports = []
    c = ScanController(scan, write_report=lambda r, cfg: reports.append(r) or tmp_path / "i.html")
    assert c.start([tmp_path], BASE_CFG) is True
    got = wait_events(c, {"done"})
    kinds = [(e.kind, e.done, e.total, e.text) for e in got]
    assert kinds[:3] == [("phase", 0, 0, "Buscando archivos…"), ("progress", 1, 2, "a.txt"), ("progress", 2, 2, "b.txt")]
    done = got[-1]
    assert done.kind == "done" and done.html_path == tmp_path / "i.html" and len(reports) == 1 and not c.running


def test_controlador_no_inicia_dos_a_la_vez(tmp_path):
    gate = threading.Event()
    c = ScanController(lambda *a, **k: gate.wait(10) and fake_result())
    assert c.start([tmp_path], BASE_CFG) is True and c.running
    assert c.start([tmp_path], BASE_CFG) is False
    gate.set()
    wait_events(c, {"done"})
    assert c.start([tmp_path], BASE_CFG) is True  # terminado el anterior, se puede empezar otro
    wait_events(c, {"done"})


def test_cancelar_detiene_en_el_siguiente_aviso(tmp_path):
    arrived = threading.Event()
    cancelled_at = []

    def scan(targets, config, confirm_upload=None, on_wait=None, on_progress=None):
        for i in range(1000):
            on_progress("archivos", i, 1000, f"f{i}")
            arrived.set()
            cancelled_at.append(i)
            time.sleep(0.01)
        return fake_result()

    c = ScanController(scan)
    c.start([tmp_path], BASE_CFG)
    assert arrived.wait(5)
    c.cancel()
    got = wait_events(c, {"cancelled", "done"})
    assert got[-1].kind == "cancelled" and len(cancelled_at) < 200 and not c.running


def test_errores_del_analisis_llegan_como_evento_sin_matar_nada(tmp_path):
    def falla(*a, **k):
        raise FileNotFoundError("No existe la ruta: X")

    c = ScanController(falla)
    c.start([tmp_path], BASE_CFG)
    ev = wait_events(c, {"error"})[-1]
    assert ev.kind == "error" and "No existe la ruta" in ev.text
    c = ScanController(lambda *a, **k: 1 / 0)
    c.start([tmp_path], BASE_CFG)
    ev = wait_events(c, {"error"})[-1]
    assert "ZeroDivisionError" in ev.text and not c.running


def test_no_poder_guardar_el_informe_no_invalida_el_analisis(tmp_path):
    def mala_escritura(r, cfg):
        raise OSError("disco lleno")

    c = ScanController(lambda *a, **k: fake_result(), write_report=mala_escritura)
    c.start([tmp_path], BASE_CFG)
    ev = wait_events(c, {"done"})[-1]
    assert ev.kind == "done" and ev.html_path is None


def test_la_subida_a_virustotal_espera_la_respuesta_de_la_ventana(tmp_path):
    respuestas = []

    def scan(targets, config, confirm_upload=None, on_wait=None, on_progress=None):
        respuestas.append(confirm_upload("raro.exe", 5 * 1024 * 1024))
        on_wait(57)
        return fake_result()

    c = ScanController(scan)
    c.start([tmp_path], BASE_CFG)
    ask = wait_events(c, {"ask"})[-1]
    assert (ask.text, ask.total) == ("raro.exe", 5 * 1024 * 1024) and respuestas == []  # sigue esperando
    ask.reply.put(True)
    got = wait_events(c, {"done"})
    assert respuestas == [True] and any(e.kind == "wait" and "57 s" in e.text for e in got)


def test_si_nadie_contesta_nunca_se_sube(tmp_path, monkeypatch):
    monkeypatch.setattr(ScanController, "ASK_TIMEOUT", 0.2)
    respuestas = []
    c = ScanController(lambda t, cfg, confirm_upload=None, **k: respuestas.append(confirm_upload("x", 1)) or fake_result())
    c.start([tmp_path], BASE_CFG)
    wait_events(c, {"done"})
    assert respuestas == [False]


# ============================ texto del detalle ==================================


def test_el_detalle_describe_veredicto_filtros_y_hallazgos(tmp_path):
    (tmp_path / "foto.jpg").write_bytes(benign_pe())  # ejecutable disfrazado
    (tmp_path / "nota.txt").write_text("hola")
    result = scan_path(tmp_path, BASE_CFG)
    by = {f.path.name: f for f in result.files}
    text = describe_file(by["foto.jpg"], result.root)
    assert text.startswith("foto.jpg") and "VEREDICTO FINAL: SIN CONFIRMAR" in text and "LOS TRES FILTROS" in text
    assert "1) Local: INDETERMINADO" in text and "2) IA: no se consultó" in text and "3) VirusTotal: no se consultó" in text
    assert "HALLAZGOS DEL ANÁLISIS LOCAL" in text and "ALTO" in text and by["foto.jpg"].hashes.sha256 in text
    limpio = describe_file(by["nota.txt"], result.root)
    assert "VEREDICTO FINAL: LIMPIO" in limpio and "HALLAZGOS" not in limpio and "(no hizo falta)" in limpio
    assert "No se pudo analizar" in describe_file(SimpleNamespace(path=tmp_path / "x", error="Acceso denegado", final=None), tmp_path)
    assert summary_line(result) == "2 archivo(s): 1 sin confirmar · 1 limpio"
    assert summary_line(ScanResult(root=tmp_path)) == "0 archivo(s): nada que analizar"


# ============================ menú de clic derecho ================================

TEST_BASE = r"Software\PepeAVTest\Classes"


@pytest.fixture
def clave_de_prueba():
    yield TEST_BASE
    for path in (TEST_BASE,):  # limpieza total, pase lo que pase
        _borrar_arbol(winreg.HKEY_CURRENT_USER, r"Software\PepeAVTest")


def _borrar_arbol(root, path):
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_ALL_ACCESS) as k:
            while True:
                try:
                    sub = winreg.EnumKey(k, 0)
                except OSError:
                    break
                _borrar_arbol(root, rf"{path}\{sub}")
        winreg.DeleteKey(root, path)
    except FileNotFoundError:
        pass


def _leer(path, name=None):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
        return winreg.QueryValueEx(k, name)[0] if name else winreg.QueryValue(k, None)


def test_el_comando_del_menu_usa_pythonw_el_lanzador_y_la_ruta_entre_comillas():
    cmd = shell_menu.build_command(Path(r"C:\Program Files\Python 3\pythonw.exe"), Path(r"C:\Mis Cosas\pepeav_gui.pyw"))
    assert cmd == '"C:\\Program Files\\Python 3\\pythonw.exe" "C:\\Mis Cosas\\pepeav_gui.pyw" "%1"'
    real = shell_menu.build_command()
    assert real.endswith('pepeav_gui.pyw" "%1"') and "pythonw.exe" in real.lower() and (shell_menu.PROJECT_DIR / "pepeav_gui.pyw").exists()


def test_instalar_crea_las_claves_para_archivos_y_carpetas(clave_de_prueba):
    created = shell_menu.instalar(clave_de_prueba)
    assert len(created) == 2 and shell_menu.estado(clave_de_prueba) == {"*": True, "Directory": True}
    for target in ("*", "Directory"):
        verb = rf"{TEST_BASE}\{target}\shell\PepeAV"
        assert _leer(verb) == "Analizar con Pepe AV" and _leer(verb, "MultiSelectModel") == "Single"
        assert "pythonw" in _leer(verb, "Icon").lower()
        cmd = _leer(verb + r"\command")
        assert cmd == shell_menu.build_command() and cmd.endswith('"%1"')


def test_instalar_es_repetible_y_quitar_borra_solo_lo_de_pepe_av(clave_de_prueba):
    shell_menu.instalar(clave_de_prueba)
    shell_menu.instalar(clave_de_prueba)  # sin error ni duplicados
    ajena = rf"{TEST_BASE}\Directory\shell\OtraCosa"
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, ajena, 0, winreg.KEY_WRITE) as k:
        winreg.SetValueEx(k, None, 0, winreg.REG_SZ, "Otra opción de otro programa")
    removed = shell_menu.quitar(clave_de_prueba)
    assert len(removed) == 2 and shell_menu.estado(clave_de_prueba) == {"*": False, "Directory": False}
    assert _leer(ajena) == "Otra opción de otro programa"  # lo ajeno no se toca
    assert shell_menu.quitar(clave_de_prueba) == []  # ya no hay nada


def test_quitar_no_toca_una_opcion_con_el_mismo_nombre_pero_de_otro_programa(clave_de_prueba):
    ajena = rf"{TEST_BASE}\*\shell\PepeAV"
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, ajena + r"\command", 0, winreg.KEY_WRITE) as k:
        winreg.SetValueEx(k, None, 0, winreg.REG_SZ, r'"C:\otro\programa.exe" "%1"')
    assert shell_menu.estado(clave_de_prueba)["*"] is False
    assert shell_menu.quitar(clave_de_prueba) == []
    assert _leer(ajena + r"\command") == r'"C:\otro\programa.exe" "%1"'


def test_la_opcion_real_del_menu_no_se_toca_durante_las_pruebas():
    antes = shell_menu.estado()
    shell_menu.instalar(TEST_BASE)
    shell_menu.quitar(TEST_BASE)
    _borrar_arbol(winreg.HKEY_CURRENT_USER, r"Software\PepeAVTest")
    assert shell_menu.estado() == antes


def test_la_cli_instala_quita_y_consulta_el_menu(monkeypatch, capsys):
    import pepeav.__main__ as cli

    llamadas = []
    monkeypatch.setattr(shell_menu, "instalar", lambda *a, **k: llamadas.append("instalar") or [])
    monkeypatch.setattr(shell_menu, "quitar", lambda *a, **k: llamadas.append("quitar") or ["x"])
    monkeypatch.setattr(shell_menu, "estado", lambda *a, **k: {"*": True, "Directory": False})
    assert cli.main(["--instalar-menu"]) == 0 and "Mostrar más opciones" in " ".join(capsys.readouterr().out.split())
    assert cli.main(["--quitar-menu"]) == 0 and "Se quitó" in capsys.readouterr().out
    assert cli.main(["--estado-menu"]) == 0 and "Archivos: instalado · Carpetas: no instalado" in capsys.readouterr().out
    assert llamadas == ["instalar", "quitar"]


def test_la_cli_abre_la_ventana_con_o_sin_ruta(monkeypatch, tmp_path):
    import pepeav.__main__ as cli

    abiertas = []
    monkeypatch.setattr(gui, "main", lambda argv: abiertas.append(argv))
    assert cli.main(["--ventana"]) == 0 and cli.main(["--ventana", str(tmp_path)]) == 0
    assert abiertas == [[], [str(tmp_path)]]


# ============================ la ventana de verdad (tkinter) =======================


@pytest.fixture
def app(tmp_path):
    root = None
    for intento in range(4):  # crear ventanas seguidas falla de vez en cuando en Windows: se reintenta
        try:
            root = TkinterDnD.Tk() if TkinterDnD else tk.Tk()
            break
        except (tk.TclError, RuntimeError):
            time.sleep(0.5 * (intento + 1))
    if root is None:
        pytest.skip("no hay pantalla para abrir ventanas")
    root.withdraw()
    cfg = replace(BASE_CFG, reports_dir=tmp_path / "reportes", quarantine_dir=tmp_path / "cuarentena", data_dir=tmp_path / "datos")
    a = App(root, write_report=write_html, config_factory=lambda: cfg)
    a.var_ai.set(False)
    a.var_vt.set(False)
    a.var_sig.set(False)
    a.mensajes = []
    a.confirm = lambda title, msg: a.mensajes.append(("confirm", title, msg)) or a.respuesta
    a.info = lambda title, msg: a.mensajes.append(("info", title, msg))
    a.error = lambda title, msg: a.mensajes.append(("error", title, msg))
    a.respuesta = True
    yield a
    root.destroy()


def carpeta_mixta(root: Path) -> Path:
    root.mkdir(exist_ok=True)
    (root / "nota.txt").write_text("hola")
    (root / "disfrazado.jpg").write_bytes(benign_pe())
    (root / "limpio.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\0" * 40)
    return root


def analizar(app, paths):
    assert app.start(paths) is True
    assert pump(app.root, lambda: not app.controller.running and app.summary.get() != "")


def test_la_ventana_se_construye_con_zona_de_soltar_botones_y_opciones(app):
    assert app.root.title() == f"Pepe AV {__version__}"
    assert "Arrastra aquí" in app.drop.cget("text") or "botones" in app.drop.cget("text")
    assert str(app.btn_cancel.cget("state")) == "disabled" and str(app.btn_report.cget("state")) == "disabled"
    assert not hasattr(app, "btn_menu")  # la ventana ya no ofrece el clic derecho
    if TkinterDnD is not None:
        assert hasattr(app.root, "drop_target_register") and "Arrastra aquí" in app.drop.cget("text")


def test_soltar_archivos_con_espacios_llama_a_analizar_con_las_rutas_correctas(app, monkeypatch):
    recibidas = []
    monkeypatch.setattr(app, "start", lambda paths: recibidas.append(paths) or True)
    app.on_drop(SimpleNamespace(data="{C:/Mis Documentos/a b.txt} C:/carpeta/c.exe {D:/x y/z}"))
    assert recibidas == [[Path("C:/Mis Documentos/a b.txt"), Path("C:/carpeta/c.exe"), Path("D:/x y/z")]]


def test_flujo_completo_arrastrar_analizar_ver_resultados_y_detalle(app, tmp_path):
    carpeta = carpeta_mixta(tmp_path / "carpeta")
    analizar(app, [carpeta])
    filas = [(app.tree.item(i, "text"), app.tree.item(i, "values"), app.tree.item(i, "tags")) for i in app.tree.get_children()]
    assert [f[0] for f in filas] == ["disfrazado.jpg", "limpio.png", "nota.txt"]  # lo peor primero
    assert filas[0][1][0] == "SIN CONFIRMAR" and filas[0][2] == ("SIN CONFIRMAR",) and filas[1][1][0] == "LIMPIO"
    assert app.summary.get() == "3 archivo(s): 1 sin confirmar · 2 limpio" and app.status.get().startswith("Listo.")
    assert str(app.btn_report.cget("state")) == "normal" and app.html_path.exists()
    assert str(app.btn_cancel.cget("state")) == "disabled" and str(app.btn_files.cget("state")) == "normal"
    assert str(app.pb.cget("mode")) == "determinate"
    # la primera fila queda seleccionada y su detalle a la vista
    detalle = app.detail.get("1.0", "end")
    assert "disfrazado.jpg" in detalle and "VEREDICTO FINAL: SIN CONFIRMAR" in detalle and "HALLAZGOS DEL ANÁLISIS LOCAL" in detalle
    app.tree.selection_set(app.tree.get_children()[2])
    app.root.update()
    assert "VEREDICTO FINAL: LIMPIO" in app.detail.get("1.0", "end")
    assert str(app.detail.cget("state")) == "disabled"  # el panel es de solo lectura


def test_varios_destinos_a_la_vez_y_un_segundo_analisis_reemplaza_al_primero(app, tmp_path):
    carpeta = carpeta_mixta(tmp_path / "carpeta")
    otro = tmp_path / "otro.txt"
    otro.write_text("x")
    analizar(app, [carpeta, otro])
    assert len(app.tree.get_children()) == 4 and app.result.root == tmp_path
    app.summary.set("")
    analizar(app, [otro])
    assert [app.tree.item(i, "text") for i in app.tree.get_children()] == ["otro.txt"]


def test_mientras_analiza_los_botones_se_bloquean_y_no_se_acepta_otro_analisis(app, tmp_path):
    gate = threading.Event()
    app.controller._scan = lambda *a, **k: gate.wait(10) and ScanResult(root=tmp_path)
    app.controller._write_report = None
    assert app.start([tmp_path]) is True
    app.root.update()
    assert str(app.btn_files.cget("state")) == "disabled" and str(app.btn_folder.cget("state")) == "disabled"
    assert str(app.btn_cancel.cget("state")) == "normal"
    assert app.start([tmp_path]) is False and "Ya hay un análisis en curso" in app.status.get()
    gate.set()
    assert pump(app.root, lambda: not app.controller.running and str(app.btn_files.cget("state")) == "normal")


def test_cancelar_desde_la_ventana(app, tmp_path):
    def scan(targets, config, confirm_upload=None, on_wait=None, on_progress=None):
        for i in range(2000):
            on_progress("archivos", i, 2000, f"f{i}")
            time.sleep(0.01)

    app.controller._scan = scan
    app.start([tmp_path])
    assert pump(app.root, lambda: "Analizando" in app.status.get())
    app.controller.cancel()
    assert pump(app.root, lambda: "cancelado" in app.status.get())
    assert str(app.btn_cancel.cget("state")) == "disabled" and str(app.btn_files.cget("state")) == "normal"


def test_un_error_del_analisis_se_muestra_y_la_ventana_queda_usable(app, tmp_path):
    def falla(*a, **k):
        raise FileNotFoundError("No existe la ruta: Z")

    app.controller._scan = falla
    app.start([tmp_path])
    assert pump(app.root, lambda: any(m[0] == "error" for m in app.mensajes))
    assert app.mensajes[-1][2] == "No existe la ruta: Z" and app.status.get().startswith("Error:")
    assert pump(app.root, lambda: str(app.btn_files.cget("state")) == "normal")


@pytest.mark.parametrize("respuesta", [True, False])
def test_la_ventana_pregunta_antes_de_subir_a_virustotal_y_respeta_el_no(app, tmp_path, respuesta):
    app.respuesta = respuesta
    recibido = []

    def scan(targets, config, confirm_upload=None, on_wait=None, on_progress=None):
        recibido.append(confirm_upload("desconocido.exe", 3 * 1024 * 1024))
        return ScanResult(root=tmp_path)

    app.controller._scan = scan
    app.controller._write_report = None
    app.start([tmp_path])
    assert pump(app.root, lambda: bool(recibido))
    kind, title, msg = app.mensajes[0]
    assert kind == "confirm" and "desconocido.exe" in msg and "3.0 MB" in msg and "no es privado" in msg and "¿Quieres subirlo" in msg
    assert recibido == [respuesta]


def test_las_casillas_de_filtros_llegan_a_la_configuracion(app, tmp_path):
    vistas = []
    app.controller._scan = lambda t, cfg, **k: vistas.append((cfg.use_ai, cfg.use_vt, cfg.verify_signatures)) or ScanResult(root=tmp_path)
    app.controller._write_report = None
    for ai, vt, sig in ((True, False, True), (False, True, False)):
        app.var_ai.set(ai)
        app.var_vt.set(vt)
        app.var_sig.set(sig)
        app.summary.set("")
        analizar(app, [tmp_path])
    assert vistas == [(True, False, True), (False, True, False)]


def test_mover_a_cuarentena_desde_la_ventana_solo_para_peligrosos_y_con_confirmacion(app, tmp_path):
    carpeta = tmp_path / "carpeta"
    carpeta.mkdir()
    malo = carpeta / "malo.txt"
    malo.write_bytes(b"muestra")
    (carpeta / "bueno.txt").write_text("hola")
    hashes = tmp_path / "h.txt"
    hashes.write_text(f"{hashlib.sha256(b'muestra').hexdigest()} Prueba-Mala\n")
    cfg = replace(BASE_CFG, hashes_file=hashes, reports_dir=tmp_path / "reportes", quarantine_dir=tmp_path / "cuarentena", data_dir=tmp_path / "datos")
    app.config_factory = lambda: cfg
    analizar(app, [carpeta])
    filas = {app.tree.item(i, "text"): i for i in app.tree.get_children()}
    assert app.tree.item(filas["malo.txt"], "values")[0] == "PELIGROSO"
    app.tree.selection_set(filas["bueno.txt"])
    app.root.update()
    assert str(app.btn_quarantine.cget("state")) == "disabled"  # lo limpio no se puede aislar
    app.tree.selection_set(filas["malo.txt"])
    app.root.update()
    assert str(app.btn_quarantine.cget("state")) == "normal"
    app.respuesta = False
    app.quarantine_selected()
    assert malo.exists() and app.mensajes[-1][0] == "confirm" and "No se borra" in app.mensajes[-1][2]
    app.respuesta = True
    app.quarantine_selected()
    assert not malo.exists() and (carpeta / "bueno.txt").exists() and app.mensajes[-1][0] == "info"
    entries = quarantine.list_entries(cfg)
    assert len(entries) == 1 and entries[0].original_path == str(malo.resolve())
    # ventana de cuarentena: restaurar
    app.show_quarantine()
    app.root.update()
    win_tree = [w for w in app.quarantine_window.winfo_children() if w.winfo_class() == "Treeview"][0]
    assert win_tree.get_children() == (entries[0].id,)
    win_tree.selection_set(entries[0].id)
    [w for w in app.quarantine_window.winfo_children() if w.winfo_class() == "TButton"][0].invoke()
    assert malo.read_bytes() == b"muestra" and quarantine.list_entries(cfg) == [] and win_tree.get_children() == ()
    app.quarantine_window.destroy()


def test_main_abre_la_ventana_y_analiza_la_ruta_que_pasa_el_explorador(monkeypatch, tmp_path):
    recibidas = []
    monkeypatch.setattr(App, "start", lambda self, paths: recibidas.append(paths) or True)
    ejecutado = []

    class RaizDePrueba(TkinterDnD.Tk if TkinterDnD else tk.Tk):
        def mainloop(self, n=0):
            ejecutado.append(True)
            end = time.time() + 1.0
            while time.time() < end:
                self.update()
                time.sleep(0.02)
            self.destroy()

    if TkinterDnD is not None:
        monkeypatch.setattr(gui.TkinterDnD, "Tk", RaizDePrueba)
    else:
        monkeypatch.setattr(gui.tk, "Tk", RaizDePrueba)
    try:
        gui.main([str(tmp_path / "con espacios.txt")])
    except tk.TclError:
        pytest.skip("no hay pantalla")
    assert ejecutado == [True] and recibidas == [[tmp_path / "con espacios.txt"]]


# ============================ el programa de verdad, en un proceso aparte ============


def _ventana(titulo: str) -> int:
    return ctypes.windll.user32.FindWindowW(None, titulo)


def test_el_lanzador_abre_la_ventana_de_verdad_y_se_cierra_limpio():
    """`pythonw pepeav_gui.pyw`, como lo lanzará el menú de clic derecho: sin consola y con su ventana."""
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    launcher = Path(__file__).resolve().parent.parent / "pepeav_gui.pyw"
    assert pythonw.exists() and launcher.exists()
    titulo = f"Pepe AV {__version__}"
    assert _ventana(titulo) == 0, "ya hay una ventana de Pepe AV abierta: ciérrala y repite"
    proc = subprocess.Popen([str(pythonw), str(launcher)])
    try:
        hwnd, end = 0, time.time() + 30
        while time.time() < end and not hwnd:
            hwnd = _ventana(titulo)
            if proc.poll() is not None:
                break
            time.sleep(0.2)
        if not hwnd:
            pytest.skip("no se pudo abrir una ventana en esta sesión (¿sin escritorio?)")
        assert proc.poll() is None  # sigue viva
        ctypes.windll.user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
        assert proc.wait(timeout=20) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
