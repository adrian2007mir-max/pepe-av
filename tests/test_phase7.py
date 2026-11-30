"""Pruebas de la fase 7: filtro 3 (VirusTotal). Todo con respuestas SIMULADAS y un servidor HTTP local de
verdad; solo las marcadas `real_vt` llaman a VirusTotal (2 consultas de hash, sin subir nada)."""

import hashlib
import json
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import pepeav.scanner as scanner
from pe_builder import RWX, benign_pe, build_pe
from pepeav.__main__ import main
from pepeav.ai_review import Filter2Decision
from pepeav.config import Config
from pepeav.report import print_report
from pepeav.scanner import run_filter3, scan_path
from pepeav.virustotal import (
    ANALISIS_PENDIENTE, CUOTA, DEMASIADO_GRANDE, ENCONTRADO, ERROR, NO_CONOCIDO, NO_DISPONIBLE, OMITIDO, SIN_PERMISO,
    SUBIDO, QuotaTracker, RateLimiter, VirusTotalClient, VtCache, VtError, VtResult, _safe_upload_name, decide_vt,
    get_vt_key, http_get_json, upload_multipart,
)

KEY = "k" * 64
SHA = hashlib.sha256(b"muestra").hexdigest()
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
BASE = "https://www.virustotal.com/api/v3"
CFG = Config(ai_cache=False)


# ----------------------------- utilidades de prueba ------------------------------


class Clock:
    def __init__(self):
        self.t, self.sleeps = 1000.0, []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


def vt_file(malicious=0, suspicious=0, harmless=60, undetected=10, engines=None, date=1700000000):
    results = {name: {"category": cat, "result": res} for name, (cat, res) in (engines or {}).items()}
    stats = {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected, "timeout": 0}
    return 200, {"data": {"attributes": {"last_analysis_stats": stats, "last_analysis_results": results, "last_analysis_date": date}}}


NOT_FOUND = (404, {"error": {"code": "NotFoundError", "message": "no existe"}})
TOO_MANY = (429, {"error": {"code": "TooManyRequestsError", "message": "demasiadas"}})
QUOTA_OUT = (429, {"error": {"code": "QuotaExceededError", "message": "Quota exceeded"}})


class FakeVT:
    """Transporte GET falso: `routes` asocia el final de la URL con una respuesta, una lista o una excepción."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, url, headers, timeout):
        self.calls.append({"url": url, "headers": headers, "timeout": timeout})
        for suffix, resp in self.routes.items():
            if url.endswith(suffix):
                r = (resp.pop(0) if len(resp) > 1 else resp[0]) if isinstance(resp, list) else resp
                if isinstance(r, Exception):
                    raise r
                return r
        raise AssertionError(f"ruta inesperada: {url}")


class FakeUploader:
    def __init__(self, response=(200, {"data": {"type": "analysis", "id": "an1"}})):
        self.response, self.calls = response, []

    def __call__(self, url, headers, path, timeout):
        self.calls.append({"url": url, "headers": headers, "path": path})
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def make_client(tmp_path, routes, *, uploader=None, config=None, now=None, **overrides):
    clock = Clock()
    overrides.setdefault("data_dir", tmp_path / "datos")
    cfg = replace(config or CFG, **overrides)
    quota = QuotaTracker(cfg.data_dir / "quota.json", cfg.vt_daily_limit, cfg.vt_monthly_limit, now=now or datetime.now)
    client = VirusTotalClient(
        KEY, cfg, transport=FakeVT(routes), uploader=uploader or FakeUploader(), quota=quota,
        limiter=RateLimiter(cfg.vt_per_minute, clock=clock.now, sleep=clock.sleep), sleep=clock.sleep,
    )
    client.clock = clock
    return client


def yes(name, size):
    return True


# ----------------------------- interpretación -------------------------------------


@pytest.mark.parametrize("bad,verdict", [(0, "limpio"), (1, "sospechoso"), (2, "sospechoso"), (3, "sospechoso"),
                                         (4, "peligroso"), (5, "peligroso"), (40, "peligroso")])
def test_umbrales_de_virustotal(bad, verdict):
    r = VtResult(ENCONTRADO, {"malicious": bad, "harmless": 50, "undetected": 10, "suspicious": 2})
    assert decide_vt(r, CFG).verdict == verdict


def test_umbrales_configurables_y_pocos_motores():
    r = VtResult(ENCONTRADO, {"malicious": 2, "harmless": 50, "undetected": 10})
    assert decide_vt(r, replace(CFG, vt_malicious_threshold=2)).verdict == "peligroso"
    pocos = VtResult(ENCONTRADO, {"malicious": 0, "harmless": 3, "undetected": 2})
    d = decide_vt(pocos, CFG)
    assert d.verdict is None and "no concluyente" in d.note
    assert decide_vt(pocos, replace(CFG, vt_min_engines=5)).verdict == "limpio"


def test_sospechoso_explica_que_es_probable_falso_positivo():
    d = decide_vt(VtResult(ENCONTRADO, {"malicious": 2, "harmless": 60, "undetected": 10}), CFG)
    assert d.verdict == "sospechoso" and "2 de 72" in d.note and "falso positivo" in d.note


@pytest.mark.parametrize("status", [NO_CONOCIDO, SIN_PERMISO, DEMASIADO_GRANDE, ANALISIS_PENDIENTE, CUOTA, ERROR, NO_DISPONIBLE, OMITIDO])
def test_sin_resultado_nunca_es_un_limpio_inventado(status):
    d = decide_vt(VtResult(status, error="x"), CFG)
    assert d.verdict is None and "sin confirmar" in d.note.lower() or "pendiente de confirmar" in d.note.lower()


# ----------------------------- consulta por hash ----------------------------------


def test_consulta_por_hash_lee_estadisticas_y_motores(tmp_path):
    engines = {"AvA": ("malicious", "Trojan.Gen"), "AvB": ("suspicious", "Heur"), "AvC": ("undetected", None),
               "AvD": ("malicious", "Win32/Bad")}
    c = make_client(tmp_path, {f"/files/{SHA}": vt_file(malicious=2, suspicious=1, engines=engines)})
    r = c.check(SHA, None, 10)
    assert r.status == ENCONTRADO and r.stats["malicious"] == 2 and r.engines == 73
    assert [e for e, _ in r.flagged] == ["AvA", "AvD", "AvB"]  # primero los "malicious"
    assert r.flagged[0] == ("AvA", "Trojan.Gen") and r.last_analysis_date == 1700000000
    assert r.link == f"https://www.virustotal.com/gui/file/{SHA}" and not r.cached
    call = c.transport_calls = c._transport.calls[0]
    assert call["url"] == f"{BASE}/files/{SHA}" and call["headers"]["x-apikey"] == KEY and KEY not in call["url"]


def test_la_lista_de_motores_se_recorta():
    from pepeav.virustotal import _parse_report

    many = {f"E{i}": {"category": "malicious", "result": "x" * 200} for i in range(40)}
    r = _parse_report({"malicious": 40}, many, 1, SHA)
    assert len(r.flagged) == 15 and all(len(label) <= 60 for _, label in r.flagged)


def test_hash_conocido_pero_nunca_analizado_se_trata_como_desconocido(tmp_path):
    c = make_client(tmp_path, {f"/files/{SHA}": (200, {"data": {"attributes": {"last_analysis_stats": {}}}})})
    assert c.check(SHA, None, 10).status == SIN_PERMISO


# ----------------------------- subida con permiso ---------------------------------


def test_no_conocido_sin_permiso_no_sube_nada(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"abc")
    up = FakeUploader()
    c = make_client(tmp_path, {f"/files/{SHA}": NOT_FOUND}, uploader=up)
    for confirm in (None, lambda n, s: False):
        r = c.check(SHA, f, 3, confirm)
        assert r.status == SIN_PERMISO and "no se autorizó" in r.error
    assert up.calls == []


def test_el_permiso_se_pide_con_nombre_y_tamano_y_se_repite_aunque_el_hash_este_en_cache_negativa(tmp_path):
    f = tmp_path / "factura.pdf"
    f.write_bytes(b"abc")
    asked = []
    c = make_client(tmp_path, {f"/files/{SHA}": NOT_FOUND})
    c.check(SHA, f, 3, lambda n, s: asked.append((n, s)) or False)
    c.check(SHA, f, 3, lambda n, s: asked.append((n, s)) or False)
    assert asked == [("factura.pdf", 3)] * 2
    assert len(c._transport.calls) == 1  # la segunda vez no gastó otra consulta


def test_subida_directa_sondeo_y_resultado(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"abc")
    analysis = [(200, {"data": {"attributes": {"status": "queued"}}}),
                (200, {"data": {"attributes": {"status": "in-progress"}}}),
                (200, {"data": {"attributes": {"status": "completed", "date": 1700000500,
                                               "stats": {"malicious": 6, "harmless": 50, "undetected": 20},
                                               "results": {"AvA": {"category": "malicious", "result": "Trojan"}}}}})]
    up = FakeUploader()
    c = make_client(tmp_path, {f"/files/{SHA}": NOT_FOUND, "/analyses/an1": analysis}, uploader=up)
    r = c.check(SHA, f, 3, yes)
    assert r.status == SUBIDO and r.uploaded and r.malicious == 6 and r.flagged == (("AvA", "Trojan"),)
    assert up.calls[0]["url"] == f"{BASE}/files" and up.calls[0]["headers"]["x-apikey"] == KEY and up.calls[0]["path"] == f
    assert c.clock.sleeps.count(20.0) == 2  # esperó entre consultas del análisis
    assert c.quota.spent_this_run == 5  # hash + subida + 3 consultas del análisis
    again = c.check(SHA, f, 3, yes)  # ahora está en caché: ni una petición más
    assert again.cached and again.malicious == 6 and c.quota.spent_this_run == 5


def test_archivo_grande_usa_la_direccion_de_subida_especial(tmp_path):
    f = tmp_path / "grande.bin"
    f.write_bytes(b"abc")
    done = (200, {"data": {"attributes": {"status": "completed", "stats": {"malicious": 0, "harmless": 60, "undetected": 10}}}})
    up = FakeUploader()
    c = make_client(tmp_path, {f"/files/{SHA}": NOT_FOUND, "/files/upload_url": (200, {"data": "https://upload.example.net/u/abc"}),
                               "/analyses/an1": done}, uploader=up)
    r = c.check(SHA, f, 40 * 1024 * 1024, yes)
    assert r.status == SUBIDO and up.calls[0]["url"] == "https://upload.example.net/u/abc"


def test_mas_de_650_mb_no_se_puede_subir_ni_se_pide_permiso(tmp_path):
    up, asked = FakeUploader(), []
    c = make_client(tmp_path, {f"/files/{SHA}": NOT_FOUND}, uploader=up)
    r = c.check(SHA, tmp_path / "enorme.bin", 700 * 1024 * 1024, lambda n, s: asked.append(n) or True)
    assert r.status == DEMASIADO_GRANDE and up.calls == [] and asked == []


def test_si_el_analisis_no_termina_a_tiempo_queda_pendiente(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"abc")
    queued = (200, {"data": {"attributes": {"status": "queued"}}})
    c = make_client(tmp_path, {f"/files/{SHA}": NOT_FOUND, "/analyses/an1": queued}, vt_analysis_timeout_seconds=60.0,
                    vt_poll_seconds=20.0)
    r = c.check(SHA, f, 3, yes)
    assert r.status == ANALISIS_PENDIENTE and r.uploaded and "no terminó" in r.error


def test_subida_rechazada_por_virustotal_es_error(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"abc")
    c = make_client(tmp_path, {f"/files/{SHA}": NOT_FOUND}, uploader=FakeUploader((200, {"nada": 1})))
    r = c.check(SHA, f, 3, yes)
    assert r.status == ERROR and "no confirmó la subida" in r.error


# ----------------------------- errores de la API ----------------------------------


def test_429_por_minuto_espera_60_s_y_reintenta(tmp_path):
    c = make_client(tmp_path, {f"/files/{SHA}": [TOO_MANY, vt_file()]})
    r = c.check(SHA, None, 1)
    assert r.status == ENCONTRADO and 60 in c.clock.sleeps and len(c._transport.calls) == 2


def test_429_repetido_termina_en_error_sin_romper_el_resto(tmp_path):
    c = make_client(tmp_path, {f"/files/{SHA}": TOO_MANY, f"/files/{'a' * 64}": vt_file()})
    r = c.check(SHA, None, 1)
    assert r.status == ERROR and "más despacio" in r.error and c.clock.sleeps.count(60) == 2
    assert c.check("a" * 64, None, 1).status == ENCONTRADO  # el siguiente archivo sigue funcionando


def test_cuota_agotada_corta_todo_y_se_recuerda_para_la_proxima_corrida(tmp_path):
    c = make_client(tmp_path, {f"/files/{SHA}": QUOTA_OUT, f"/files/{'b' * 64}": vt_file()})
    assert c.check(SHA, None, 1).status == CUOTA
    n = len(c._transport.calls)
    r2 = c.check("b" * 64, None, 1)
    assert r2.status == CUOTA and len(c._transport.calls) == n  # no insiste
    day, _ = c.quota.usage()
    assert day >= CFG.vt_daily_limit  # la cuenta local quedó en el tope
    c2 = make_client(tmp_path, {f"/files/{'b' * 64}": vt_file()})  # cliente nuevo, mismo archivo de cuota
    r3 = c2.check("b" * 64, None, 1)
    assert r3.status == CUOTA and "tope diario" in r3.error and c2._transport.calls == []


@pytest.mark.parametrize("status,code,frag", [(401, "WrongCredentialsError", "rechazó la clave"), (403, "ForbiddenError", "no tiene permiso")])
def test_clave_invalida_o_sin_permiso_corta_las_consultas(tmp_path, status, code, frag):
    c = make_client(tmp_path, {f"/files/{SHA}": (status, {"error": {"code": code}}), f"/files/{'c' * 64}": vt_file()})
    r = c.check(SHA, None, 1)
    assert r.status == ERROR and frag in r.error and KEY not in r.error
    n = len(c._transport.calls)
    assert c.check("c" * 64, None, 1).status == ERROR and len(c._transport.calls) == n


def test_error_de_servidor_se_reintenta_una_vez(tmp_path):
    c = make_client(tmp_path, {f"/files/{SHA}": [(503, {}), vt_file()]})
    assert c.check(SHA, None, 1).status == ENCONTRADO and 5 in c.clock.sleeps
    c = make_client(tmp_path, {f"/files/{SHA}": (503, {})}, data_dir=tmp_path / "otra")
    assert c.check(SHA, None, 1).status == ERROR and len(c._transport.calls) == 2


def test_un_fallo_de_red_se_reintenta_una_vez_y_si_persiste_corta_todo(tmp_path):
    caida = VtError("connection", "URLError")
    c = make_client(tmp_path, {f"/files/{SHA}": [caida, vt_file()]})
    assert c.check(SHA, None, 1).status == ENCONTRADO and len(c._transport.calls) == 2
    c = make_client(tmp_path, {f"/files/{'d' * 64}": caida, f"/files/{'0' * 64}": vt_file()}, data_dir=tmp_path / "otra")
    r = c.check("d" * 64, None, 1)
    assert r.status == ERROR and "no hay conexión" in r.error and len(c._transport.calls) == 2
    n = len(c._transport.calls)
    assert c.check("0" * 64, None, 1).status == ERROR and len(c._transport.calls) == n  # sin red no insiste


def test_tres_errores_de_servidor_seguidos_cortan(tmp_path):
    malo = (500, {})
    c = make_client(tmp_path, {f"/files/{h * 64}": malo for h in "def"} | {f"/files/{'0' * 64}": vt_file()})
    for h in "def":
        assert c.check(h * 64, None, 1).status == ERROR
    assert c.fatal is not None and "varios fallos" in c.check("0" * 64, None, 1).error


# ----------------------------- cuota local, limitador y caché ---------------------


def test_tope_diario_local_sin_gastar_red(tmp_path):
    c = make_client(tmp_path, {f"/files/{h * 64}": vt_file() for h in "abcd"}, vt_daily_limit=3)
    res = [c.check(h * 64, None, 1) for h in "abcd"]
    assert [r.status for r in res] == [ENCONTRADO] * 3 + [CUOTA] and "tope diario" in res[3].error and len(c._transport.calls) == 3


def test_tope_mensual_local(tmp_path):
    c = make_client(tmp_path, {f"/files/{h * 64}": vt_file() for h in "ab"}, vt_monthly_limit=1)
    assert c.check("a" * 64, None, 1).status == ENCONTRADO
    r = c.check("b" * 64, None, 1)
    assert r.status == CUOTA and "mensual" in r.error


def test_el_contador_se_reinicia_cada_dia_y_cada_mes_y_sobrevive_entre_corridas(tmp_path):
    t = [datetime(2026, 11, 30, 23, 0, tzinfo=timezone.utc)]
    q = QuotaTracker(tmp_path / "q.json", 500, 15500, now=lambda: t[0])
    for _ in range(3):
        q.spend()
    assert QuotaTracker(tmp_path / "q.json", 500, 15500, now=lambda: t[0]).usage() == (3, 3)  # persistido
    t[0] += timedelta(hours=2)  # 1 de diciembre
    assert q.usage() == (0, 0)
    q.spend()
    t[0] += timedelta(days=1)  # 2 de diciembre: mismo mes
    assert q.usage() == (0, 1)


def test_archivo_de_cuota_corrupto_o_ilegible_no_rompe(tmp_path):
    p = tmp_path / "q.json"
    for basura in ("no es json", "[1,2]", '{"day_count": "mucho", "month_count": -5}', ""):
        p.write_text(basura)
        q = QuotaTracker(p, 500, 15500)
        assert q.usage() == (0, 0)
        q.spend()
    QuotaTracker(tmp_path / "dir_inexistente" / "q.json", 5, 5).spend()  # crea la carpeta


def test_el_aviso_de_cuota_cercana():
    q = QuotaTracker(Path("no_existe") / "q.json", 10, 1000)
    assert q.snapshot()["near_limit"] is False
    q._save = lambda d: None
    q.can_spend()


def test_limitador_nunca_pasa_de_4_por_minuto():
    clock, waits = Clock(), []
    lim = RateLimiter(4, clock=clock.now, sleep=clock.sleep, on_wait=waits.append)
    stamps = []
    for _ in range(11):
        lim.acquire()
        stamps.append(clock.now())
    for i, t in enumerate(stamps):
        assert sum(1 for u in stamps if t - 60 < u <= t) <= 4
    assert len(waits) == 2 and all(w >= 55 for w in waits) and stamps[3] == stamps[0]  # las primeras 4 salen de golpe


def test_cache_por_hash_dias_y_actualizacion(tmp_path):
    t = [1_000_000.0]
    cache = VtCache(tmp_path / "c", days=7, negative_hours=24, now=lambda: t[0])
    res = VtResult(ENCONTRADO, {"malicious": 3, "harmless": 60}, (("AvA", "Bad"),), 1700000000)
    cache.put(SHA, res)
    got = cache.get(SHA)
    assert got.cached and got.malicious == 3 and got.flagged == (("AvA", "Bad"),) and got.status == ENCONTRADO
    t[0] += 6 * 86400
    assert cache.get(SHA) is not None
    t[0] += 2 * 86400
    assert cache.get(SHA) is None  # pasaron 8 días
    cache.put("a" * 64, None)
    assert cache.get("a" * 64).status == NO_CONOCIDO
    t[0] += 25 * 3600
    assert cache.get("a" * 64) is None  # la negativa dura solo 24 h
    (tmp_path / "c" / f"{'b' * 64}.json").write_text("{corrupto")
    assert cache.get("b" * 64) is None
    assert KEY not in "".join(p.read_text() for p in (tmp_path / "c").glob("*.json"))


def test_la_cache_evita_peticiones_y_refrescar_las_fuerza(tmp_path):
    c = make_client(tmp_path, {f"/files/{SHA}": vt_file(malicious=1)})
    c.check(SHA, None, 1)
    assert c.check(SHA, None, 1).cached and len(c._transport.calls) == 1
    c.config = replace(c.config, vt_refresh=True)
    assert not c.check(SHA, None, 1).cached and len(c._transport.calls) == 2


# ----------------------------- orquestación por corrida ---------------------------


def _scan(tmp_path, files, **cfg):
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    return scan_path(tmp_path, replace(CFG, use_ai=False, use_vt=False, **cfg))


PACKED = build_pe([{"name": b"UPX0", "data": b"", "flags": RWX, "vsize": 0x10000},
                   {"name": b"UPX1", "data": bytes(range(256)) * 8, "flags": RWX}],
                  {"kernel32.dll": ["GetProcAddress", "LoadLibraryA"]}, entry_section=1)


def _client_for(result, tmp_path, status=None, **kw):
    routes = {f"/files/{f.hashes.sha256}": status or vt_file() for f in result.files}
    return make_client(tmp_path / "vt", routes, **kw)


def test_solo_va_a_virustotal_lo_que_los_filtros_1_y_2_no_resolvieron(tmp_path):
    result = _scan(tmp_path, {"limpio.txt": b"hola", "a_ia.exe": benign_pe(), "b_ia_duda.jpg": PACKED, "c_sin_ia.exe": benign_pe() + b"\0"})
    by = {f.path.name: f for f in result.files}
    by["a_ia.exe"].filter2 = Filter2Decision(True, "peligroso", "la IA decidió")
    by["b_ia_duda.jpg"].filter2 = Filter2Decision(False, None, "confianza baja")
    client = _client_for(result, tmp_path)
    run_filter3(result, CFG, client=client)
    asked = {c["url"].rsplit("/", 1)[1] for c in client._transport.calls}
    assert asked == {by["b_ia_duda.jpg"].hashes.sha256, by["c_sin_ia.exe"].hashes.sha256}
    assert by["limpio.txt"].vt is None and by["a_ia.exe"].vt is None
    assert by["b_ia_duda.jpg"].filter3.verdict == "limpio" and result.vt_usage["run"] == 2


def test_tope_de_archivos_por_corrida_prioriza_por_puntaje_y_la_cache_no_cuenta(tmp_path):
    result = _scan(tmp_path, {"alto.jpg": PACKED, "m1.exe": benign_pe(), "m2.exe": benign_pe() + b"1", "m3.exe": benign_pe() + b"22"})
    by = {f.path.name: f for f in result.files}
    cached = by["m3.exe"]
    client = _client_for(result, tmp_path)
    client.cache.put(cached.hashes.sha256, VtResult(ENCONTRADO, {"malicious": 0, "harmless": 60, "undetected": 10}))
    run_filter3(result, replace(CFG, vt_max_files=2), client=client)
    states = {n: f.vt.status for n, f in by.items()}
    consulted = [n for n, f in by.items() if f.vt.status == ENCONTRADO and not f.vt.cached]
    assert "alto.jpg" in consulted and len(consulted) == 2  # solo 2 por la red
    assert by["m3.exe"].vt.cached and by["m3.exe"].vt.status == ENCONTRADO  # la caché responde fuera del tope
    omitted = [n for n, s in states.items() if s == OMITIDO]
    assert len(omitted) == 1 and "pendiente de confirmar" in by[omitted[0]].filter3.note


def test_sin_clave_de_virustotal_se_avisa_y_no_hay_veredicto(tmp_path):
    result = _scan(tmp_path, {"x.exe": benign_pe()})
    run_filter3(result, CFG)  # conftest: no hay clave
    f = result.files[0]
    assert f.vt.status == NO_DISPONIBLE and f.filter3.verdict is None and "VT_API_KEY" in result.vt_hint


def test_nunca_se_sube_sin_permiso_en_una_corrida_completa(tmp_path):
    result = _scan(tmp_path, {"x.exe": benign_pe()})
    up = FakeUploader()
    client = _client_for(result, tmp_path, status=NOT_FOUND, uploader=up)
    run_filter3(result, CFG, client=client)  # sin confirm_upload
    assert result.files[0].vt.status == SIN_PERMISO and up.calls == []
    assert "sin confirmar" in result.files[0].filter3.note.lower()


def test_con_permiso_se_sube_solo_el_archivo_que_se_autorizo(tmp_path):
    result = _scan(tmp_path, {"a.exe": benign_pe(), "b.exe": benign_pe() + b"\0"})
    by = {f.path.name: f for f in result.files}
    done = (200, {"data": {"attributes": {"status": "completed", "stats": {"malicious": 0, "harmless": 60, "undetected": 10}}}})
    routes = {f"/files/{f.hashes.sha256}": NOT_FOUND for f in result.files}
    routes["/analyses/an1"] = done
    up = FakeUploader()
    client = make_client(tmp_path / "vt", routes, uploader=up)
    run_filter3(result, CFG, client=client, confirm_upload=lambda name, size: name == "b.exe")
    assert [c["path"].name for c in up.calls] == ["b.exe"]
    assert by["a.exe"].vt.status == SIN_PERMISO and by["b.exe"].vt.status == SUBIDO and by["b.exe"].filter3.verdict == "limpio"


# ----------------------------- transporte real contra un servidor local -----------


class _VT(BaseHTTPRequestHandler):
    seen: list = []
    polls = 0

    def log_message(self, *a):
        pass

    def _send(self, status, payload):
        out = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):
        h = {k.lower(): v for k, v in self.headers.items()}
        type(self).seen.append({"method": "GET", "path": self.path, "headers": h})
        if self.path.startswith("/api/v3/files/"):
            self._send(404, {"error": {"code": "NotFoundError", "message": "no"}})
        elif self.path.startswith("/api/v3/analyses/"):
            type(self).polls += 1
            status = "completed" if type(self).polls >= 2 else "queued"
            self._send(200, {"data": {"attributes": {"status": status, "stats": {"malicious": 5, "harmless": 55, "undetected": 15},
                                                      "results": {"AvX": {"category": "malicious", "result": "Trojan.X"}}}}})
        else:
            self._send(500, {})

    def do_POST(self):
        h = {k.lower(): v for k, v in self.headers.items()}
        body = self.rfile.read(int(h["content-length"]))
        type(self).seen.append({"method": "POST", "path": self.path, "headers": h, "body": body})
        self._send(200, {"data": {"type": "analysis", "id": "an-local-1"}})


@pytest.fixture
def vt_local():
    _VT.seen, _VT.polls = [], 0
    srv = HTTPServer(("127.0.0.1", 0), _VT)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/api/v3"
    srv.shutdown()


def test_subida_real_multipart_sin_el_nombre_original(vt_local, tmp_path):
    f = tmp_path / "factura_de_juan_perez.docx"
    contenido = bytes(range(256)) * 50
    f.write_bytes(contenido)
    status, payload = upload_multipart(vt_local + "/files", {"x-apikey": KEY, "accept": "application/json"}, f, 10)
    assert status == 200 and payload["data"]["id"] == "an-local-1"
    seen = _VT.seen[0]
    assert seen["path"] == "/api/v3/files" and seen["headers"]["x-apikey"] == KEY
    ctype = seen["headers"]["content-type"]
    assert ctype.startswith("multipart/form-data; boundary=")
    body = seen["body"]
    assert contenido in body and b'name="file"' in body
    assert b'filename="muestra.docx"' in body and b"juan" not in body and b"perez" not in body  # nombre anonimizado
    assert len(body) == int(seen["headers"]["content-length"])


def test_nombre_de_subida_anonimo():
    assert _safe_upload_name(Path("C:/x/Declaracion Renta.PDF")) == "muestra.pdf"
    assert _safe_upload_name(Path("raro.<script>")) == "muestra" and _safe_upload_name(Path("sin_extension")) == "muestra"


def test_transporte_get_real_y_solo_https_salvo_localhost(vt_local):
    status, payload = http_get_json(vt_local + "/files/" + SHA, {"x-apikey": KEY}, 10)
    assert status == 404 and payload["error"]["code"] == "NotFoundError"
    with pytest.raises(VtError):
        http_get_json("http://example.com/api", {}, 5)
    with pytest.raises(VtError) as e:
        http_get_json("http://127.0.0.1:9/nada", {}, 3)
    assert e.value.kind == "connection"


def test_flujo_completo_contra_un_virustotal_local(vt_local, tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(benign_pe())
    sha = hashlib.sha256(f.read_bytes()).hexdigest()
    cfg = replace(CFG, data_dir=tmp_path / "datos", vt_base_url=vt_local, vt_poll_seconds=0.0)
    client = VirusTotalClient(KEY, cfg, sleep=lambda s: None)
    r = client.check(sha, f, f.stat().st_size, yes)
    assert r.status == SUBIDO and r.malicious == 5 and r.flagged == (("AvX", "Trojan.X"),)
    paths = [(s["method"], s["path"].split("/api/v3")[1]) for s in _VT.seen]
    assert paths == [("GET", f"/files/{sha}"), ("POST", "/files"), ("GET", "/analyses/an-local-1"), ("GET", "/analyses/an-local-1")]
    assert all(s["headers"]["x-apikey"] == KEY for s in _VT.seen)
    assert decide_vt(r, cfg).verdict == "peligroso"  # 5 motores >= umbral de 4


# ----------------------------- clave, reporte y CLI --------------------------------


def test_clave_de_virustotal_del_entorno_o_del_env(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    cfg = Config(env_file=env)
    for n in ("VT_API_KEY", "VIRUSTOTAL_API_KEY"):
        monkeypatch.delenv(n, raising=False)
    assert get_vt_key(cfg) is None
    env.write_text('VT_API_KEY="  abc123  "\n')
    assert get_vt_key(cfg) == "abc123"  # se quitan comillas y espacios
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "alterna")
    assert get_vt_key(cfg) == "alterna"
    monkeypatch.setenv("VT_API_KEY", "principal")
    assert get_vt_key(cfg) == "principal"


def _report(result, **kw):
    import io

    from rich.console import Console

    out = io.StringIO()
    print_report(result, Console(file=out, width=200), **kw)
    return out.getvalue()


def test_el_reporte_muestra_el_filtro_3_y_la_cuota(tmp_path):
    result = _scan(tmp_path, {"x.exe": benign_pe()})
    engines = {"AvA": ("malicious", "Trojan.Gen"), "AvB": ("malicious", "Win32/Bad")}
    client = _client_for(result, tmp_path, status=vt_file(malicious=2, engines=engines))
    run_filter3(result, CFG, client=client)
    text = _report(result)
    assert "Filtro 3: VirusTotal" in text and "SOSPECHOSO" in text and "2 de 72" in text and "falso positivo" in text
    assert "AvA: Trojan.Gen" in text and "virustotal.com/gui/file/" in text and "hoy 1/500" in text


def test_el_reporte_dice_sin_confirmar_cuando_no_hay_resultado(tmp_path):
    result = _scan(tmp_path, {"x.exe": benign_pe()})
    run_filter3(result, CFG)
    text = " ".join(_report(result).split())
    assert "SIN CONFIRMAR" in text and "VT_API_KEY" in text


def test_cli_sin_vt_no_consulta_y_sin_terminal_no_sube(tmp_path, capsys, monkeypatch):
    (tmp_path / "x.exe").write_bytes(benign_pe())
    prohibido = FakeUploader()
    routes = lambda f: {"/files/": NOT_FOUND}  # noqa: E731

    def fake_factory(key, config, on_wait=None):
        return VirusTotalClient(key, replace(config, data_dir=tmp_path / "datos"), transport=lambda u, h, t: NOT_FOUND,
                                uploader=prohibido, sleep=lambda s: None)

    monkeypatch.setattr(scanner, "get_vt_key", lambda config: KEY)
    monkeypatch.setattr(scanner, "VirusTotalClient", fake_factory)
    assert main([str(tmp_path), "--sin-firmas", "--sin-ia", "--sin-vt"]) == 0
    assert "Filtro 3" not in capsys.readouterr().out
    assert main([str(tmp_path), "--sin-firmas", "--sin-ia"]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "SIN CONFIRMAR" in out and prohibido.calls == []  # pytest no es una terminal: no se sube nada


def test_cli_interactivo_pide_permiso_y_solo_sube_con_si(tmp_path, capsys, monkeypatch):
    import sys

    from rich.console import Console

    (tmp_path / "x.exe").write_bytes(benign_pe())
    up = FakeUploader()
    done = (200, {"data": {"attributes": {"status": "completed", "stats": {"malicious": 0, "harmless": 60, "undetected": 10}}}})

    def fake_factory(key, config, on_wait=None):
        return VirusTotalClient(key, replace(config, data_dir=tmp_path / "datos"),
                                transport=lambda u, h, t: done if "/analyses/" in u else NOT_FOUND, uploader=up, sleep=lambda s: None)

    monkeypatch.setattr(scanner, "get_vt_key", lambda config: KEY)
    monkeypatch.setattr(scanner, "VirusTotalClient", fake_factory)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    answers = iter(["no", "s"])
    prompts = []
    monkeypatch.setattr(Console, "input", lambda self, prompt="": prompts.append(prompt) or next(answers))
    main([str(tmp_path), "--sin-firmas", "--sin-ia"])
    assert up.calls == [] and "SIN CONFIRMAR" in " ".join(capsys.readouterr().out.split())
    main([str(tmp_path), "--sin-firmas", "--sin-ia", "--refrescar-vt"])
    out = " ".join(capsys.readouterr().out.split())
    assert len(up.calls) == 1 and "LIMPIO" in out and "subido con tu permiso" in out
    assert len(prompts) == 2 and "[s/N]" in prompts[0]


# ----------------------------- API real (opcional, gasta 2 consultas) ----------------


def _real_client_or_skip(tmp_path):
    key = get_vt_key(Config())
    if not key:
        pytest.skip("no hay VT_API_KEY: prueba real omitida")
    cfg = replace(Config(), data_dir=tmp_path / "datos", vt_refresh=True)
    return VirusTotalClient(key, cfg), cfg


@pytest.mark.real_vt
def test_real_eicar_es_conocido_por_virustotal(tmp_path):
    client, cfg = _real_client_or_skip(tmp_path)
    r = client.check(EICAR_SHA256, None, 68)
    assert r.status == ENCONTRADO, r.error
    assert r.malicious >= 30 and r.engines >= 50 and r.flagged
    assert decide_vt(r, cfg).verdict == "peligroso"


@pytest.mark.real_vt
def test_real_un_hash_desconocido_no_sube_nada_sin_permiso(tmp_path):
    client, cfg = _real_client_or_skip(tmp_path)
    desconocido = hashlib.sha256(b"pepe-av-hash-que-no-existe-" + bytes(str(datetime.now()), "ascii")).hexdigest()
    asked = []
    r = client.check(desconocido, tmp_path / "x.bin", 10, lambda n, s: asked.append(n) or False)
    assert r.status == SIN_PERMISO, r.error
    assert asked == ["x.bin"] and client.quota.spent_this_run == 1
