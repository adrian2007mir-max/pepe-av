"""Pruebas de la fase 4: reglas YARA (yara-x) y lista local de hashes.

El archivo EICAR y las cadenas de herramientas de ataque solo se arman EN MEMORIA y partidas en
trozos: así este código fuente no dispara al antivirus ni se escribe nada peligroso a disco.
"""

import hashlib
import io
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
import yara_x

from pe_builder import benign_pe
from pepeav.__main__ import main
from pepeav.config import Config
from pepeav.local import known_hashes, yara_scan
from pepeav.local.content import analyze_content
from pepeav.local.hashing import hash_bytes
from pepeav.local.known_hashes import load_known_hashes, parse_hash_list
from pepeav.scanner import scan_path

EICAR = b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
TOY_RULE = """
rule Juguete_Pepe
{
    meta:
        severity = "bajo"
        description = "Regla de juguete para las pruebas"
    strings:
        $a = "HOLA-PEPE"
    condition:
        $a
}
"""
TOY_FAMILY = """
rule Familia_Juguete
{
    meta:
        family = "FamiliaDePrueba"
    strings:
        $a = "TROYANO-DE-JUGUETE"
    condition:
        $a
}
"""


@pytest.fixture
def cfg(tmp_path) -> Config:
    """Configuración aislada: reglas y lista de hashes de juguete en una carpeta temporal."""
    rules = tmp_path / "reglas"
    rules.mkdir()
    (rules / "juguete.yar").write_text(TOY_RULE + TOY_FAMILY, encoding="utf-8")
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("# vacía\n", encoding="utf-8")
    return Config(rules_dir=rules, hashes_file=hashes)


def codes(res) -> set[str]:
    return {f.code for f in res.findings}


def run(name: str, data: bytes, config: Config):
    return analyze_content(name, data, config)


# ============================ YARA ============================================


def test_regla_de_juguete_con_severidad_de_los_metadatos(cfg):
    r = run("a.txt", b"hola HOLA-PEPE adios", cfg)
    f = [x for x in r.findings if x.code == "yara_regla"]
    assert len(f) == 1 and f[0].severity == "bajo" and "Juguete_Pepe" in f[0].message
    assert r.yara[0].rule == "Juguete_Pepe" and r.yara[0].matched_patterns == ("$a",)


def test_regla_con_family_es_conocido_y_alto_por_defecto(cfg):
    r = run("a.txt", b"x TROYANO-DE-JUGUETE x", cfg)
    f = [x for x in r.findings if x.code == "yara_familia"]
    assert len(f) == 1 and f[0].severity == "alto" and "FamiliaDePrueba" in f[0].message


def test_sin_coincidencias_no_hay_hallazgos(cfg):
    assert run("a.txt", b"texto normal", cfg).findings == []


def test_los_hallazgos_nunca_traen_el_contenido_que_coincidio(cfg):
    r = run("a.txt", b"HOLA-PEPE", cfg)
    assert all("HOLA-PEPE" not in f.message for f in r.findings)


def test_regla_con_severidad_invalida_usa_el_valor_por_defecto(tmp_path):
    rules = tmp_path / "r"
    rules.mkdir()
    (rules / "x.yar").write_text('rule R { meta: severity = "gravisimo" strings: $a = "ZZZ" condition: $a }')
    r = run("a.txt", b"ZZZ", Config(rules_dir=rules, hashes_file=tmp_path / "no.txt"))
    assert [f.severity for f in r.findings] == ["medio"]


def test_un_archivo_de_reglas_roto_no_tumba_a_los_demas(cfg):
    (cfg.rules_dir / "roto.yar").write_text("rule x { esto no es yara }")
    rs = yara_scan.load_ruleset(cfg)
    assert rs.files_loaded == 1 and len(rs.errors) == 1 and "roto.yar" in rs.errors[0]
    assert "yara_regla" in codes(run("a.txt", b"HOLA-PEPE", cfg))


def test_reglas_en_subcarpetas_y_extension_yara(cfg):
    sub = cfg.rules_dir / "community"
    sub.mkdir()
    (sub / "otra.yara").write_text('rule Otra { strings: $a = "OTRA-COSA" condition: $a }')
    yara_scan.clear_cache()
    assert "yara_regla" in codes(run("a.txt", b"OTRA-COSA", cfg))
    assert yara_scan.load_ruleset(cfg).files_loaded == 2


def test_carpeta_de_reglas_inexistente_o_vacia(tmp_path):
    for d in (tmp_path / "no_existe", tmp_path):
        rs = yara_scan.load_ruleset(Config(rules_dir=d, hashes_file=tmp_path / "h"))
        assert rs.rules is None and rs.files_loaded == 0 and rs.errors == []
        assert run("a.txt", b"x", Config(rules_dir=d, hashes_file=tmp_path / "h")).findings == []


def test_las_reglas_se_recargan_cuando_cambian(cfg):
    assert run("a.txt", b"NUEVO-PATRON", cfg).findings == []
    (cfg.rules_dir / "nueva.yar").write_text('rule Nueva { strings: $a = "NUEVO-PATRON" condition: $a }')
    yara_scan.clear_cache()
    assert "yara_regla" in codes(run("a.txt", b"NUEVO-PATRON", cfg))


def test_timeout_de_yara_se_reporta_sin_romper(cfg, monkeypatch):
    class Lento:
        def scan(self, data):
            raise yara_x.TimeoutError()

    monkeypatch.setattr(yara_scan, "_scanner", lambda rs, c: Lento())
    assert "yara_timeout" in codes(run("a.txt", b"HOLA-PEPE", cfg))


# ============================ EICAR con las reglas del proyecto ===============


def test_eicar_lo_reconoce_la_regla_incluida_y_la_lista_de_hashes():
    r = run("eicar.com", EICAR, Config())
    assert {"yara_familia", "hash_conocido"} <= codes(r)
    assert r.known_hash.label == "EICAR-Test-File" and r.known_hash.algorithm == "sha256"
    assert any(m.family == "EICAR-Test-File" for m in r.yara)
    assert all(f.severity == "alto" for f in r.findings if f.code in ("yara_familia", "hash_conocido"))


def test_eicar_con_texto_extra_al_final_tambien_(tmp_path):
    # El estándar permite espacios/saltos de línea al final; la regla pide "filesize < 1KB".
    assert "yara_familia" in codes(run("e.com", EICAR + b"\r\n", Config()))


def test_eicar_dentro_de_un_zip_se_detecta_con_la_ruta_del_miembro():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("carpeta/prueba.txt", EICAR)
    r = run("a.zip", buf.getvalue(), Config())
    assert any(f.code == "hash_conocido" and "[carpeta/prueba.txt]" in f.message for f in r.findings)
    assert any(f.code == "yara_familia" and "[carpeta/prueba.txt]" in f.message for f in r.findings)


def test_las_reglas_incluidas_ven_herramientas_de_ataque_y_no_a_los_archivos_normales():
    mimikatz = b"MZ..." + b"sekurlsa::" + b"logonpasswords" + b" ... gentil" + b"kiwi"
    assert any(m.family == "Mimikatz" for m in run("a.bin", mimikatz, Config()).yara)
    shell = b"<?php " + b"eval(base64_" + b"decode($_POST['x']));"
    assert any(m.rule == "Php_Webshell_Eval_Decode" for m in run("a.php", shell, Config()).yara)
    nota = b"Your files have been encrypted. Pay in Bitcoin to decrypt them."
    assert any(m.rule == "Ransom_Note_Generic" for m in run("LEEME.txt", nota, Config()).yara)
    assert run("ok.txt", b"hola mundo", Config()).yara == []
    assert run("ok.exe", benign_pe(), Config()).yara == []


# ============================ lista de hashes =================================

SHA = hashlib.sha256(b"muestra").hexdigest()
MD5 = hashlib.md5(b"muestra").hexdigest()
SHA1 = hashlib.sha1(b"muestra").hexdigest()


def test_formato_de_la_lista_comentarios_etiquetas_y_los_tres_algoritmos():
    known = parse_hash_list(f"# comentario\n\n{SHA}  Familia-A\n{MD5.upper()}\tFamilia B 2024\n{SHA1}\nbasura sin hash\n")
    assert len(known) == 3 and known.lines_ignored == 1
    assert known.entries[SHA] == "Familia-A"
    assert known.entries[MD5] == "Familia B 2024"  # los hashes se guardan en minúsculas
    assert known.entries[SHA1] == ""


def test_fila_csv_con_varios_hashes_los_registra_todos():
    known = parse_hash_list(f'"2026-01-01 10:00:00","{SHA}","{MD5}","{SHA1}","TrojanX","exe"\n')
    assert {SHA, MD5, SHA1} <= set(known.entries)
    assert all("TrojanX" in label for label in known.entries.values())


def test_busqueda_por_cualquier_algoritmo_con_prioridad_sha256():
    h = hash_bytes(b"muestra")
    assert parse_hash_list(f"{MD5} solo-md5").lookup(h).algorithm == "md5"
    assert parse_hash_list(f"{SHA1} solo-sha1").lookup(h).algorithm == "sha1"
    both = parse_hash_list(f"{MD5} viejo\n{SHA} nuevo").lookup(h)
    assert both.algorithm == "sha256" and both.label == "nuevo"
    assert parse_hash_list(f"{SHA} x").lookup(hash_bytes(b"otra cosa")) is None


def test_hashes_con_longitud_o_caracteres_invalidos_se_ignoran():
    known = parse_hash_list("abc123\n" + "z" * 64 + "\n" + "a" * 63 + "\n")
    assert len(known) == 0 and known.lines_ignored == 3


def test_archivo_de_hashes_inexistente_es_lista_vacia(tmp_path):
    assert len(load_known_hashes(Config(hashes_file=tmp_path / "no.txt"))) == 0


def test_lista_se_recarga_al_cambiar_el_archivo(cfg):
    assert len(load_known_hashes(cfg)) == 0
    cfg.hashes_file.write_text(f"{SHA} Nueva-Entrada\n", encoding="utf-8")
    assert load_known_hashes(cfg).entries[SHA] == "Nueva-Entrada"


def test_hash_conocido_en_archivo_suelto_y_en_miembro_de_zip(cfg):
    cfg.hashes_file.write_text(f"{SHA} Muestra-Mala\n", encoding="utf-8")
    r = run("a.txt", b"muestra", cfg)
    assert [f.code for f in r.findings] == ["hash_conocido"] and "Muestra-Mala" in r.findings[0].message
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("dentro.txt", b"muestra")
    z = run("a.zip", buf.getvalue(), cfg)
    assert any(f.code == "hash_conocido" and f.message.startswith("[dentro.txt]") for f in z.findings)
    assert z.archive.members[0].hashes.sha256 == SHA


# ============================ escáner y CLI ===================================


def test_el_escaner_usa_las_firmas_y_las_reporta(cfg, tmp_path):
    cfg.hashes_file.write_text(f"{SHA} Muestra-Mala\n", encoding="utf-8")
    carpeta = tmp_path / "muestras"
    carpeta.mkdir()
    (carpeta / "mala.bin").write_bytes(b"muestra")
    (carpeta / "yara.txt").write_bytes(b"HOLA-PEPE")
    (carpeta / "normal.txt").write_bytes(b"nada")
    result = scan_path(carpeta, cfg)
    by = {f.path.name: f for f in result.files}
    assert by["mala.bin"].known_hash.label == "Muestra-Mala"
    assert by["yara.txt"].yara[0].rule == "Juguete_Pepe"
    assert by["normal.txt"].findings == []
    assert result.ruleset.files_loaded == 1 and len(result.known_hashes) == 1


def test_archivo_grande_tambien_pasa_por_firmas_usando_la_ruta(cfg, tmp_path):
    cfg.hashes_file.write_text(f"{hashlib.sha256(b'HOLA-PEPE' + bytes(500)).hexdigest()} Grande-Malo\n", encoding="utf-8")
    p = tmp_path / "grande.bin"
    p.write_bytes(b"HOLA-PEPE" + bytes(500))
    f = scan_path(p, replace(cfg, max_content_bytes=100)).files[0]
    assert {"hash_conocido", "yara_regla", "contenido_no_analizado"} <= {x.code for x in f.findings}


def test_cli_acepta_reglas_y_hashes_propios(cfg, tmp_path, capsys):
    muestra = tmp_path / "m.txt"
    muestra.write_bytes(b"HOLA-PEPE")
    assert main([str(muestra), "--reglas", str(cfg.rules_dir), "--hashes", str(cfg.hashes_file), "--detalle"]) == 0
    out = capsys.readouterr().out
    assert "Juguete_Pepe" in out and "1 archivo(s) de reglas YARA" in out


def test_cli_avisa_de_reglas_rotas_y_de_que_no_hay_firmas(cfg, tmp_path, capsys):
    (cfg.rules_dir / "roto.yar").write_text("rule x { mal }")
    muestra = tmp_path / "m.txt"
    muestra.write_bytes(b"hola")
    main([str(muestra), "--reglas", str(cfg.rules_dir), "--hashes", str(cfg.hashes_file)])
    assert "omitida por error" in capsys.readouterr().out
    vacia = tmp_path / "vacia"
    vacia.mkdir()
    main([str(muestra), "--reglas", str(vacia), "--hashes", str(tmp_path / "no.txt")])
    assert "No hay firmas cargadas" in capsys.readouterr().out
