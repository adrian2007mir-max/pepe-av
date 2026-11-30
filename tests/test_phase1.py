"""Pruebas de la fase 1. Todas las muestras son bytes inofensivos fabricados en memoria/tmp."""

import hashlib
import os

import pytest

from pepeav.config import Config
from pepeav.local.filetype import (
    COHERENTE,
    DISCREPANCIA,
    DISFRAZADO,
    NO_VERIFICABLE,
    SIN_EXTENSION,
    VACIO,
    check_file_type,
)
from pepeav.local.hashing import compute_hashes
from pepeav.scanner import scan_path


def fake_pe(dll: bool = False) -> bytes:
    """Cabecera PE mínima fabricada: no es ejecutable, solo tiene la forma."""
    data = bytearray(256)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\x00\x00"
    data[0x80 + 22 : 0x80 + 24] = (0x2000 if dll else 0x0002).to_bytes(2, "little")
    return bytes(data)


PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
PDF = b"%PDF-1.7\n%fake\n"
ZIP = b"PK\x03\x04" + b"\x00" * 26


# --- hashing ---------------------------------------------------------------


def test_hashes_conocidos(tmp_path):
    f = tmp_path / "abc.txt"
    f.write_bytes(b"abc")
    h = compute_hashes(f)
    assert h.sha256 == hashlib.sha256(b"abc").hexdigest()
    assert h.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert h.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert h.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"


def test_hashes_archivo_mayor_que_el_bloque(tmp_path):
    f = tmp_path / "grande.bin"
    data = os.urandom(5000)
    f.write_bytes(data)
    assert compute_hashes(f, chunk_size=1000).sha256 == hashlib.sha256(data).hexdigest()


# --- tipo real vs extensión -------------------------------------------------


@pytest.mark.parametrize(
    "name,head",
    [
        ("foto.png", PNG),
        ("doc.pdf", PDF),
        ("informe.docx", ZIP),
        ("programa.exe", fake_pe()),
        ("lib.dll", fake_pe(dll=True)),
        ("notas.txt", b"hola mundo\n"),
        ("script.ps1", b"Write-Host 'hola'\r\n"),
        ("texto.txt", "acentuación y ñ".encode()),
    ],
)
def test_coherentes(name, head):
    assert check_file_type(name, head).status == COHERENTE


@pytest.mark.parametrize("name", ["foto.jpg", "nota.txt", "doc.pdf", "archivo.zip"])
def test_ejecutable_disfrazado(name):
    r = check_file_type(name, fake_pe())
    assert r.kind == "pe"
    assert r.status == DISFRAZADO
    assert r.severity == "alto"


def test_extension_en_mayusculas_y_doble():
    assert check_file_type("FOTO.JPG", fake_pe()).status == DISFRAZADO
    assert check_file_type("factura.pdf.exe", fake_pe()).status == COHERENTE  # la doble ext. es de fase 2+


def test_ejecutable_sin_extension():
    r = check_file_type("instalador", fake_pe())
    assert r.status == SIN_EXTENSION and r.severity == "medio"


def test_jpg_que_es_png_es_discrepancia_baja():
    r = check_file_type("foto.jpg", PNG)
    assert r.status == DISCREPANCIA and r.severity == "bajo"


def test_texto_con_extension_binaria():
    r = check_file_type("foto.jpg", b"<html>no soy una imagen</html>")
    assert r.status == DISCREPANCIA and r.severity == "medio"


def test_vacio_y_desconocido():
    assert check_file_type("a.bin", b"").status == VACIO
    assert check_file_type("a.dat", bytes(range(256))).status == NO_VERIFICABLE


def test_mz_sin_pe_no_es_ejecutable():
    # "MZ" suelto al inicio de un archivo corto no basta para decir que es un ejecutable.
    assert check_file_type("nota.txt", b"MZ hola").kind == "text"


def test_dll_detectada():
    assert "DLL" in check_file_type("x.dll", fake_pe(dll=True)).description


# --- escáner ----------------------------------------------------------------


def test_escanea_carpeta_recursiva(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_bytes(b"hola")
    (tmp_path / "sub" / "foto.jpg").write_bytes(fake_pe())
    result = scan_path(tmp_path)
    by_name = {f.path.name: f for f in result.files}
    assert set(by_name) == {"a.txt", "foto.jpg"}
    assert by_name["foto.jpg"].filetype.status == DISFRAZADO
    assert by_name["a.txt"].hashes.sha256 == hashlib.sha256(b"hola").hexdigest()
    assert not result.truncated


def test_escanea_un_solo_archivo(tmp_path):
    f = tmp_path / "x.png"
    f.write_bytes(PNG)
    result = scan_path(f)
    assert len(result.files) == 1 and result.files[0].filetype.status == COHERENTE


def test_ruta_inexistente(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan_path(tmp_path / "no_existe")


def test_tope_de_archivos(tmp_path):
    for i in range(5):
        (tmp_path / f"{i}.txt").write_bytes(b"x")
    result = scan_path(tmp_path, Config(max_files=3))
    assert len(result.files) == 3 and result.truncated


def test_carpeta_vacia(tmp_path):
    result = scan_path(tmp_path)
    assert result.files == [] and not result.truncated


def test_archivo_ilegible_no_rompe_el_recorrido(tmp_path, monkeypatch):
    (tmp_path / "bien.txt").write_bytes(b"ok")
    (tmp_path / "mal.txt").write_bytes(b"no")
    import pepeav.scanner as scanner

    real = scanner._read_bytes

    def flaky(path):
        if path.name == "mal.txt":
            raise PermissionError(13, "Acceso denegado")
        return real(path)

    monkeypatch.setattr(scanner, "_read_bytes", flaky)
    result = scan_path(tmp_path)
    by_name = {f.path.name: f for f in result.files}
    assert by_name["mal.txt"].error == "Acceso denegado"
    assert by_name["bien.txt"].error is None


def test_no_sigue_enlaces_simbolicos(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "a.txt").write_bytes(b"a")
    link = tmp_path / "enlace"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Windows sin permiso para crear enlaces simbólicos")
    result = scan_path(tmp_path)
    assert [f.path.name for f in result.files] == ["a.txt"]
    assert link in result.skipped_links
