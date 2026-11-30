# -*- mode: python ; coding: utf-8 -*-
# Receta de PyInstaller: dos .exe (ventana y consola) que comparten una sola carpeta "Pepe AV".
# Se usa con packaging/build.py (no hace falta llamarla a mano).
import os

from PyInstaller.utils.hooks import collect_all, collect_submodules

HERE = os.path.dirname(os.path.abspath(SPECPATH + os.sep + "x"))
PROJECT = os.path.dirname(HERE)

datas, binaries, hidden = [], [], []
for pkg in ("tkinterdnd2", "oletools", "yara_x"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hidden += h
hidden += collect_submodules("rich")  # rich carga sus tablas de Unicode por nombre

# Cosas que el programa no necesita empaquetadas (el proveedor de IA «anthropic» es opcional).
EXCLUDES = ["anthropic", "httpx2", "pytest", "PIL", "numpy", "matplotlib", "IPython", "setuptools", "pip"]


def analysis(script):
    return Analysis([os.path.join(HERE, script)], pathex=[PROJECT], binaries=binaries, datas=datas,
                    hiddenimports=hidden, excludes=EXCLUDES, noarchive=False)


a_gui, a_cli = analysis("entry_gui.py"), analysis("entry_cli.py")
pyz_gui, pyz_cli = PYZ(a_gui.pure), PYZ(a_cli.pure)

exe_gui = EXE(pyz_gui, a_gui.scripts, [], exclude_binaries=True, name="Pepe AV", console=False, upx=False)
exe_cli = EXE(pyz_cli, a_cli.scripts, [], exclude_binaries=True, name="pepeav-consola", console=True, upx=False)

coll = COLLECT(exe_gui, a_gui.binaries, a_gui.datas, exe_cli, a_cli.binaries, a_cli.datas,
               strip=False, upx=False, name="Pepe AV")
