"""Construye la carpeta «Pepe AV» con los .exe (ventana y consola).

    .\\.venv\\Scripts\\python.exe packaging\\build.py            # deja el resultado en packaging\\dist\\Pepe AV
    .\\.venv\\Scripts\\python.exe packaging\\build.py --destino "C:\\ruta"   # además la copia (reemplazando lo anterior)

La carpeta resultante lleva una copia de las reglas y de la lista de hashes, y un `pepeav_home.txt` que apunta a la
carpeta de este proyecto: así el .exe usa las mismas claves (.env), cuota de VirusTotal, informes y cuarentena que la
versión de consola. No se copia ninguna clave.
"""

import argparse
import shutil
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
NAME = "Pepe AV"


def build() -> Path:
    from PyInstaller import __main__ as pyi

    work, dist = HERE / "build", HERE / "dist"
    pyi.run(["--noconfirm", "--clean", "--workpath", str(work), "--distpath", str(dist), str(HERE / "pepeav.spec")])
    out = dist / NAME
    if not (out / f"{NAME}.exe").exists():
        raise SystemExit("PyInstaller no generó el .exe")
    # Copia de respaldo de las reglas y la lista de hashes (sin claves), junto al .exe.
    shutil.copytree(PROJECT / "rules", out / "rules", dirs_exist_ok=True)
    (out / "data").mkdir(exist_ok=True)
    shutil.copy2(PROJECT / "data" / "malware_hashes.txt", out / "data" / "malware_hashes.txt")
    (out / "pepeav_home.txt").write_text(str(PROJECT), encoding="utf-8")
    (out / "LEEME.txt").write_text(
        "Pepe AV\n=======\n"
        "Doble clic en «Pepe AV.exe» para abrir la ventana; arrastra archivos o carpetas para analizarlos.\n"
        "«pepeav-consola.exe» es la versión de consola (ábrela desde PowerShell con --ayuda... o -h).\n\n"
        f"Las claves (.env), los informes y la cuarentena viven en la carpeta del proyecto:\n  {PROJECT}\n"
        "Si esa carpeta se mueve o se borra, el programa sigue funcionando con las reglas de esta carpeta.\n",
        encoding="utf-8")
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--destino", type=Path, default=None, help="copiar el resultado a esta carpeta")
    args = parser.parse_args()
    out = build()
    print(f"Construido: {out}")
    if args.destino:
        dest = args.destino / NAME
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(out, dest)
        print(f"Copiado a: {dest}")


if __name__ == "__main__":
    sys.exit(main())
