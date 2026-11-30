"""Punto de entrada del .exe de consola («pepeav-consola.exe»)."""

import multiprocessing
import sys

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from pepeav.__main__ import main

    sys.exit(main())
