"""Punto de entrada del .exe con ventana («Pepe AV.exe»)."""

import multiprocessing
import sys

if __name__ == "__main__":  # imprescindible en Windows: los procesos de análisis reabren este mismo .exe
    multiprocessing.freeze_support()
    from pepeav.gui import main

    main(sys.argv[1:])
