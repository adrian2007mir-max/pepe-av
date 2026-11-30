"""Lanzador de la ventana de Pepe AV (se abre con doble clic o desde el menú de clic derecho, sin consola)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":  # imprescindible: los procesos de análisis reimportan este archivo
    import multiprocessing

    multiprocessing.freeze_support()
    from pepeav.gui import main

    main(sys.argv[1:])
