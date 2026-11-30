"""Comprobación rápida de conexión, para no esperar minutos a que se agoten los tiempos sin internet."""

import socket
import urllib.request


def has_connection(host: str, port: int = 443, timeout: float = 3.0) -> bool:
    """¿Se puede abrir una conexión a `host:port`? Si hay un proxy configurado no se puede comprobar así
    (el tráfico sale por el proxy): se asume que sí y que el propio intento de consulta fallará si no."""
    if urllib.request.getproxies():
        return True
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False
