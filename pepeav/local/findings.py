"""Hallazgo: unidad común que producen todos los analizadores locales.

El puntaje y la decisión del filtro 1 (fase 5) se calcularán a partir de estas listas.
"""

from dataclasses import dataclass

# Severidades, de menor a mayor.
INFO, BAJO, MEDIO, ALTO = "info", "bajo", "medio", "alto"
SEVERITY_ORDER = {ALTO: 0, MEDIO: 1, BAJO: 2, INFO: 3}


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str  # identificador estable, p. ej. "disfrazado", "pe_seccion_wx"
    message: str  # explicación en español
