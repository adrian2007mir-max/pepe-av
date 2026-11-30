"""Configuración común de las pruebas.

* La validación de firmas usa PowerShell (~1 s por llamada): por defecto se reemplaza por una versión
  falsa que responde "no verificada". `@pytest.mark.real_signature` usa PowerShell de verdad.
* La IA nunca se consulta de verdad por accidente: por defecto no hay clave de API (ni del entorno ni de
  un .env del proyecto). Las pruebas con IA inyectan un cliente falso. `@pytest.mark.real_ai` usa la API
  real y se omite si no hay clave.
"""

import pytest

from dataclasses import replace

import pepeav.report_html as report_html
import pepeav.scanner as scanner
from pepeav.local.signature import NO_VERIFICADA, SignatureInfo

_REAL_WRITE_HTML = report_html.write_html

def pytest_configure(config):
    config.addinivalue_line("markers", "real_signature: usa PowerShell y las firmas reales de Windows")
    config.addinivalue_line("markers", "real_vt: consulta la API real de VirusTotal (necesita VT_API_KEY; gasta cuota)")
    config.addinivalue_line("markers", "real_ai: llama a la API real de Claude (necesita ANTHROPIC_API_KEY; cuesta dinero)")


@pytest.fixture(autouse=True)
def _sin_efectos_externos(request, monkeypatch, tmp_path_factory):
    # Los informes HTML que escribe la CLI durante las pruebas van a una carpeta temporal, no a reports/.
    sandbox = tmp_path_factory.mktemp("informes")
    monkeypatch.setattr(report_html, "write_html",
                        lambda result, config, now=None: _REAL_WRITE_HTML(result, replace(config, reports_dir=sandbox), now))
    if not request.node.get_closest_marker("real_signature"):
        monkeypatch.setattr(
            scanner, "verify_signatures", lambda paths, timeout=180: {p: SignatureInfo(NO_VERIFICADA) for p in paths}
        )
    if not request.node.get_closest_marker("real_vt"):
        monkeypatch.setattr(scanner, "get_vt_key", lambda config: None)  # nunca se gasta cuota de VirusTotal por accidente
    if request.node.get_closest_marker("real_ai"):
        return
    for name in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "ANTHROPIC_API_KEY", "AI_API_KEY", "OPENAI_API_KEY",
                 "GROQ_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(scanner, "get_api_key", lambda config: None)
