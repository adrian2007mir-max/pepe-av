"""Configuración central. Nada aquí escribe en disco ni toca los archivos analizados."""

import sys
from dataclasses import dataclass
from pathlib import Path


def _resolve_base_dir() -> Path:
    """Carpeta donde viven rules/, data/, reports/, quarantine/ y el .env.

    Con el código normal es la carpeta del proyecto. Empaquetado como .exe, `pepeav_home.txt` (junto al .exe) apunta
    a la carpeta del proyecto: así el .exe comparte claves, reglas, caché, cuota de VirusTotal e informes con la
    versión de consola. Si esa carpeta ya no existe, usa la del propio .exe (que lleva una copia de las reglas)."""
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        try:
            home = Path((exe_dir / "pepeav_home.txt").read_text(encoding="utf-8").strip())
            if (home / "rules").is_dir():
                return home
        except OSError:
            pass
        return exe_dir
    return Path(__file__).resolve().parent.parent


BASE_DIR = _resolve_base_dir()


@dataclass(frozen=True)
class Config:
    # Carpetas propias del programa: lo único donde se permite escribir (fases posteriores).
    data_dir: Path = BASE_DIR / "data"
    reports_dir: Path = BASE_DIR / "reports"
    quarantine_dir: Path = BASE_DIR / "quarantine"

    # Firmas locales (se leen, nunca se descargan solas).
    rules_dir: Path = BASE_DIR / "rules"  # reglas YARA (*.yar, *.yara), también en subcarpetas
    hashes_file: Path = BASE_DIR / "data" / "malware_hashes.txt"  # lista de hashes de malware conocido
    yara_timeout_seconds: int = 30  # tope por archivo analizado con YARA
    verify_signatures: bool = True  # validar la firma digital de los ejecutables (usa PowerShell, solo Windows)

    # Filtro 2: IA. La clave va en una variable de entorno (GEMINI_API_KEY, por defecto) o en un .env local.
    use_ai: bool = True  # consultar a la IA los archivos indeterminados (si hay clave)
    ai_provider: str = "gemini"  # gemini | openai (cualquier API compatible: Groq, OpenRouter...) | anthropic
    ai_model: str | None = None  # por defecto, uno razonable según el proveedor (ver ai_providers.py)
    ai_base_url: str = "https://api.openai.com/v1"  # solo para ai_provider="openai" (p. ej. https://api.groq.com/openai/v1)
    ai_key_env: str | None = None  # nombre de la variable con la clave (por defecto, según el proveedor)
    ai_effort: str = "medium"  # solo Claude: low | medium | high
    ai_confidence_threshold: float = 0.85  # confianza mínima para que la IA decida sola
    ai_max_files: int = 30  # tope de consultas a la IA por corrida (se priorizan los de mayor puntaje)
    ai_timeout_seconds: float = 60.0
    ai_max_report_chars: int = 20000  # tope del informe técnico que se manda
    ai_cache: bool = True  # no repetir una consulta idéntica (se guarda en data/cache/ai/)
    env_file: Path = BASE_DIR / ".env"

    # Filtro 3: VirusTotal (juez final). La clave va en VT_API_KEY (entorno o .env).
    use_vt: bool = True  # consultar VirusTotal los archivos que los filtros 1 y 2 no resolvieron (si hay clave)
    vt_base_url: str = "https://www.virustotal.com/api/v3"
    vt_per_minute: int = 4  # límite de la API gratuita
    vt_daily_limit: int = 500  # límite diario de la API gratuita (revisa la cuota de tu propia clave)
    vt_monthly_limit: int = 15500  # tope mensual (cifra no oficial: 500 x 31)
    vt_max_files: int = 10  # tope de archivos que van a VirusTotal por corrida (se priorizan los de mayor puntaje)
    vt_cache_days: int = 7  # no se vuelve a consultar el mismo hash antes de estos días
    vt_negative_cache_hours: int = 24  # ...ni uno que VirusTotal no conocía, antes de estas horas
    vt_malicious_threshold: int = 4  # motores "malicious" desde los que el veredicto es peligroso
    vt_min_engines: int = 10  # con menos motores que respondieron, el resultado no es concluyente
    vt_upload_max_bytes: int = 650 * 1024 * 1024  # tope de VirusTotal para subir archivos
    vt_direct_upload_max_bytes: int = 32 * 1024 * 1024  # hasta aquí se sube directo; más, con upload_url
    vt_poll_seconds: float = 20.0  # cada cuánto se revisa un análisis recién subido
    vt_analysis_timeout_seconds: float = 600.0  # cuánto se espera a que termine
    vt_timeout_seconds: float = 60.0  # tiempo máximo por petición
    vt_refresh: bool = False  # ignorar la caché y volver a consultar

    # Rendimiento y comportamiento con muchos archivos.
    workers: int = 0  # procesos de análisis en paralelo (0 = automático, 1 = sin paralelismo)
    parallel_min_files: int = 24  # con menos archivos no vale la pena arrancar procesos

    # Reporte.
    html_detail_clean_limit: int = 100  # con más limpios que esto, el HTML solo detalla lo que NO salió limpio
    html_report: bool = True  # guardar un informe HTML en reports/ al terminar

    # Límites de recorrido.
    max_files: int = 5000  # tope de archivos por corrida al escanear una carpeta

    # Lectura.
    hash_chunk_size: int = 1024 * 1024  # 1 MiB por lectura al calcular hashes
    header_size: int = 4096  # bytes iniciales usados para reconocer el tipo real

    # Límites del análisis de ejecutables (protegen tiempo y memoria con archivos enormes).
    max_scan_bytes: int = 32 * 1024 * 1024  # máximo de bytes que se revisan en busca de strings
    max_entropy_bytes: int = 8 * 1024 * 1024  # máximo de bytes por sección para calcular entropía
    max_content_bytes: int = 64 * 1024 * 1024  # archivos mayores: solo hashes y tipo (PE: análisis por ruta)
    max_script_bytes: int = 5 * 1024 * 1024  # de un script solo se analiza este tramo inicial

    # Límites contra bombas de descompresión (todo se descomprime en memoria, con tope).
    max_archive_depth: int = 3  # comprimidos dentro de comprimidos
    max_archive_entries: int = 1000  # archivos inspeccionados por comprimido
    max_member_bytes: int = 32 * 1024 * 1024  # tamaño máximo de un archivo dentro de un comprimido
    max_archive_total_bytes: int = 128 * 1024 * 1024  # total descomprimido por análisis (incluye anidados)
    max_compression_ratio: int = 100  # razón de compresión sospechosa...
    ratio_min_member_bytes: int = 10 * 1024 * 1024  # ...solo si el miembro descomprimido pesa más que esto
    max_member_findings: int = 50  # hallazgos de miembros que se propagan al comprimido

    max_strings_per_category: int = 10  # indicadores guardados por categoría (para el reporte y la IA)
    max_string_length: int = 200  # cada indicador se trunca a este largo
