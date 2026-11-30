"""Reglas YARA con yara-x. Las reglas se leen de `rules/` (y subcarpetas); no se descargan solas.

Convención de metadatos en cada regla (todos opcionales):
    severity    = "bajo" | "medio" | "alto"   (por defecto: alto si tiene `family`, si no medio)
    family      = "NombreDeLaFamilia"         (marca la regla como malware CONOCIDO)
    description = "texto corto en español"

Una regla con `family` genera el hallazgo `yara_familia` (conocido peligroso, filtro 1);
las demás generan `yara_regla` (indicio). Un archivo de reglas roto no tumba al resto: se omite
y el error queda en `RuleSet.errors`. Nunca se guarda el contenido que coincidió (no confiable).
"""

import time
from dataclasses import dataclass, field
from pathlib import Path

import yara_x

from pepeav.config import Config
from pepeav.local.findings import ALTO, BAJO, MEDIO, Finding

_SEVERITIES = {"info", "bajo", "medio", "alto"}
_RECHECK_SECONDS = 2.0  # cada cuánto se revisa si cambiaron los archivos de reglas


@dataclass
class RuleSet:
    rules: "yara_x.Rules | None" = None
    files_loaded: int = 0
    errors: list[str] = field(default_factory=list)  # un mensaje por archivo omitido
    warnings: int = 0


@dataclass(frozen=True)
class YaraMatch:
    rule: str
    namespace: str
    severity: str
    family: str | None
    description: str | None
    tags: tuple[str, ...]
    matched_patterns: tuple[str, ...]  # solo identificadores ($a, $b...), nunca el contenido


_cache: dict[str, tuple[float, tuple, RuleSet]] = {}


def clear_cache() -> None:
    _cache.clear()


def _rule_files(rules_dir: Path) -> list[Path]:
    if not rules_dir.is_dir():
        return []
    return sorted(p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yar", ".yara"))


def _build(rules_dir: Path, files: list[Path]) -> RuleSet:
    result = RuleSet()
    good: list[tuple[str, str, str]] = []  # (namespace, origen, fuente)
    for path in files:
        rel = str(path.relative_to(rules_dir)).replace("\\", "/")
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
            probe = yara_x.Compiler()
            probe.enable_includes(True)
            probe.add_include_dir(str(path.parent))
            probe.add_source(source, origin=rel)
            result.warnings += len(probe.warnings())
        except yara_x.CompileError as e:
            first = str(e).strip().splitlines()[0] if str(e).strip() else "error de sintaxis"
            result.errors.append(f"{rel}: {first}")
            continue
        except OSError as e:
            result.errors.append(f"{rel}: {e.strerror or e}")
            continue
        good.append((rel, rel, source))
    if not good:
        return result
    compiler = yara_x.Compiler()
    compiler.enable_includes(True)
    compiler.add_include_dir(str(rules_dir))
    for namespace, origin, source in good:
        compiler.new_namespace(namespace)
        compiler.add_source(source, origin=origin)
    result.rules = compiler.build()
    result.files_loaded = len(good)
    return result


def load_ruleset(config: Config) -> RuleSet:
    """Carga (y guarda en caché) las reglas de `config.rules_dir`."""
    key = str(config.rules_dir)
    now = time.monotonic()
    cached = _cache.get(key)
    if cached and now - cached[0] < _RECHECK_SECONDS:
        return cached[2]
    files = _rule_files(config.rules_dir)
    signature = tuple((str(p), p.stat().st_mtime_ns, p.stat().st_size) for p in files)
    if cached and cached[1] == signature:
        _cache[key] = (now, signature, cached[2])
        return cached[2]
    ruleset = _build(config.rules_dir, files)
    _cache[key] = (now, signature, ruleset)
    return ruleset


def _normalize(results) -> list[YaraMatch]:
    out = []
    for rule in results.matching_rules:
        meta = dict(rule.metadata)
        family = str(meta["family"]) if meta.get("family") else None
        sev = str(meta.get("severity", "")).lower()
        if sev not in _SEVERITIES:
            sev = ALTO if family else MEDIO
        desc = str(meta["description"]) if meta.get("description") else None
        patterns = tuple(p.identifier for p in rule.patterns if list(p.matches))
        out.append(YaraMatch(rule.identifier, rule.namespace, sev, family, desc, tuple(rule.tags), patterns))
    return out


def _scanner(ruleset: RuleSet, config: Config) -> "yara_x.Scanner":
    scanner = yara_x.Scanner(ruleset.rules)
    scanner.set_timeout(config.yara_timeout_seconds)
    return scanner


def scan_data(ruleset: RuleSet, data: bytes, config: Config) -> tuple[list[YaraMatch], list[Finding]]:
    if ruleset.rules is None:
        return [], []
    try:
        return _wrap(_normalize(_scanner(ruleset, config).scan(data)))
    except yara_x.TimeoutError:
        return [], [Finding(BAJO, "yara_timeout", f"YARA tardó más de {config.yara_timeout_seconds} s y se detuvo.")]
    except yara_x.ScanError as e:
        return [], [Finding(BAJO, "yara_fallo", f"YARA no pudo escanear el archivo ({str(e)[:80]}).")]


def scan_file(ruleset: RuleSet, path: Path, config: Config) -> tuple[list[YaraMatch], list[Finding]]:
    if ruleset.rules is None:
        return [], []
    try:
        return _wrap(_normalize(_scanner(ruleset, config).scan_file(str(path))))
    except yara_x.TimeoutError:
        return [], [Finding(BAJO, "yara_timeout", f"YARA tardó más de {config.yara_timeout_seconds} s y se detuvo.")]
    except yara_x.ScanError as e:
        return [], [Finding(BAJO, "yara_fallo", f"YARA no pudo escanear el archivo ({str(e)[:80]}).")]


def _wrap(matches: list[YaraMatch]) -> tuple[list[YaraMatch], list[Finding]]:
    findings = []
    for m in matches:
        what = f"Regla YARA «{m.rule}»"
        if m.description:
            what += f": {m.description}"
        if m.family:
            what += f" (familia conocida: {m.family})"
        findings.append(Finding(m.severity, "yara_familia" if m.family else "yara_regla", what))
    return matches, findings
