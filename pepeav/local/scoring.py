"""Puntaje de riesgo (0-100) y decisión del filtro 1 (Pepe AV local).

Tres salidas, y el archivo se detiene en el filtro 1 solo con las dos primeras:
  * CONOCIDO_PELIGROSO: coincide con la lista local de hashes o con una regla YARA de familia.
  * LIMPIO: sin bloqueos y CON evidencia positiva (nunca se inventa un limpio).
  * INDETERMINADO: todo lo demás; pasa al filtro 2 (IA).

El puntaje combina los hallazgos con probabilidad acumulada (varios indicios suman, pero cada
uno de más pesa menos) y baja si hay firma digital válida. Los umbrales se calibran con pruebas.
"""

from dataclasses import dataclass

from pepeav.local.content import ContentResult
from pepeav.local.filetype import COHERENTE, SIN_EXTENSION, VACIO
from pepeav.local.findings import ALTO, BAJO, MEDIO, Finding
from pepeav.local.signature import VALIDA, SignatureInfo

CONOCIDO_PELIGROSO = "conocido_peligroso"
LIMPIO = "limpio"
INDETERMINADO = "indeterminado"
LABELS = {CONOCIDO_PELIGROSO: "PELIGROSO (conocido)", LIMPIO: "LIMPIO", INDETERMINADO: "INDETERMINADO"}

# --- parámetros calibrables ---------------------------------------------------
SEVERITY_WEIGHT = {ALTO: 55, MEDIO: 20, BAJO: 5}  # probabilidad (en %) que aporta cada código distinto
UNSIGNED_PE_WEIGHT = 8  # un ejecutable sin firma válida suma un poco de riesgo
VALID_SIGNATURE_FACTOR = 0.3  # una firma válida deja el 30 % del puntaje
CLEAN_MAX_SCORE = 15  # por debajo (y sin bloqueos) puede salir LIMPIO
KNOWN_CODES = frozenset({"hash_conocido", "yara_familia"})

# Hallazgos que impiden dar por limpio aunque su severidad sea baja: no se pudo inspeccionar
# todo, o hay contenido activo que el filtro 1 no puede garantizar.
BLOCKING_CODES = frozenset({
    "analisis_fallido", "contenido_no_analizado", "yara_timeout", "yara_fallo", "pe_invalido",
    "arc_no_soportado", "arc_cifrado", "arc_cifrado_peligroso", "arc_no_inspeccionado", "arc_incompleto",
    "arc_danado", "arc_error_lectura", "arc_muchos_archivos", "arc_profundidad", "arc_mas_hallazgos",
    "arc_contenido_activo",
    "ofc_cifrado", "ofc_ilegible", "ofc_invalido", "ofc_macros", "ofc_incrustados",
    "pdf_cifrado", "pdf_truncado", "pdf_js", "pdf_incrustado", "pdf_multimedia",
    "lnk_interprete",
})
INERT_KINDS = frozenset({"png", "jpeg", "gif", "bmp", "webp", "vacio"})
_ANALYZED_BY_KIND = frozenset({"rtf", "lnk"})  # se analizan solo con hallazgos (sin objeto propio)


@dataclass(frozen=True)
class Filter1Result:
    outcome: str
    score: int  # 0-100
    reasons: tuple[str, ...]  # por qué se decidió así (en español)
    evidence: tuple[str, ...]  # señales positivas encontradas

    @property
    def label(self) -> str:
        return LABELS[self.outcome]


def risk_score(findings: list[Finding], signature: SignatureInfo | None = None, is_pe: bool = False) -> int:
    """Probabilidad acumulada: 1 - Π(1 - peso_i), con un solo peso por código de hallazgo."""
    weights: dict[str, int] = {}
    for f in findings:
        w = SEVERITY_WEIGHT.get(f.severity, 0)
        if w > weights.get(f.code, 0):
            weights[f.code] = w
    valid = signature is not None and signature.status == VALIDA
    if is_pe and not valid:
        weights["_sin_firma_valida"] = UNSIGNED_PE_WEIGHT
    p = 1.0
    for w in weights.values():
        p *= 1 - w / 100
    score = (1 - p) * 100
    if valid:
        score *= VALID_SIGNATURE_FACTOR
    return min(99, round(score))


def _is_analyzed(c: ContentResult) -> bool:
    return any((c.pe, c.script, c.office, c.pdf, c.archive)) or c.filetype.kind in _ANALYZED_BY_KIND


def evaluate_filter1(
    content: ContentResult,
    signature: SignatureInfo | None = None,
    signatures_loaded: bool = True,
) -> Filter1Result:
    findings = content.findings
    kind = content.filetype.kind
    is_pe = kind == "pe"

    known = [f for f in findings if f.code in KNOWN_CODES]
    if known:
        return Filter1Result(CONOCIDO_PELIGROSO, 100, tuple(dict.fromkeys(f.message for f in known))[:5], ())

    valid_sig = signature is not None and signature.status == VALIDA
    score = risk_score(findings, signature, is_pe)

    blockers: list[str] = []
    if not signatures_loaded:
        blockers.append("No hay firmas cargadas (reglas YARA ni hashes): no se puede dar por limpio.")
    serious = [f for f in findings if f.severity in (ALTO, MEDIO)]
    # Una firma válida explica los indicios de severidad media de un ejecutable (APIs, strings), no los altos.
    if is_pe and valid_sig:
        serious = [f for f in serious if f.severity == ALTO]
    for sev, word in ((ALTO, "alto"), (MEDIO, "medio")):
        hits = [f for f in serious if f.severity == sev]
        if hits:
            blockers.append(f"{len(hits)} hallazgo(s) de riesgo {word}: {hits[0].message}")
    for code in sorted({f.code for f in findings} & BLOCKING_CODES):
        msg = next(f.message for f in findings if f.code == code)
        if not any(msg in b for b in blockers):
            blockers.append(f"No se puede garantizar: {msg}")
    if score >= CLEAN_MAX_SCORE:
        blockers.append(f"Puntaje de riesgo {score} (límite para limpio: {CLEAN_MAX_SCORE - 1}).")

    status = content.filetype.status
    if status not in (COHERENTE, VACIO, SIN_EXTENSION):
        blockers.append(f"El tipo real no coincide con la extensión ({content.filetype.detail})")
    if is_pe and not valid_sig:
        why = {"sin_firma": "no tiene firma digital", "alterada": "tiene una firma alterada",
               "no_confiable": "su firma no es de confianza"}.get(signature.status if signature else "", "no se pudo validar su firma")
        blockers.append(f"Ejecutable que {why}: sin firma válida no hay evidencia suficiente.")
    if kind in INERT_KINDS or (kind == "text" and content.script is None):
        pass  # formatos de datos sin código ejecutable
    elif not _is_analyzed(content):
        blockers.append(f"Tipo «{content.filetype.description}» sin análisis local específico.")

    if blockers:
        return Filter1Result(INDETERMINADO, score, tuple(blockers), ())

    evidence: list[str] = []
    if valid_sig:
        evidence.append(f"Firma digital válida ({signature.kind}): {signature.signer or 'firmante verificado por Windows'}")
    if status == COHERENTE:
        evidence.append("El tipo real coincide con la extensión")
    elif status == VACIO:
        evidence.append("Archivo vacío")
    if kind in INERT_KINDS or (kind == "text" and content.script is None):
        evidence.append("Formato de datos sin código ejecutable")
    elif _is_analyzed(content):
        evidence.append(f"Analizado a fondo como «{content.filetype.description}» sin hallazgos de riesgo")
    evidence.append("Sin coincidencias en las reglas YARA ni en la lista de hashes conocidos")
    return Filter1Result(LIMPIO, score, ("No hay indicios de riesgo y hay evidencia positiva.",), tuple(evidence))
