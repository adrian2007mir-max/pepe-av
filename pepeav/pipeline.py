"""Los tres filtros unidos y la regla del veredicto final.

Cada archivo pasa por los filtros en orden y se detiene en el primero que logra un veredicto seguro
(los filtros 2 y 3 los ejecuta el escáner; aquí se decide qué manda al final):

  0. Un "conocido peligroso" del filtro 1 (hash o regla YARA de familia) es PELIGROSO y nadie lo baja.
  1. Si el filtro 3 (VirusTotal) respondió, su resultado es el veredicto final.
  2. Si no llegó al filtro 3: el del filtro más alto que respondió con seguridad (la IA si decidió; si no, el local).
  3. Si ninguno pudo confirmar: SIN CONFIRMAR, con el puntaje local y las razones. Nunca se inventa un limpio.

Siempre con las razones y el filtro que decidió; las contradicciones entre filtros se muestran como avisos.
"""

from dataclasses import dataclass

from pepeav.local.findings import ALTO
from pepeav.local.scoring import CONOCIDO_PELIGROSO, LIMPIO

LIMPIO_L, SOSPECHOSO_L, PELIGROSO_L, SIN_CONFIRMAR_L = "LIMPIO", "SOSPECHOSO", "PELIGROSO", "SIN CONFIRMAR"
LABELS = (LIMPIO_L, SOSPECHOSO_L, PELIGROSO_L, SIN_CONFIRMAR_L)
_FROM_VERDICT = {"limpio": LIMPIO_L, "sospechoso": SOSPECHOSO_L, "peligroso": PELIGROSO_L}
FILTER_NAMES = {1: "Filtro 1 (local)", 2: "Filtro 2 (IA)", 3: "Filtro 3 (VirusTotal)", 0: "ninguno"}


@dataclass(frozen=True)
class FinalVerdict:
    label: str  # LIMPIO | SOSPECHOSO | PELIGROSO | SIN CONFIRMAR
    decided_by: int  # 1, 2, 3 o 0 si ningún filtro pudo confirmar
    score: int  # puntaje de riesgo local (0-100)
    reasons: tuple[str, ...]
    caveats: tuple[str, ...] = ()  # contradicciones o dudas que conviene revisar

    @property
    def filter_name(self) -> str:
        return FILTER_NAMES[self.decided_by]


def final_verdict(f) -> FinalVerdict:
    """Veredicto final de un `FileResult` (o de cualquier objeto con los mismos campos)."""
    if f.error or f.filter1 is None:
        return FinalVerdict(SIN_CONFIRMAR_L, 0, 0, (f"No se pudo analizar: {f.error or 'sin resultado'}.",))

    f1, ai, d2, d3 = f.filter1, f.ai, f.filter2, f.filter3
    score = f1.score

    if f1.outcome == CONOCIDO_PELIGROSO:
        return FinalVerdict(PELIGROSO_L, 1, score, f1.reasons)

    caveats: list[str] = []
    has_high = any(x.severity == ALTO for x in f.findings)

    if d3 is not None and d3.verdict is not None:
        if d3.verdict == "limpio" and has_high:
            caveats.append("VirusTotal lo da por limpio, pero el análisis local encontró hallazgos de riesgo alto: revísalos.")
        if ai is not None and ai.status == "ok" and ai.verdict != d3.verdict and not (d2 and d2.decided):
            caveats.append(f"La IA había dicho «{ai.verdict}» con confianza {ai.confidence:.2f} (no fue concluyente).")
        reasons = (d3.note,) + (tuple(f1.reasons[:2]) if d3.verdict != "limpio" else ())
        return FinalVerdict(_FROM_VERDICT[d3.verdict], 3, score, reasons, tuple(caveats))

    if d2 is not None and d2.decided and ai is not None and ai.status == "ok":
        reasons = (d2.note,) + tuple(ai.reasons[:4])
        if ai.verdict == "limpio" and has_high:  # (decide() ya lo evita; red de seguridad)
            caveats.append("La IA lo da por limpio, pero hay hallazgos de riesgo alto locales.")
        caveats.extend(f"Duda de la IA: {d}" for d in ai.doubts[:2])
        return FinalVerdict(_FROM_VERDICT[ai.verdict], 2, score, reasons, tuple(caveats))

    if f1.outcome == LIMPIO:
        return FinalVerdict(LIMPIO_L, 1, score, f1.reasons + f1.evidence[:3])

    reasons = list(f1.reasons[:3])
    if d2 is not None:
        reasons.append(d2.note)
    if d3 is not None:
        reasons.append(d3.note)
    return FinalVerdict(SIN_CONFIRMAR_L, 0, score, tuple(reasons))


def assign_verdicts(result) -> dict[str, int]:
    """Calcula el veredicto final de cada archivo del resultado y devuelve el conteo por etiqueta."""
    counts = {label: 0 for label in LABELS}
    for f in result.files:
        f.final = final_verdict(f)
        counts[f.final.label] += 1
    return counts


def overall(counts: dict[str, int]) -> str:
    """Etiqueta más grave de la corrida (para el resumen)."""
    for label in (PELIGROSO_L, SOSPECHOSO_L, SIN_CONFIRMAR_L):
        if counts.get(label):
            return label
    return LIMPIO_L
