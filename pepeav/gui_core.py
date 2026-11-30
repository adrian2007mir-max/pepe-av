"""Núcleo de la ventana de Pepe AV, sin nada de tkinter (así se puede probar sin pantalla).

`ScanController` corre el análisis en un hilo aparte y avisa de lo que pasa mediante una cola de eventos que la
ventana consulta cada ratito: así la interfaz nunca se congela. Lo único que la ventana debe resolver en su propio
hilo es la pregunta de si se puede subir un archivo a VirusTotal (evento "ask"): ese sí requiere un sí explícito.
"""

import queue
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pepeav.config import Config
from pepeav.scanner import ScanResult, scan_paths


class ScanCancelled(Exception):
    """El usuario canceló el análisis."""


@dataclass(frozen=True)
class Event:
    kind: str  # progress | phase | wait | ask | done | error | cancelled
    done: int = 0
    total: int = 0
    text: str = ""
    result: ScanResult | None = None
    html_path: Path | None = None
    reply: "queue.Queue | None" = None  # solo en "ask": ahí la ventana deja True/False


class ScanController:
    ASK_TIMEOUT = 600  # si nadie contesta en 10 minutos, se interpreta como "no" (nunca se sube sin un sí)

    def __init__(self, scan: Callable = scan_paths, write_report: Callable | None = None):
        self._scan = scan
        self._write_report = write_report
        self.events: "queue.Queue[Event]" = queue.Queue()
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, targets: list[Path], config: Config) -> bool:
        """Empieza un análisis. Devuelve False si ya hay uno en curso."""
        if self.running:
            return False
        self._cancel.clear()
        self._thread = threading.Thread(target=self._run, args=(list(targets), config), daemon=True, name="pepeav-scan")
        self._thread.start()
        return True

    def cancel(self) -> None:
        """Pide cancelar: surte efecto en el próximo aviso de progreso (entre archivos y entre fases)."""
        self._cancel.set()

    def poll(self) -> list[Event]:
        out = []
        while True:
            try:
                out.append(self.events.get_nowait())
            except queue.Empty:
                return out

    # -- hilo de trabajo ---------------------------------------------------------

    def _on_progress(self, kind: str, done: int, total: int, text: str) -> None:
        if self._cancel.is_set():
            raise ScanCancelled()
        self.events.put(Event("progress" if kind == "archivos" else "phase", done, total, text))

    def _ask_upload(self, name: str, size: int) -> bool:
        reply: queue.Queue = queue.Queue(maxsize=1)
        self.events.put(Event("ask", total=size, text=name, reply=reply))
        try:
            return bool(reply.get(timeout=self.ASK_TIMEOUT))
        except queue.Empty:
            return False

    def _on_wait(self, seconds: float) -> None:
        self.events.put(Event("wait", text=f"Esperando {seconds:.0f} s por el límite de consultas por minuto de VirusTotal…"))

    def _run(self, targets: list[Path], config: Config) -> None:
        try:
            result = self._scan(targets, config, confirm_upload=self._ask_upload, on_wait=self._on_wait,
                                on_progress=self._on_progress)
            html_path = None
            if self._write_report is not None and config.html_report:
                try:
                    html_path = self._write_report(result, config)
                except OSError:
                    html_path = None  # no poder guardar el informe no invalida el análisis
            self.events.put(Event("done", result=result, html_path=html_path))
        except ScanCancelled:
            self.events.put(Event("cancelled"))
        except FileNotFoundError as e:
            self.events.put(Event("error", text=str(e)))
        except Exception as e:  # noqa: BLE001 - la ventana nunca debe morir por un error del análisis
            self.events.put(Event("error", text=f"Falló el análisis ({type(e).__name__}): {e}"))


# --- texto del detalle de un archivo ------------------------------------------------

_SEV = {"alto": "ALTO ", "medio": "MEDIO", "bajo": "BAJO ", "info": "info "}


def describe_file(f, root: Path | None = None) -> str:
    """Texto en español con todo lo que se sabe de un archivo, para el panel de detalle."""
    try:
        name = str(f.path.relative_to(root)) if root else str(f.path)
    except ValueError:
        name = str(f.path)
    lines = [name, ""]
    if f.error or f.final is None:
        lines.append(f"No se pudo analizar: {f.error or 'sin resultado'}.")
        return "\n".join(lines)
    v = f.final
    lines.append(f"VEREDICTO FINAL: {v.label}   (decidió: {v.filter_name}; puntaje de riesgo local {v.score}/100)")
    lines += [f"  • {r}" for r in v.reasons]
    lines += [f"  ! {c}" for c in v.caveats]
    lines.append("")
    lines.append("LOS TRES FILTROS")
    r1 = f.filter1
    lines.append(f"  1) Local: {r1.label} ({r1.score})")
    if f.ai is None:
        lines.append("  2) IA: no se consultó" + (" (no hizo falta)" if v.decided_by == 1 else ""))
    elif f.ai.status == "ok":
        lines.append(f"  2) IA: {f.ai.verdict.upper()} con confianza {f.ai.confidence:.2f}"
                     f"{'  [decidió]' if f.filter2 and f.filter2.decided else '  [no fue concluyente]'}")
        lines += [f"       - {x}" for x in f.ai.reasons[:4]]
        lines += [f"       ? {x}" for x in f.ai.doubts[:2]]
    else:
        lines.append(f"  2) IA: sin respuesta — {f.filter2.note if f.filter2 else f.ai.error}")
    if f.vt is None:
        lines.append("  3) VirusTotal: no se consultó" + (" (ya estaba decidido)" if v.decided_by in (1, 2) else ""))
    else:
        lines.append(f"  3) VirusTotal: {(f.filter3.verdict or 'sin confirmar').upper()} — {f.filter3.note}")
        lines += [f"       - {e}: {t}" for e, t in f.vt.flagged[:6]]
    shown = [x for x in f.findings if x.severity != "info"]
    if shown:
        lines += ["", "HALLAZGOS DEL ANÁLISIS LOCAL"]
        lines += [f"  {_SEV[x.severity]} {x.message}" for x in shown[:40]]
        if len(shown) > 40:
            lines.append(f"  … y {len(shown) - 40} más (están en el informe HTML)")
    lines += ["", "DATOS", f"  Tipo real: {f.filetype.description}", f"  SHA-256: {f.hashes.sha256}"]
    if f.signature:
        lines.append(f"  Firma digital: {f.signature.status}" + (f" ({f.signature.signer})" if f.signature.signer else ""))
    return "\n".join(lines)


def summary_line(result: ScanResult) -> str:
    counts: dict[str, int] = {}
    for f in result.files:
        label = f.final.label if f.final else "SIN CONFIRMAR"
        counts[label] = counts.get(label, 0) + 1
    parts = [f"{counts[k]} {k.lower()}" for k in ("PELIGROSO", "SOSPECHOSO", "SIN CONFIRMAR", "LIMPIO") if counts.get(k)]
    return f"{len(result.files)} archivo(s): " + (" · ".join(parts) if parts else "nada que analizar")
