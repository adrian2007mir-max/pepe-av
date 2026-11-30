"""Ventana de Pepe AV: arrastra archivos o carpetas, mira el veredicto y abre el informe.

También es lo que se abre desde el menú de clic derecho del Explorador («Analizar con Pepe AV»), que pasa la ruta
como argumento. El análisis corre en un hilo aparte (la ventana no se congela) y nunca sube nada a VirusTotal sin
un sí explícito en un cuadro de diálogo.
"""

import ctypes
import os
import sys
import tkinter as tk
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from pepeav import __version__, quarantine
from pepeav.config import Config
from pepeav.gui_core import Event, ScanController, describe_file, summary_line
from pepeav.report_html import write_html
from pepeav.scanner import scan_paths

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
except ImportError:  # sin arrastrar y soltar: quedan los botones
    DND_FILES, TkinterDnD = None, None

ORDER = {"PELIGROSO": 0, "SOSPECHOSO": 1, "SIN CONFIRMAR": 2, "LIMPIO": 3}
COLORS = {  # (fondo, texto)
    "PELIGROSO": ("#fde8e6", "#b42318"), "SOSPECHOSO": ("#fff4d6", "#8a5b00"),
    "SIN CONFIRMAR": ("#eaecf0", "#475467"), "LIMPIO": ("#e4f5ec", "#16794c"),
}
POLL_MS = 100


class App:
    def __init__(self, root: tk.Tk, *, scan: Callable = scan_paths, write_report: Callable | None = write_html,
                 config_factory: Callable[[], Config] = Config):
        self.root = root
        self.config_factory = config_factory
        self.controller = ScanController(scan, write_report)
        self.result = None
        self.html_path: Path | None = None
        self.row_files: dict[str, object] = {}
        # Diálogos reemplazables (las pruebas no deben abrir ventanas modales)
        self.confirm: Callable[[str, str], bool] = lambda title, msg: messagebox.askyesno(title, msg, default="no", icon="warning")
        self.info: Callable[[str, str], None] = messagebox.showinfo
        self.error: Callable[[str, str], None] = messagebox.showerror
        self._build()
        self.root.after(POLL_MS, self._poll)

    # ------------------------------------------------------------------ interfaz

    def _build(self) -> None:
        r = self.root
        r.title(f"Pepe AV {__version__}")
        r.geometry("1000x720")
        r.minsize(820, 560)
        pad = {"padx": 12, "pady": 6}

        top = ttk.Frame(r)
        top.pack(fill="x", **pad)
        self.drop = tk.Label(top, text="Arrastra aquí archivos o carpetas para analizarlos\n(o usa los botones)",
                             relief="groove", borderwidth=2, height=4, font=("Segoe UI", 12), bg="#f6f7f9", fg="#1d2330")
        self.drop.pack(side="left", fill="x", expand=True)
        buttons = ttk.Frame(top)
        buttons.pack(side="left", padx=(12, 0))
        self.btn_files = ttk.Button(buttons, text="Elegir archivos…", command=self.choose_files)
        self.btn_files.pack(fill="x", pady=2)
        self.btn_folder = ttk.Button(buttons, text="Elegir carpeta…", command=self.choose_folder)
        self.btn_folder.pack(fill="x", pady=2)
        if TkinterDnD is not None and hasattr(r, "drop_target_register"):
            for widget in (r, self.drop):
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<Drop>>", self.on_drop)
        else:
            self.drop.configure(text="Elige un archivo o una carpeta con los botones\n(arrastrar y soltar no está disponible)")

        opts = ttk.LabelFrame(r, text="Filtros")
        opts.pack(fill="x", **pad)
        self.var_ai = tk.BooleanVar(value=True)
        self.var_vt = tk.BooleanVar(value=True)
        self.var_sig = tk.BooleanVar(value=True)
        self.var_local = tk.BooleanVar(value=True)  # (se guarda: si Python la libera, la casilla se desmarca)
        ttk.Checkbutton(opts, text="Local (siempre)", state="disabled", variable=self.var_local).pack(side="left", padx=8)
        ttk.Checkbutton(opts, text="IA (Gemini)", variable=self.var_ai).pack(side="left", padx=8)
        ttk.Checkbutton(opts, text="VirusTotal", variable=self.var_vt).pack(side="left", padx=8)
        ttk.Checkbutton(opts, text="Validar firmas digitales", variable=self.var_sig).pack(side="left", padx=8)

        prog = ttk.Frame(r)
        prog.pack(fill="x", **pad)
        self.pb = ttk.Progressbar(prog, mode="determinate")
        self.pb.pack(side="left", fill="x", expand=True)
        self.btn_cancel = ttk.Button(prog, text="Cancelar", command=self.controller.cancel, state="disabled")
        self.btn_cancel.pack(side="left", padx=(12, 0))
        self.status = tk.StringVar(value="Listo. Arrastra algo para empezar.")
        ttk.Label(r, textvariable=self.status).pack(fill="x", padx=12)
        self.summary = tk.StringVar(value="")
        ttk.Label(r, textvariable=self.summary, font=("Segoe UI", 11, "bold")).pack(fill="x", padx=12, pady=(4, 0))

        paned = ttk.PanedWindow(r, orient="vertical")
        paned.pack(fill="both", expand=True, **pad)
        tree_frame = ttk.Frame(paned)
        self.tree = ttk.Treeview(tree_frame, columns=("veredicto", "decidio", "puntaje"), selectmode="browse", height=10)
        for col, text, w, anchor in (("#0", "Archivo", 420, "w"), ("veredicto", "Veredicto final", 130, "w"),
                                     ("decidio", "Decidió", 170, "w"), ("puntaje", "Puntaje local", 90, "e")):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=w, anchor=anchor, stretch=(col == "#0"))
        for label, (bg, fg) in COLORS.items():
            self.tree.tag_configure(label, background=bg, foreground=fg)
        ysb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=ysb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        ysb.pack(side="left", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        paned.add(tree_frame, weight=2)
        detail_frame = ttk.Frame(paned)
        self.detail = tk.Text(detail_frame, wrap="word", height=10, font=("Consolas", 10), state="disabled")
        dsb = ttk.Scrollbar(detail_frame, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=dsb.set)
        self.detail.pack(side="left", fill="both", expand=True)
        dsb.pack(side="left", fill="y")
        paned.add(detail_frame, weight=3)

        bottom = ttk.Frame(r)
        bottom.pack(fill="x", **pad)
        self.btn_report = ttk.Button(bottom, text="Abrir informe HTML", command=self.open_report, state="disabled")
        self.btn_report.pack(side="left")
        self.btn_quarantine = ttk.Button(bottom, text="Mover a cuarentena…", command=self.quarantine_selected, state="disabled")
        self.btn_quarantine.pack(side="left", padx=6)
        ttk.Button(bottom, text="Ver cuarentena…", command=self.show_quarantine).pack(side="left")

    # ------------------------------------------------------------------ entrada

    def on_drop(self, event) -> None:
        self.start([Path(p) for p in self.root.tk.splitlist(event.data)])

    def choose_files(self) -> None:
        paths = filedialog.askopenfilenames(title="Elige los archivos a analizar")
        if paths:
            self.start([Path(p) for p in paths])

    def choose_folder(self) -> None:
        path = filedialog.askdirectory(title="Elige la carpeta a analizar", mustexist=True)
        if path:
            self.start([Path(path)])

    def start(self, paths: list[Path]) -> bool:
        paths = [p for p in paths if str(p).strip()]
        if not paths:
            return False
        config = replace(self.config_factory(), use_ai=self.var_ai.get(), use_vt=self.var_vt.get(), verify_signatures=self.var_sig.get())
        if not self.controller.start(paths, config):
            self.status.set("Ya hay un análisis en curso: espera a que termine o cancélalo.")
            return False
        self._set_running(True)
        self.tree.delete(*self.tree.get_children())
        self.row_files.clear()
        self._set_detail("")
        self.summary.set("")
        self.status.set("Buscando archivos…")
        self.pb.configure(mode="indeterminate")
        self.pb.start(12)
        return True

    def _set_running(self, running: bool) -> None:
        for b in (self.btn_files, self.btn_folder):
            b.configure(state="disabled" if running else "normal")
        self.btn_cancel.configure(state="normal" if running else "disabled")
        if running:
            self.btn_report.configure(state="disabled")
            self.btn_quarantine.configure(state="disabled")

    # ------------------------------------------------------------------ eventos del análisis

    def _poll(self) -> None:
        for ev in self.controller.poll():
            self._handle(ev)
        self.root.after(POLL_MS, self._poll)

    def _handle(self, ev: Event) -> None:
        if ev.kind == "progress":
            self.pb.stop()
            self.pb.configure(mode="determinate", maximum=max(1, ev.total), value=ev.done)
            self.status.set(f"Analizando {ev.done}/{ev.total}: {ev.text[:60]}")
        elif ev.kind == "phase":
            self.pb.configure(mode="indeterminate")
            self.pb.start(12)
            self.status.set(ev.text)
        elif ev.kind == "wait":
            self.status.set(ev.text)
        elif ev.kind == "ask":
            ok = self.confirm(
                "VirusTotal no conoce este archivo",
                f"VirusTotal no conoce «{ev.text}» ({ev.total / 1024 / 1024:.1f} MB).\n\n"
                "Subirlo lo deja disponible para VirusTotal y sus socios de seguridad (no es privado).\n\n"
                "¿Quieres subirlo para que lo analicen?")
            ev.reply.put(bool(ok))
        elif ev.kind == "done":
            self._finish(ev)
        elif ev.kind == "cancelled":
            self._idle("Análisis cancelado. No se modificó nada.")
        elif ev.kind == "error":
            self._idle("Error: " + ev.text)
            self.error("Pepe AV", ev.text)

    def _idle(self, message: str) -> None:
        self.pb.stop()
        self.pb.configure(mode="determinate", value=0)
        self.status.set(message)
        self._set_running(False)

    def _finish(self, ev: Event) -> None:
        self.result, self.html_path = ev.result, ev.html_path
        self.pb.stop()
        self.pb.configure(mode="determinate", maximum=1, value=1)
        rows = sorted(self.result.files, key=lambda f: (ORDER[f.final.label] if f.final else 2, -(f.final.score if f.final else 0), str(f.path)))
        for f in rows:
            label = f.final.label if f.final else "SIN CONFIRMAR"
            try:
                name = str(f.path.relative_to(self.result.root))
            except ValueError:
                name = str(f.path)
            iid = self.tree.insert("", "end", text=name, tags=(label,),
                                   values=(label, f.final.filter_name if f.final else "—", f.final.score if f.final else "—"))
            self.row_files[iid] = f
        self.summary.set(summary_line(self.result))
        notes = [h for h in (self.result.ai_hint, self.result.vt_hint) if h]
        done = "Listo." + (" " + " ".join(notes) if notes else "")
        if self.result.truncated:
            done += " Se alcanzó el tope de archivos: el resto no se analizó."
        self._idle(done)
        if self.html_path:
            self.btn_report.configure(state="normal")
        first = self.tree.get_children()
        if first:
            self.tree.selection_set(first[0])

    # ------------------------------------------------------------------ detalle y acciones

    def _set_detail(self, text: str) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _selected_file(self):
        sel = self.tree.selection()
        return self.row_files.get(sel[0]) if sel else None

    def _on_select(self, _event=None) -> None:
        f = self._selected_file()
        self._set_detail(describe_file(f, self.result.root) if f else "")
        can = bool(f and f.final and f.final.label == "PELIGROSO" and f.path.exists())
        self.btn_quarantine.configure(state="normal" if can else "disabled")

    def open_report(self) -> None:
        if self.html_path and hasattr(os, "startfile"):
            os.startfile(self.html_path)  # noqa: S606 - es el informe que acabamos de crear

    def quarantine_selected(self) -> None:
        f = self._selected_file()
        if not (f and f.final and f.final.label == "PELIGROSO"):
            return
        if not self.confirm("Mover a cuarentena",
                            f"¿Mover «{f.path.name}» a la carpeta de cuarentena de Pepe AV?\n\n"
                            "No se borra: queda aislado y puedes restaurarlo cuando quieras."):
            return
        try:
            entry = quarantine.quarantine_file(f.path, self.config_factory(), f.final.label, f.final.reasons[0] if f.final.reasons else "peligroso")
        except quarantine.QuarantineError as e:
            self.error("Cuarentena", str(e))
            return
        self.info("Cuarentena", f"Aislado. Para devolverlo: «Ver cuarentena…» o --restaurar {entry.id}")
        self._on_select()

    def show_quarantine(self) -> None:
        config = self.config_factory()
        win = tk.Toplevel(self.root)
        win.title("Cuarentena")
        win.geometry("760x320")
        tree = ttk.Treeview(win, columns=("fecha", "origen"), selectmode="browse")
        tree.heading("#0", text="Id")
        tree.heading("fecha", text="Fecha")
        tree.heading("origen", text="Ruta original")
        tree.column("#0", width=110)
        tree.column("fecha", width=160)
        tree.column("origen", width=440)
        tree.pack(fill="both", expand=True, padx=8, pady=8)

        def refill() -> None:
            tree.delete(*tree.get_children())
            for e in quarantine.list_entries(config):
                tree.insert("", "end", iid=e.id, text=e.id, values=(e.date, e.original_path))

        def restore() -> None:
            sel = tree.selection()
            if not sel:
                return
            try:
                target = quarantine.restore(sel[0], config)
            except quarantine.QuarantineError as e:
                self.error("Cuarentena", str(e))
                return
            self.info("Cuarentena", f"Restaurado en:\n{target}")
            refill()

        refill()
        ttk.Button(win, text="Restaurar el seleccionado", command=restore).pack(pady=(0, 8))
        self.quarantine_window = win


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    for name in ("stdout", "stderr"):  # con pythonw no hay consola: evita fallos al escribir
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # texto nítido en pantallas con escala
    except (AttributeError, OSError):
        pass
    root = TkinterDnD.Tk() if TkinterDnD is not None else tk.Tk()
    app = App(root)
    paths = [Path(a) for a in argv if a]
    if paths:
        root.after(250, lambda: app.start(paths))
    root.mainloop()


if __name__ == "__main__":
    main()
