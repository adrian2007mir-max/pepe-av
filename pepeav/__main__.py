"""Entrada de línea de comandos: python -m pepeav RUTA"""

import argparse
import os
import sys
from dataclasses import replace
from pathlib import Path

from rich.console import Console

from pepeav import __version__
from pepeav.config import Config
from pepeav.report import print_report
from pepeav.scanner import scan_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pepeav",
        description="Pepe AV: analiza un archivo o carpeta sin ejecutarlo. No borra ni modifica nada.",
    )
    parser.add_argument("ruta", type=Path, nargs="?", help="archivo o carpeta a analizar")
    parser.add_argument("--max-archivos", type=int, default=None, help="tope de archivos por corrida")
    parser.add_argument("--completo", action="store_true", help="mostrar los hashes SHA-256 completos")
    parser.add_argument("--detalle", action="store_true", help="mostrar el detalle de cada archivo (secciones, macros, miembros de comprimidos...)")
    parser.add_argument("--reglas", type=Path, default=None, help="carpeta de reglas YARA (por defecto rules/)")
    parser.add_argument("--hashes", type=Path, default=None, help="lista de hashes de malware (por defecto data/malware_hashes.txt)")
    parser.add_argument("--sin-firmas", action="store_true", help="no validar la firma digital de los ejecutables (más rápido)")
    parser.add_argument("--sin-ia", action="store_true", help="no consultar a la IA (filtro 2)")
    parser.add_argument("--proveedor", choices=("gemini", "openai", "anthropic"), default=None,
                        help="IA del filtro 2: gemini (por defecto), openai (cualquier API compatible: Groq, OpenRouter...) o anthropic")
    parser.add_argument("--modelo", default=None, help="modelo de la IA (por defecto, uno razonable según el proveedor)")
    parser.add_argument("--ia-url", default=None, help="dirección base de la API compatible con OpenAI (con --proveedor openai)")
    parser.add_argument("--sin-vt", action="store_true", help="no consultar VirusTotal (filtro 3)")
    parser.add_argument("--refrescar-vt", action="store_true", help="ignorar la caché y volver a consultar VirusTotal")
    parser.add_argument("--sin-html", action="store_true", help="no guardar el informe HTML en reports/")
    parser.add_argument("--abrir", action="store_true", help="abrir el informe HTML al terminar")
    parser.add_argument("--cuarentena", action="store_true",
                        help="ofrecer mover a cuarentena (carpeta del programa, reversible) los archivos PELIGROSOS; pide confirmación uno por uno")
    parser.add_argument("--cuarentena-lista", action="store_true", help="mostrar lo que hay en cuarentena y salir")
    parser.add_argument("--restaurar", metavar="ID", help="devolver a su lugar un archivo de la cuarentena y salir")
    parser.add_argument("--todos", action="store_true",
                        help="mostrar todo sin resumir (con muchos archivos la consola muestra solo lo más importante de cada sección)")
    parser.add_argument("--procesos", type=int, default=None, metavar="N",
                        help="procesos de análisis en paralelo (por defecto, automático; 1 = sin paralelismo)")
    parser.add_argument("--max-ia", type=int, default=None, metavar="N",
                        help="tope de archivos que se consultan a la IA por corrida (por defecto 30; los de mayor puntaje primero)")
    parser.add_argument("--max-vt", type=int, default=None, metavar="N",
                        help="tope de archivos que se consultan a VirusTotal por corrida (por defecto 10; cuida la cuota gratuita)")
    parser.add_argument("--ventana", action="store_true", help="abrir la ventana de arrastrar y soltar")
    parser.add_argument("--instalar-menu", action="store_true",
                        help="añadir «Analizar con Pepe AV» al clic derecho del Explorador (archivos y carpetas; sin administrador)")
    parser.add_argument("--quitar-menu", action="store_true", help="quitar «Analizar con Pepe AV» del clic derecho")
    parser.add_argument("--estado-menu", action="store_true", help="ver si la opción del clic derecho está instalada")
    parser.add_argument("--version", action="version", version=f"Pepe AV {__version__}")
    args = parser.parse_args(argv)
    menu_cmd = args.instalar_menu or args.quitar_menu or args.estado_menu
    if args.ruta is None and not (args.cuarentena_lista or args.restaurar or args.ventana or menu_cmd):
        parser.error("falta la ruta del archivo o carpeta a analizar")

    # Nunca fallar por un carácter que la consola no sepa mostrar (nombres de archivo raros, símbolos): se reemplaza.
    # Si la salida va a un archivo o tubería, además se fuerza UTF-8 para no romper tildes y símbolos.
    if hasattr(sys.stdout, "reconfigure"):
        if sys.stdout.isatty():
            sys.stdout.reconfigure(errors="replace")
        else:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    config = Config()
    if args.max_archivos is not None:
        config = replace(config, max_files=args.max_archivos)

    if args.max_ia is not None:
        config = replace(config, ai_max_files=max(0, args.max_ia))
    if args.max_vt is not None:
        config = replace(config, vt_max_files=max(0, args.max_vt))
    if args.procesos is not None:
        config = replace(config, workers=max(1, args.procesos))
    if args.sin_vt:
        config = replace(config, use_vt=False)
    if args.refrescar_vt:
        config = replace(config, vt_refresh=True)
    if args.sin_ia:
        config = replace(config, use_ai=False)
    if args.proveedor:
        config = replace(config, ai_provider=args.proveedor)
    if args.modelo:
        config = replace(config, ai_model=args.modelo)
    if args.ia_url:
        config = replace(config, ai_base_url=args.ia_url)
    if args.sin_firmas:
        config = replace(config, verify_signatures=False)
    if args.reglas is not None:
        config = replace(config, rules_dir=args.reglas)
    if args.hashes is not None:
        config = replace(config, hashes_file=args.hashes)

    console = Console()

    if args.ventana:
        from pepeav import gui

        gui.main([str(args.ruta)] if args.ruta else [])
        return 0

    if menu_cmd:
        from pepeav import shell_menu

        try:
            if args.instalar_menu:
                shell_menu.instalar()
                console.print("[green]Listo.[/green] Haz clic derecho sobre un archivo o carpeta y elige "
                              "«Mostrar más opciones» → «Analizar con Pepe AV» (en Windows 11 también con Mayús + clic derecho).")
            elif args.quitar_menu:
                removed = shell_menu.quitar()
                console.print("Se quitó «Analizar con Pepe AV» del clic derecho." if removed else "No había nada que quitar.")
            else:
                est = shell_menu.estado()
                console.print(f"Archivos: {'instalado' if est['*'] else 'no instalado'} · "
                              f"Carpetas: {'instalado' if est['Directory'] else 'no instalado'}")
        except shell_menu.MenuError as e:
            console.print(f"[red]{e}[/red]")
            return 1
        return 0

    if args.cuarentena_lista or args.restaurar:
        from pepeav import quarantine

        if args.restaurar:
            try:
                console.print(f"[green]Restaurado en[/green] {quarantine.restore(args.restaurar, config)}")
            except quarantine.QuarantineError as e:
                console.print(f"[red]{e}[/red]")
                return 1
            return 0
        entries = quarantine.list_entries(config)
        if not entries:
            console.print("La cuarentena está vacía.")
        for e in entries:
            console.print(f"[bold]{e.id}[/bold]  {e.date}  {e.original_path}  [dim]({e.sha256[:16]}…, {e.reason[:60]})[/dim]")
        return 0

    progress = None
    task = None
    if console.is_terminal:
        from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

        progress = Progress(SpinnerColumn(), TextColumn("{task.description}"), BarColumn(), MofNCompleteColumn(),
                            TimeElapsedColumn(), console=console, transient=True)
        task = progress.add_task("Buscando archivos…", total=None)

    def on_progress(kind: str, done: int, total: int, text: str) -> None:
        if progress is None:
            return
        if kind == "archivos":
            progress.update(task, description=f"Analizando {text[:38]}", total=total, completed=done)
        else:
            progress.update(task, description=text, total=None, completed=0)

    def ask_upload(name: str, size: int) -> bool:
        """Subir un archivo a VirusTotal exige un sí explícito del usuario, archivo por archivo."""
        if not sys.stdin.isatty():
            return False  # sin una persona delante, nunca se sube nada
        if progress is not None:
            progress.stop()
        console.print(f"\n[bold yellow]VirusTotal no conoce «{name}» ({size / 1024 / 1024:.1f} MB).[/bold yellow]\n"
                      "Subirlo lo deja disponible para VirusTotal y sus socios de seguridad (no es privado).")
        answer = console.input("¿Quieres subirlo para que lo analicen? [s/N]: ").strip().lower() in ("s", "si", "sí", "y", "yes")
        if progress is not None:
            progress.start()
        return answer

    def waiting(seconds: float) -> None:
        console.print(f"[dim]Esperando {seconds:.0f} s por el límite de {config.vt_per_minute} consultas por minuto de VirusTotal…[/dim]")

    try:
        if progress is not None:
            progress.start()
        try:
            result = scan_path(args.ruta, config, confirm_upload=ask_upload, on_wait=waiting, on_progress=on_progress)
        finally:
            if progress is not None:
                progress.stop()
    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        if str(args.ruta).endswith('"'):
            console.print("[yellow]La ruta termina en una comilla: en PowerShell, una barra final dentro de comillas "
                          "(\"C:\\carpeta\\\") se come la comilla. Quita la barra final.[/yellow]")
        return 2
    except KeyboardInterrupt:
        console.print("\n[yellow]Cancelado por el usuario. No se modificó nada.[/yellow]")
        return 130

    print_report(result, console, full_hashes=args.completo, detail=args.detalle, show_all=args.todos)

    if config.html_report and not args.sin_html:
        from pepeav.report_html import write_html

        try:
            html_path = write_html(result, config)
        except OSError as e:
            console.print(f"[yellow]No se pudo guardar el informe HTML: {e.strerror or e}[/yellow]")
        else:
            console.print(f"Informe HTML: [bold]{html_path}[/bold]")
            if args.abrir and hasattr(os, "startfile"):
                os.startfile(html_path)  # noqa: S606 - es el informe que acabamos de crear

    if args.cuarentena:
        from pepeav import quarantine

        def confirm_quarantine(path: Path, reason: str) -> bool:
            if not sys.stdin.isatty():
                return False  # sin una persona delante no se mueve nada
            console.print(f"\n[bold red]PELIGROSO:[/bold red] {path}\n  {reason}")
            return console.input("¿Moverlo a cuarentena? (no se borra; se puede restaurar) [s/N]: ").strip().lower() in ("s", "si", "sí", "y", "yes")

        for path, outcome in quarantine.quarantine_dangerous(result, config, confirm_quarantine):
            if isinstance(outcome, str):
                console.print(f"[yellow]{path}: {outcome}[/yellow]")
            else:
                console.print(f"[green]En cuarentena:[/green] {path} → id [bold]{outcome.id}[/bold] "
                              f"(restaurar: --restaurar {outcome.id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
