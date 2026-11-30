"""Reporte de consola (fases 1-2: hashes, tipo real, análisis de ejecutables)."""

from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pepeav.local.filetype import COHERENTE
from pepeav.local.scoring import CONOCIDO_PELIGROSO, INDETERMINADO, LABELS, LIMPIO
from pepeav.local.findings import ALTO, BAJO, INFO, MEDIO, SEVERITY_ORDER
from pepeav.scanner import FileResult, ScanResult

_SECTION_LIMIT = 15  # con muchos archivos, cada sección de la consola muestra solo los más importantes
_TABLE_LIMIT = 100  # con más archivos que esto, la tabla solo muestra los más importantes...
_TABLE_ROWS = 50  # ...que son, como mucho, estos (lo peor primero; los limpios no se muestran)
_SEVERITY_STYLE = {INFO: "green", BAJO: "yellow", MEDIO: "dark_orange", ALTO: "bold red"}


def _human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def _relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _worst(f: FileResult) -> str:
    """Severidad más alta de los hallazgos del archivo (INFO si no hay ninguno)."""
    return min((x.severity for x in f.findings), key=SEVERITY_ORDER.get, default=INFO)


_F1_STYLE = {CONOCIDO_PELIGROSO: "bold red", INDETERMINADO: "yellow", LIMPIO: "green"}
_SIG_TEXT = {
    "valida": "válida", "sin_firma": "sin firma", "alterada": "ALTERADA después de firmarse",
    "no_confiable": "no confiable", "no_verificada": "no verificada",
}


_FINAL_STYLE = {"LIMPIO": "green", "SOSPECHOSO": "yellow", "PELIGROSO": "bold red", "SIN CONFIRMAR": "cyan"}


def _top(items: list, full: bool) -> tuple[list, int]:
    """Los primeros `_SECTION_LIMIT` elementos (todos con --todos/--detalle) y cuántos quedaron fuera."""
    if full or len(items) <= _SECTION_LIMIT:
        return items, 0
    return items[:_SECTION_LIMIT], len(items) - _SECTION_LIMIT


def _more(console: Console, hidden: int) -> None:
    if hidden:
        console.print(f"  [dim]… y {hidden} más (están en el informe HTML; o usa --todos)[/dim]")


def _status_style(f: FileResult) -> str:
    if f.final:
        return _FINAL_STYLE[f.final.label]
    return _F1_STYLE[f.filter1.outcome] if f.filter1 else _SEVERITY_STYLE[_worst(f)]


def _status_label(f: FileResult) -> str:
    if f.final:
        return f"{f.final.label} ({f.final.score})"
    if f.filter1:
        return f"{f.filter1.label} {f.filter1.score}"
    worst = _worst(f)
    if worst == INFO:
        return "OK" if f.filetype.status == COHERENTE else f.filetype.status.replace("_", " ")
    return f"{worst.upper()} ({len(f.findings)})"


def print_pe_details(f: FileResult, root: Path, console: Console, full: bool = False) -> None:
    pe = f.pe
    if pe is None:
        return
    console.print(f"\n[bold]Ejecutable: {escape(_relative(f.path, root))}[/bold]")
    if pe.parse_error:
        console.print(f"  [red]No se pudo interpretar:[/red] {escape(pe.parse_error)}")
        return
    kind = "DLL" if pe.is_dll else "EXE"
    extra = ", .NET" if pe.is_dotnet else ""
    if f.signature:
        s = f.signature
        sig = _SIG_TEXT.get(s.status, s.status)
        if s.status == "valida":
            sig += f" ({s.kind}, {escape(s.signer)})"
    else:
        sig = "no se validó" + (" (trae una firma incrustada)" if pe.signature_present else "")
    console.print(f"  {kind} {pe.machine}{extra} · {pe.import_count} importaciones · firma: {sig}")
    if pe.overlay_size:
        ent = f", entropía {pe.overlay_entropy:.2f}" if pe.overlay_entropy is not None else ""
        console.print(f"  Datos tras las secciones: {_human_size(pe.overlay_size)}{ent}")

    table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    for col in ("Sección", "Tam. disco", "Tam. memoria", "Entropía", "Flags"):
        table.add_column(col, justify="left" if col in ("Sección", "Flags") else "right")
    for s in pe.sections:
        flags = ("X" if s.executable else "-") + ("W" if s.writable else "-")
        ent = "-" if s.entropy is None else f"{s.entropy:.2f}"
        hot = s.entropy is not None and s.entropy >= 7.0
        table.add_row(
            escape(s.name), _human_size(s.raw_size), _human_size(s.virtual_size),
            f"[red]{ent}[/red]" if hot else ent, flags,
        )
    console.print(table)

    if pe.api_families:
        console.print("  APIs vigiladas que importa:")
        for fam, apis in sorted(pe.api_families.items()):
            console.print(f"    {fam}: {escape(', '.join(apis))}")

    if f.strings and f.strings.indicators:
        console.print("  Strings relevantes [dim](datos del archivo, no confiables)[/dim]:")
        for cat, items in f.strings.indicators.items():
            shown = items if full else items[:3]
            for item in shown:
                console.print(f"    {cat}: {escape(item)}")
            if len(items) > len(shown):
                console.print(f"    [dim]… {len(items) - len(shown)} más (usa --completo)[/dim]")


def _indicators(title: str, indicators: dict[str, list[str]], console: Console, full: bool) -> None:
    if not indicators:
        return
    console.print(f"  {title} [dim](datos del archivo, no confiables)[/dim]:")
    for cat, items in indicators.items():
        shown = items if full else items[:3]
        for item in shown:
            console.print(f"    {cat}: {escape(item)}")
        if len(items) > len(shown):
            console.print(f"    [dim]… {len(items) - len(shown)} más (usa --completo)[/dim]")


def print_details(f: FileResult, root: Path, console: Console, full: bool = False) -> None:
    """Detalle por tipo: ejecutable, script, documento de Office, PDF o comprimido."""
    name = escape(_relative(f.path, root))
    if f.known_hash or f.yara:
        console.print(f"\n[bold]Firmas: {name}[/bold]")
        if f.known_hash:
            console.print(f"  hash conocido ({f.known_hash.algorithm}): {escape(f.known_hash.label or 'sin nombre')}")
        for m in f.yara:
            extra = f" · familia {escape(m.family)}" if m.family else ""
            pats = f" · patrones {', '.join(m.matched_patterns[:6])}" if m.matched_patterns else ""
            console.print(f"  regla YARA {escape(m.rule)} [dim]({escape(m.namespace)})[/dim]{extra}{pats}")
    if f.pe:
        print_pe_details(f, root, console, full)
    if f.script:
        s = f.script
        trunc = " (solo el tramo inicial)" if s.truncated else ""
        console.print(f"\n[bold]Script: {name}[/bold]\n  lenguaje: {s.language} · {s.length} caracteres{trunc}")
        _indicators("Fragmentos relevantes", s.indicators, console, full)
    if f.office:
        o = f.office
        console.print(f"\n[bold]Documento de Office: {name}[/bold]")
        console.print(f"  contenedor: {o.container or '?'} · macros: {'sí' if o.has_macros else 'no'}"
                      f"{' · XLM' if o.xlm_macros else ''}{' · cifrado' if o.encrypted else ''}")
        for t, items in o.macro_keywords.items():
            console.print(f"    {t}: {escape(', '.join(items[:8]))}")
        for link in o.external_links[:3]:
            console.print(f"    enlace externo: {escape(link[:120])}")
    if f.pdf:
        p = f.pdf
        console.print(f"\n[bold]PDF: {name}[/bold]\n  versión {p.version or '?'} · flujos de objetos revisados: {p.object_streams_scanned}")
        if p.keywords:
            console.print("  claves: " + ", ".join(f"{k}×{v}" for k, v in sorted(p.keywords.items())))
        _indicators("Enlaces", {"uri": p.uris} if p.uris else {}, console, full)
    if f.archive:
        arc = f.archive
        console.print(f"\n[bold]Comprimido ({arc.format}): {name}[/bold]  {len(arc.members)} archivo(s), "
                      f"{_human_size(arc.total_declared)} descomprimido declarado")
        table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        for col in ("Miembro", "Tamaño", "Tipo", "Hallazgos", "Nota"):
            table.add_column(col, justify="right" if col == "Tamaño" else "left", overflow="fold")
        for m in arc.members if full else arc.members[:20]:
            style = _SEVERITY_STYLE[m.worst]
            table.add_row(escape(m.name), _human_size(m.size), escape(m.description or "-"),
                          f"[{style}]{m.n_findings}[/{style}]", escape(m.note or ""))
        console.print(table)
        if not full and len(arc.members) > 20:
            console.print(f"  [dim]… {len(arc.members) - 20} más (usa --completo)[/dim]")


def print_report(
    result: ScanResult,
    console: Console | None = None,
    full_hashes: bool = False,
    detail: bool = False,
    show_all: bool = False,
) -> None:
    console = console or Console()
    full = show_all or detail
    files = result.files

    table = Table(title=f"Pepe AV — {escape(str(result.root))}", show_lines=False)
    table.add_column("Archivo", overflow="fold")
    table.add_column("Tamaño", justify="right")
    table.add_column("Tipo real")
    table.add_column("Estado")
    table.add_column("SHA-256", overflow="fold")

    rows = files
    if not show_all and len(files) > _TABLE_LIMIT:
        order = {"PELIGROSO": 0, "SOSPECHOSO": 1, "SIN CONFIRMAR": 2}
        rows = sorted((f for f in files if f.final and f.final.label in order or not f.final),
                      key=lambda f: (order.get(f.final.label, 2) if f.final else 2, -(f.final.score if f.final else 0), str(f.path)))[:_TABLE_ROWS]
    for f in rows:
        name = escape(_relative(f.path, result.root))
        if f.error:
            table.add_row(name, "-", "-", f"[red]no se pudo leer: {escape(f.error)}[/red]", "-")
            continue
        style = _status_style(f)
        sha = f.hashes.sha256 if full_hashes else f.hashes.sha256[:16] + "…"
        table.add_row(
            name, _human_size(f.size), f.filetype.description,
            f"[{style}]{_status_label(f)}[/{style}]", sha,
        )

    console.print(table)
    if len(rows) < len(files):
        console.print(f"[dim]{len(files) - len(rows)} archivo(s) no se muestran en la tabla: limpios y los menos importantes "
                      "(usa --todos o abre el informe HTML).[/dim]")

    not_clean = [f for f in files if f.final and f.final.label != "LIMPIO"]
    if not_clean:
        order = {"PELIGROSO": 0, "SOSPECHOSO": 1, "SIN CONFIRMAR": 2}
        console.print("\n[bold]Veredicto final[/bold] [dim](lo que no salió limpio; el puntaje entre paréntesis es el local)[/dim]")
        shown, hidden = _top(sorted(not_clean, key=lambda f: (order[f.final.label], str(f.path))), full)
        for f in shown:
            v = f.final
            console.print(f"  [{_FINAL_STYLE[v.label]}]{v.label}[/{_FINAL_STYLE[v.label]}] [bold]{escape(_relative(f.path, result.root))}[/bold] "
                          f"[dim]— decidió: {escape(v.filter_name)}[/dim]")
            for reason in v.reasons[:2]:
                console.print(f"    - {escape(reason)}")
            for caveat in v.caveats:
                console.print(f"    [yellow]! {escape(caveat)}[/yellow]")
        _more(console, hidden)

    decided = [f for f in files if f.filter1 and f.filter1.outcome != LIMPIO]
    decided.sort(key=lambda f: (f.filter1.outcome != CONOCIDO_PELIGROSO, -f.filter1.score, str(f.path)))
    if decided:
        console.print("\n[bold]Filtro 1: por qué no salió limpio[/bold]")
        shown, hidden = _top(decided, full)
        for f in shown:
            r = f.filter1
            console.print(f"  [{_F1_STYLE[r.outcome]}]{r.label} {r.score}[/{_F1_STYLE[r.outcome]}] "
                          f"[bold]{escape(_relative(f.path, result.root))}[/bold]")
            for reason in r.reasons if detail else r.reasons[:3]:
                console.print(f"    - {escape(reason)}")
            if not detail and len(r.reasons) > 3:
                console.print(f"    [dim]… {len(r.reasons) - 3} motivo(s) más (usa --detalle)[/dim]")
        _more(console, hidden)
    if detail:
        for f in files:
            if f.filter1 and f.filter1.outcome == LIMPIO:
                console.print(f"\n[green]LIMPIO {f.filter1.score}[/green] [bold]{escape(_relative(f.path, result.root))}[/bold]")
                for ev in f.filter1.evidence:
                    console.print(f"    + {escape(ev)}")

    consulted = [f for f in files if f.ai is not None]
    if consulted:
        console.print("\n[bold]Filtro 2: IA[/bold]")
        shown, hidden = _top(sorted(consulted, key=lambda f: (-f.filter1.score, str(f.path))), full)
        for f in shown:
            ai, d = f.ai, f.filter2
            name = escape(_relative(f.path, result.root))
            if ai.status == "ok":
                color = {"limpio": "green", "sospechoso": "yellow", "peligroso": "bold red"}[ai.verdict]
                stop = "[bold]decide[/bold]" if d.decided else "[dim]pasa al filtro 3[/dim]"
                cache = " [dim](de caché)[/dim]" if ai.cached else ""
                console.print(f"  [{color}]{ai.verdict.upper()}[/{color}] confianza {ai.confidence:.2f} · {stop}{cache} "
                              f"[bold]{name}[/bold]")
                for reason in ai.reasons[:3] if not detail else ai.reasons:
                    console.print(f"    - {escape(reason)}")
                for doubt in ai.doubts[:2] if not detail else ai.doubts:
                    console.print(f"    ? {escape(doubt)}")
            else:
                console.print(f"  [yellow]sin respuesta[/yellow] [bold]{name}[/bold]: {escape(d.note)}")
            if ai.tried_to_deceive:
                console.print("    [bold red]![/bold red] el archivo trae texto para engañar a la IA (se ignoró y cuenta como indicio)")
        _more(console, hidden)
        ok = [f for f in consulted if f.ai.status == "ok"]
        tokens = sum(f.ai.input_tokens + f.ai.output_tokens for f in ok if not f.ai.cached)
        console.print(f"  [dim]{len(ok)} de {len(consulted)} respondieron · {sum(1 for f in consulted if f.filter2.decided)} "
                      f"decididos por la IA · {tokens} tokens usados[/dim]")

    vt_files = [f for f in files if f.vt is not None]
    if vt_files:
        console.print("\n[bold]Filtro 3: VirusTotal[/bold]")
        colors = {"limpio": "green", "sospechoso": "yellow", "peligroso": "bold red", None: "yellow"}
        shown, hidden = _top(sorted(vt_files, key=lambda f: (-f.filter1.score, str(f.path))), full)
        for f in shown:
            r, d = f.vt, f.filter3
            name = escape(_relative(f.path, result.root))
            label = d.verdict.upper() if d.verdict else "SIN CONFIRMAR"
            tags = (" [dim](de caché)[/dim]" if r.cached else "") + (" [dim](subido con tu permiso)[/dim]" if r.uploaded else "")
            console.print(f"  [{colors[d.verdict]}]{label}[/{colors[d.verdict]}] [bold]{name}[/bold]{tags}")
            console.print(f"    {escape(d.note)}")
            for engine, tag in (r.flagged if detail else r.flagged[:5]):
                console.print(f"    - {escape(engine)}: {escape(tag)}")
            if not detail and len(r.flagged) > 5:
                console.print(f"    [dim]… {len(r.flagged) - 5} motor(es) más (usa --detalle)[/dim]")
            if r.link and d.verdict is not None:
                console.print(f"    [dim]{escape(r.link)}[/dim]")
        _more(console, hidden)
    if result.vt_usage:
        u = result.vt_usage
        console.print(f"  [dim]VirusTotal: {u['run']} petición(es) en esta corrida · hoy {u['day']}/{u['daily_limit']} · "
                      f"este mes {u['month']}/{u['monthly_limit']}[/dim]")
        if u["near_limit"]:
            console.print("  [yellow]Te acercas al tope de la cuota de VirusTotal: usa menos archivos por corrida o espera.[/yellow]")

    flagged = [f for f in files if f.findings]
    flagged.sort(key=lambda f: (SEVERITY_ORDER[_worst(f)], str(f.path)))
    if flagged:
        console.print("\n[bold]Alertas[/bold]")
        shown, hidden = _top(flagged, full)
        for f in shown:
            console.print(f"  [bold]{escape(_relative(f.path, result.root))}[/bold]")
            for finding in f.findings:
                style = _SEVERITY_STYLE[finding.severity]
                console.print(f"    [{style}]{finding.severity.upper():5}[/{style}] {escape(finding.message)}")
        _more(console, hidden)

    if detail:
        for f in files:
            print_details(f, result.root, console, full=full_hashes)

    errors = sum(1 for f in files if f.error)
    n_alerts = sum(len(f.findings) for f in files)
    console.print(
        f"\n{len(files)} archivo(s) analizado(s), {n_alerts} hallazgo(s) en {len(flagged)} archivo(s), "
        f"{errors} con error de lectura."
    )
    if result.skipped_links:
        console.print(f"[yellow]{len(result.skipped_links)} enlace(s) simbólico(s)/unión(es) no seguido(s).[/yellow]")
    if result.dir_errors:
        console.print(f"[yellow]{len(result.dir_errors)} carpeta(s) sin acceso.[/yellow]")
    if result.truncated:
        console.print("[yellow]Se alcanzó el tope de archivos; el resto no se analizó (usa --max-archivos).[/yellow]")
    rs, kh = result.ruleset, result.known_hashes
    if rs is not None and kh is not None:
        if rs.files_loaded == 0 and len(kh) == 0:
            console.print("[yellow]No hay firmas cargadas (ni reglas YARA ni lista de hashes): solo corre el análisis heurístico.[/yellow]")
        else:
            console.print(f"[dim]Firmas: {rs.files_loaded} archivo(s) de reglas YARA y {len(kh)} hash(es) conocidos.[/dim]")
        for err in rs.errors:
            console.print(f"[yellow]Regla YARA omitida por error: {escape(err)}[/yellow]")
        if kh.lines_ignored:
            console.print(f"[yellow]{kh.lines_ignored} línea(s) de la lista de hashes sin un hash válido.[/yellow]")
    counts = {k: sum(1 for f in files if f.filter1 and f.filter1.outcome == k) for k in LABELS}
    final_counts = {k: sum(1 for f in files if f.final and f.final.label == k) for k in ("LIMPIO", "SOSPECHOSO", "PELIGROSO", "SIN CONFIRMAR")}
    console.print(
        f"\n[bold]Filtro 1:[/bold] [green]{counts[LIMPIO]} limpio(s)[/green] · "
        f"[yellow]{counts[INDETERMINADO]} indeterminado(s)[/yellow] (pasarán al filtro 2) · "
        f"[bold red]{counts[CONOCIDO_PELIGROSO]} peligroso(s) conocido(s)[/bold red]"
    )
    if any(f.ai is None and f.filter1 and f.filter1.outcome == INDETERMINADO for f in files):
        console.print("[dim]La IA no se consultó (--sin-ia) o no estaba habilitada.[/dim]")
    elif result.ai_hint:
        console.print(f"[yellow]{escape(result.ai_hint)}[/yellow]")
    if result.vt_hint:
        console.print(f"[yellow]{escape(result.vt_hint)}[/yellow]")
    if any(f.final for f in files):
        console.print(
            f"\n[bold]Resultado final:[/bold] [green]{final_counts['LIMPIO']} limpio(s)[/green] · "
            f"[yellow]{final_counts['SOSPECHOSO']} sospechoso(s)[/yellow] · "
            f"[bold red]{final_counts['PELIGROSO']} peligroso(s)[/bold red] · "
            f"[cyan]{final_counts['SIN CONFIRMAR']} sin confirmar[/cyan]"
        )
    console.print("[dim]Pepe AV no reemplaza a Windows Defender: es una segunda y tercera opinión sobre lo que le pasas.[/dim]")
