"""Reporte HTML: un solo archivo, sin JavaScript ni recursos externos, con los tres filtros lado a lado.

Todo lo que viene de los archivos analizados (nombres, strings, mensajes de la IA y de VirusTotal) es contenido
hostil: se escapa SIEMPRE, y la página lleva una política de seguridad que prohíbe scripts, imágenes y conexiones.
El informe se guarda en la carpeta `reports/` del programa.
"""

import html
import re
from datetime import datetime
from pathlib import Path

from pepeav import __version__
from pepeav.config import Config
from pepeav.local.scoring import CONOCIDO_PELIGROSO, LIMPIO
from pepeav.pipeline import FILTER_NAMES, LABELS, LIMPIO_L, PELIGROSO_L, SIN_CONFIRMAR_L, SOSPECHOSO_L

_SHA_RE = re.compile(r"[0-9a-f]{64}")
_ORDER = {PELIGROSO_L: 0, SOSPECHOSO_L: 1, SIN_CONFIRMAR_L: 2, LIMPIO_L: 3}
_CLASS = {PELIGROSO_L: "bad", SOSPECHOSO_L: "warn", SIN_CONFIRMAR_L: "unk", LIMPIO_L: "ok"}
_SEV_CLASS = {"alto": "bad", "medio": "warn", "bajo": "low", "info": "ok"}
_MEMBER_LIMIT = 100

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2330;--muted:#667085;--line:#e3e6ec;--ok:#16794c;--okbg:#e4f5ec;--warn:#9a6700;--warnbg:#fff4d6;
--bad:#b42318;--badbg:#fde8e6;--unk:#475467;--unkbg:#eaecf0;--low:#8a6d00;--lowbg:#fff9e0}
@media (prefers-color-scheme:dark){:root{--bg:#14171d;--card:#1c2028;--text:#e8eaf0;--muted:#98a2b3;--line:#2d333f;--ok:#4ade80;--okbg:#13301f;
--warn:#fbbf24;--warnbg:#3a2d0b;--bad:#f87171;--badbg:#3b1514;--unk:#cbd5e1;--unkbg:#272d38;--low:#e4c552;--lowbg:#332c0c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}h1{margin:0 0 4px;font-size:26px}h2{margin:32px 0 12px;font-size:19px}
.muted{color:var(--muted)}.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:13px;white-space:nowrap}
.ok{color:var(--ok);background:var(--okbg)}.warn{color:var(--warn);background:var(--warnbg)}.bad{color:var(--bad);background:var(--badbg)}
.unk{color:var(--unk);background:var(--unkbg)}.low{color:var(--low);background:var(--lowbg)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px}.stat b{display:block;font-size:26px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:14px}
th{background:var(--unkbg);font-weight:600}tr:last-child td{border-bottom:none}td.num{text-align:right}
details{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:10px 0;padding:0}
summary{cursor:pointer;padding:12px 14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;list-style-position:inside}
.body{padding:4px 16px 16px;border-top:1px solid var(--line)}
.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin:12px 0}
.filter{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:var(--bg)}.filter h4{margin:0 0 6px;font-size:14px}
.filter.decided{outline:2px solid var(--muted)}ul{margin:6px 0;padding-left:20px}li{margin:2px 0}
code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;word-break:break-all}
.notice{background:var(--warnbg);color:var(--warn);border-radius:10px;padding:8px 12px;margin:8px 0}
.caveat{background:var(--warnbg);color:var(--warn);border-radius:8px;padding:6px 10px;margin:6px 0}
footer{margin-top:40px;color:var(--muted);font-size:13px}
"""


def _e(x) -> str:
    return html.escape(str(x), quote=True)


def _size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _badge(label: str, cls: str) -> str:
    return f'<span class="badge {cls}">{_e(label)}</span>'


def _ul(items, limit: int | None = None) -> str:
    items = list(items)[:limit] if limit else list(items)
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>" if items else ""


def _filter1_card(f) -> str:
    r = f.filter1
    decided = f.final.decided_by == 1
    cls = {CONOCIDO_PELIGROSO: "bad", LIMPIO: "ok"}.get(r.outcome, "unk") if r else "unk"
    body = (f'{_badge(r.label, cls)} <span class="muted">puntaje de riesgo {r.score}/100</span>'
            f'{_ul(r.reasons, 6)}' + (f'<div class="muted">Evidencia a favor:</div>{_ul(r.evidence)}' if r.evidence else "")) if r else "<p>Sin resultado.</p>"
    return f'<div class="filter{" decided" if decided else ""}"><h4>Filtro 1 · Local (sin internet){" — decidió" if decided else ""}</h4>{body}</div>'


def _filter2_card(f, config: Config) -> str:
    decided = f.final.decided_by == 2
    head = f'<h4>Filtro 2 · IA{" — decidió" if decided else ""}</h4>'
    ai = f.ai
    if ai is None:
        why = ("Ya era conocido peligroso: no hizo falta." if f.filter1 and f.filter1.outcome == CONOCIDO_PELIGROSO
               else "El filtro 1 ya pudo darlo por limpio: no hizo falta." if f.filter1 and f.filter1.outcome == LIMPIO
               else "Apagado (--sin-ia)." if not config.use_ai else "No se consultó.")
        return f'<div class="filter">{head}<p class="muted">{_e(why)}</p></div>'
    if ai.status != "ok":
        return f'<div class="filter">{head}<p>Sin respuesta: {_e(f.filter2.note if f.filter2 else ai.error or ai.status)}</p></div>'
    cls = {"limpio": "ok", "sospechoso": "warn", "peligroso": "bad"}[ai.verdict]
    deceive = '<div class="caveat">El archivo traía texto dirigido a engañar a la IA (se ignoró y cuenta como indicio).</div>' if ai.tried_to_deceive else ""
    doubts = f'<div class="muted">Dudas:</div>{_ul(ai.doubts)}' if ai.doubts else ""
    return (f'<div class="filter{" decided" if decided else ""}">{head}{_badge(ai.verdict.upper(), cls)} '
            f'<span class="muted">confianza {ai.confidence:.2f} · {_e(ai.model)}{" · de caché" if ai.cached else ""}</span>'
            f'<p class="muted">{_e(f.filter2.note)}</p>{_ul(ai.reasons)}{doubts}{deceive}</div>')


def _filter3_card(f, config: Config) -> str:
    decided = f.final.decided_by == 3
    head = f'<h4>Filtro 3 · VirusTotal (juez final){" — decidió" if decided else ""}</h4>'
    vt = f.vt
    if vt is None:
        why = ("Ya estaba decidido antes: no hizo falta." if f.final.decided_by in (1, 2)
               else "Apagado (--sin-vt)." if not config.use_vt else "No se consultó.")
        return f'<div class="filter">{head}<p class="muted">{_e(why)}</p></div>'
    d = f.filter3
    cls = {"limpio": "ok", "sospechoso": "warn", "peligroso": "bad"}.get(d.verdict, "unk")
    label = d.verdict.upper() if d.verdict else "SIN CONFIRMAR"
    tags = (" · de caché" if vt.cached else "") + (" · subido con permiso" if vt.uploaded else "")
    flagged = ("<div class=\"muted\">Motores que lo marcan:</div><ul>" + "".join(
        f"<li><b>{_e(en)}</b>: {_e(tag)}</li>" for en, tag in vt.flagged[:15]) + "</ul>") if vt.flagged else ""
    link = ""
    if vt.link and (m := _SHA_RE.search(vt.link)) and d.verdict is not None:
        link = f'<p><a href="https://www.virustotal.com/gui/file/{m.group(0)}" rel="noopener noreferrer">Ver en VirusTotal</a></p>'
    return (f'<div class="filter{" decided" if decided else ""}">{head}{_badge(label, cls)}'
            f'<span class="muted">{_e(tags)}</span><p>{_e(d.note)}</p>{flagged}{link}</div>')


def _findings_table(f) -> str:
    if not f.findings:
        return '<p class="muted">Sin hallazgos.</p>'
    rows = "".join(f'<tr><td>{_badge(x.severity.upper(), _SEV_CLASS[x.severity])}</td><td>{_e(x.message)}</td>'
                   f'<td class="mono">{_e(x.code)}</td></tr>' for x in f.findings)
    return f"<table><tr><th>Riesgo</th><th>Hallazgo</th><th>Código</th></tr>{rows}</table>"


def _technical(f, root: Path) -> str:
    h = f.hashes
    parts = [f'<p><b>Tipo real:</b> {_e(f.filetype.description)} · <b>Tamaño:</b> {_size(f.size)}</p>',
             f'<p class="mono">SHA-256: {_e(h.sha256)}<br>SHA-1: {_e(h.sha1)}<br>MD5: {_e(h.md5)}</p>']
    if f.signature:
        s = f.signature
        sig = {"valida": f"válida ({s.kind}, {s.signer})", "sin_firma": "sin firma", "alterada": "ALTERADA después de firmarse",
               "no_confiable": "no confiable", "no_verificada": "no verificada"}.get(s.status, s.status)
        parts.append(f"<p><b>Firma digital:</b> {_e(sig)}</p>")
    if f.yara or f.known_hash:
        items = ([f"Hash conocido ({f.known_hash.algorithm}): {f.known_hash.label or 'sin nombre'}"] if f.known_hash else []) + [
            f"Regla YARA {m.rule}" + (f" · familia {m.family}" if m.family else "") for m in f.yara]
        parts.append(f"<p><b>Firmas locales:</b></p>{_ul(items)}")
    if f.pe and not f.pe.parse_error:
        pe = f.pe
        rows = "".join(f"<tr><td class=\"mono\">{_e(s.name)}</td><td class=\"num\">{_size(s.raw_size)}</td><td class=\"num\">{_size(s.virtual_size)}</td>"
                       f"<td class=\"num\">{'-' if s.entropy is None else f'{s.entropy:.2f}'}</td>"
                       f"<td>{'X' if s.executable else '-'}{'W' if s.writable else '-'}</td></tr>" for s in pe.sections)
        parts.append(f"<p><b>Ejecutable:</b> {'DLL' if pe.is_dll else 'EXE'} {_e(pe.machine)}{' (.NET)' if pe.is_dotnet else ''} · "
                     f"{pe.import_count} importaciones</p><table><tr><th>Sección</th><th>En disco</th><th>En memoria</th><th>Entropía</th><th>Flags</th></tr>{rows}</table>")
    if f.archive:
        a = f.archive
        rows = "".join(f"<tr><td class=\"mono\">{_e(m.name)}</td><td class=\"num\">{_size(m.size)}</td><td>{_e(m.description or '-')}</td>"
                       f"<td class=\"num\">{m.n_findings}</td><td>{_e(m.note or '')}</td></tr>" for m in a.members[:_MEMBER_LIMIT])
        more = f'<p class="muted">… y {len(a.members) - _MEMBER_LIMIT} archivo(s) más.</p>' if len(a.members) > _MEMBER_LIMIT else ""
        parts.append(f"<p><b>Comprimido ({_e(a.format)}):</b> {len(a.members)} archivo(s)</p>"
                     f"<table><tr><th>Miembro</th><th>Tamaño</th><th>Tipo</th><th>Hallazgos</th><th>Nota</th></tr>{rows}</table>{more}")
    return "".join(parts)


def _file_section(i: int, f, root: Path, config: Config) -> str:
    name = _e(_rel(f.path, root))
    if f.final is None or f.content is None:
        err = _e(f.error or "sin resultado")
        return f'<details id="f{i}"><summary>{_badge(SIN_CONFIRMAR_L, "unk")} <b>{name}</b></summary><div class="body"><p>No se pudo analizar: {err}</p></div></details>'
    v = f.final
    caveats = "".join(f'<div class="caveat">{_e(c)}</div>' for c in v.caveats)
    return (
        f'<details id="f{i}"><summary>{_badge(v.label, _CLASS[v.label])} <b>{name}</b> '
        f'<span class="muted">{_e(f.filetype.description)} · {_size(f.size)} · decidió: {_e(v.filter_name)}</span></summary>'
        f'<div class="body"><h3>Veredicto final: {_badge(v.label, _CLASS[v.label])} <span class="muted">decidió {_e(v.filter_name)}</span></h3>'
        f'{_ul(v.reasons, 6)}{caveats}'
        f'<div class="filters">{_filter1_card(f)}{_filter2_card(f, config)}{_filter3_card(f, config)}</div>'
        f'<h4>Hallazgos del análisis local</h4>{_findings_table(f)}<h4>Datos técnicos</h4>{_technical(f, root)}</div></details>')


def build_html(result, config: Config, now: datetime | None = None) -> str:
    now = now or datetime.now()
    files = sorted(result.files, key=lambda f: (_ORDER[f.final.label] if f.final else 2, str(f.path)))
    counts = {label: sum(1 for f in result.files if f.final and f.final.label == label) for label in LABELS}
    stats = "".join(f'<div class="stat"><span class="badge {_CLASS[l]}">{l}</span><b>{counts[l]}</b></div>' for l in LABELS)
    notices = []
    if result.ruleset is not None:
        notices += [f"Regla YARA omitida por error: {e}" for e in result.ruleset.errors]
    for hint in (result.ai_hint, result.vt_hint):
        if hint:
            notices.append(hint)
    if result.truncated:
        notices.append("Se alcanzó el tope de archivos: el resto no se analizó.")
    if result.skipped_links:
        notices.append(f"{len(result.skipped_links)} enlace(s) simbólico(s) o unión(es) no se siguieron.")
    if result.dir_errors:
        notices.append(f"{len(result.dir_errors)} carpeta(s) sin acceso.")
    if result.vt_usage:
        u = result.vt_usage
        notices.append(f"VirusTotal: {u['run']} petición(es) en esta corrida · hoy {u['day']}/{u['daily_limit']} · este mes {u['month']}/{u['monthly_limit']}.")
    clean_count = counts[LIMPIO_L]
    skip_clean = clean_count > config.html_detail_clean_limit
    if skip_clean:
        notices.append(f"Con {clean_count} archivos limpios, el detalle individual se omite para que el informe sea ligero: "
                       "solo aparecen en el resumen. Lo que no salió limpio sí lleva su detalle completo.")
    detailed = {i for i, f in enumerate(files) if not (skip_clean and f.final and f.final.label == LIMPIO_L)}
    sections = "".join(_file_section(i, f, result.root, config) for i, f in enumerate(files) if i in detailed)
    rows = "".join(
        f'<tr><td>{f"<a href=\"#f{i}\">{_e(_rel(f.path, result.root))}</a>" if i in detailed else _e(_rel(f.path, result.root))}</td>'
        f'<td>{_e(f.filetype.description) if f.filetype else "-"}</td>'
        f'<td>{_badge(f.final.label, _CLASS[f.final.label]) if f.final else _badge("ERROR", "unk")}</td>'
        f'<td>{_e(f.final.filter_name) if f.final else "-"}</td><td class="num">{f.final.score if f.final else "-"}</td></tr>'
        for i, f in enumerate(files))
    return (
        '<!doctype html><html lang="es"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">'
        f'<title>Pepe AV — informe {now:%Y-%m-%d %H:%M}</title><style>{_CSS}</style></head><body><main>'
        f'<h1>Pepe AV — informe de análisis</h1><p class="muted">{_e(str(result.root))} · {now:%d/%m/%Y %H:%M} · Pepe AV {__version__}</p>'
        f'<div class="cards">{stats}</div>'
        + "".join(f'<div class="notice">{_e(n)}</div>' for n in notices)
        + f'<h2>Resumen ({len(result.files)} archivo(s))</h2>'
        + (f'<table><tr><th>Archivo</th><th>Tipo real</th><th>Veredicto final</th><th>Decidió</th><th>Puntaje local</th></tr>{rows}</table>' if rows
           else '<p class="muted">No se encontraron archivos para analizar.</p>')
        + f'<h2>Detalle por archivo</h2>{sections}'
        '<footer><p>Cada archivo pasa por tres filtros en orden y se detiene en el primero que logra un veredicto seguro: '
        '1) análisis local sin internet, 2) IA sobre el informe técnico (nunca el archivo), 3) VirusTotal como juez final. '
        'Si ninguno confirma, el resultado es SIN CONFIRMAR: nunca se inventa un limpio.</p>'
        '<p>Pepe AV es un analizador bajo demanda; <b>no reemplaza a Windows Defender</b> ni vigila el equipo en tiempo real. '
        'Los hallazgos son indicios, no una sentencia.</p></footer></main></body></html>'
    )


def write_html(result, config: Config, now: datetime | None = None) -> Path:
    now = now or datetime.now()
    out_dir = Path(config.reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"pepeav-{now:%Y%m%d-%H%M%S}.html"
    n = 1
    while path.exists():
        n += 1
        path = out_dir / f"pepeav-{now:%Y%m%d-%H%M%S}-{n}.html"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(build_html(result, config, now), encoding="utf-8")
    tmp.replace(path)
    return path
