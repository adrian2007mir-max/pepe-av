"""Filtro 3: VirusTotal, el juez final (API v3, plan gratuito: 4 consultas/minuto, 500/día).

Orden de consulta para cada archivo que llega aquí:
  1. Por hash (`GET /files/{sha256}`): no sube nada.
  2. Si VirusTotal no lo conoce, se PIDE PERMISO al usuario (lo subido queda disponible para VirusTotal y sus
     socios de seguridad). Solo con un sí explícito se sube (hasta 32 MB directo; hasta 650 MB con `upload_url`),
     sin enviar el nombre real del archivo, y se espera el análisis.
Cuidado con la cuota: limitador local de 4/min con espera, contadores diario y mensual en `data/quota.json`,
caché por hash (`data/cache/vt/`), tope de archivos por corrida y manejo de 429 sin perder el resto del análisis.
La clave viaja en una cabecera, nunca en la URL ni en mensajes de error.
"""

import http.client
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from pepeav.ai_providers import _check_url, _NoRedirect
from pepeav.config import Config

VT_KEY_NAMES = ("VT_API_KEY", "VIRUSTOTAL_API_KEY")
GUI_URL = "https://www.virustotal.com/gui/file/{sha256}"

# Estados del resultado de la consulta
ENCONTRADO = "encontrado"  # VirusTotal ya conocía el hash
SUBIDO = "subido"  # no lo conocía, se subió con permiso y terminó el análisis
ANALISIS_PENDIENTE = "analisis_pendiente"  # se subió pero el análisis no terminó a tiempo
NO_CONOCIDO = "no_conocido"  # VirusTotal no lo conoce
SIN_PERMISO = "sin_permiso"  # no lo conoce y el usuario no autorizó subirlo
DEMASIADO_GRANDE = "demasiado_grande"  # no lo conoce y supera el tope de subida
CUOTA = "cuota_agotada"
ERROR = "error"
NO_DISPONIBLE = "no_disponible"  # no hay clave
OMITIDO = "omitido"  # fuera del tope de archivos por corrida

_ENGINE_KEYS = ("malicious", "suspicious", "undetected", "harmless")
ConfirmUpload = Callable[[str, int], bool]


class VtError(Exception):
    """kind: auth | forbidden | quota | quota_local | rate_limit | not_found | server | connection | other."""

    def __init__(self, kind: str, detail: str = ""):
        super().__init__(detail or kind)
        self.kind, self.detail = kind, detail

    def user_message(self) -> str:
        return {
            "auth": "VirusTotal rechazó la clave (revisa VT_API_KEY)",
            "forbidden": "la clave de VirusTotal no tiene permiso para esta consulta",
            "quota": "se agotó la cuota de VirusTotal",
            "quota_local": self.detail or "se alcanzó el tope local de consultas",
            "rate_limit": "VirusTotal pide ir más despacio (demasiadas consultas por minuto)",
            "connection": "no hay conexión con VirusTotal",
        }.get(self.kind, self.detail or "error de VirusTotal")


@dataclass(frozen=True)
class VtResult:
    status: str
    stats: dict = field(default_factory=dict)  # malicious, suspicious, undetected, harmless, timeout...
    flagged: tuple = ()  # ((motor, etiqueta), ...) de los motores que lo marcan; DATOS NO CONFIABLES
    last_analysis_date: int | None = None
    link: str | None = None
    cached: bool = False
    uploaded: bool = False
    error: str | None = None

    @property
    def engines(self) -> int:
        return sum(int(self.stats.get(k, 0) or 0) for k in _ENGINE_KEYS)

    @property
    def malicious(self) -> int:
        return int(self.stats.get("malicious", 0) or 0)


@dataclass(frozen=True)
class Filter3Decision:
    verdict: str | None  # limpio | sospechoso | peligroso | None (sin confirmar)
    note: str


# --- transporte HTTP --------------------------------------------------------------

Transport = Callable[[str, dict, float], tuple[int, object]]
Uploader = Callable[[str, dict, Path, float], tuple[int, object]]


def _parse_body(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return {"raw": raw.decode("utf-8", errors="replace")[:300]}


def http_get_json(url: str, headers: dict, timeout: float) -> tuple[int, object]:
    try:
        _check_url(url)
    except Exception:  # noqa: BLE001 - LLMError de ai_providers
        raise VtError("other", "la dirección de VirusTotal debe ser https") from None
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as resp:
            return resp.status, _parse_body(resp.read(8_000_000))
    except urllib.error.HTTPError as e:
        return e.code, _parse_body(e.read(200_000))
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise VtError("connection", type(e).__name__) from None


def _safe_upload_name(path: Path) -> str:
    """No se manda el nombre real (puede contener datos personales): solo 'muestra' y la extensión."""
    ext = path.suffix.lower()
    return "muestra" + (ext if ext[1:].isalnum() and len(ext) <= 9 else "")


def upload_multipart(url: str, headers: dict, path: Path, timeout: float) -> tuple[int, object]:
    """Sube el archivo por bloques (sin cargarlo entero en memoria) como multipart/form-data."""
    try:
        _check_url(url)
    except Exception:  # noqa: BLE001
        raise VtError("other", "la dirección de subida debe ser https") from None
    parts = urllib.parse.urlsplit(url)
    boundary = "pepeav" + uuid.uuid4().hex
    head = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{_safe_upload_name(path)}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    conn_cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parts.hostname, parts.port, timeout=timeout)
    try:
        size = path.stat().st_size
        conn.putrequest("POST", (parts.path or "/") + (f"?{parts.query}" if parts.query else ""))
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        conn.putheader("Content-Length", str(len(head) + size + len(tail)))
        conn.endheaders()
        conn.send(head)
        with open(path, "rb") as f:
            while chunk := f.read(1024 * 1024):
                conn.send(chunk)
        conn.send(tail)
        resp = conn.getresponse()
        return resp.status, _parse_body(resp.read(8_000_000))
    except (OSError, http.client.HTTPException) as e:
        raise VtError("connection", type(e).__name__) from None
    finally:
        conn.close()


def _error_for(status: int, payload: object) -> VtError:
    code, message = "", ""
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        code, message = str(payload["error"].get("code", "")), str(payload["error"].get("message", ""))
    if status == 404:
        return VtError("not_found")
    if status == 401 or code in ("WrongCredentialsError", "AuthenticationRequiredError"):
        return VtError("auth")
    if status == 403:
        return VtError("forbidden")
    if status == 429:
        quota = code == "QuotaExceededError" or "quota" in message.lower()
        return VtError("quota" if quota else "rate_limit")
    if status >= 500:
        return VtError("server", f"error de VirusTotal ({status})")
    return VtError("other", f"VirusTotal rechazó la consulta ({status}){': ' + message[:80] if message else ''}")


# --- cuota, limitador y caché --------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class QuotaTracker:
    """Cuenta las peticiones del día y del mes (UTC, como VirusTotal) en un archivo local."""

    def __init__(self, path: Path, daily_limit: int, monthly_limit: int, now: Callable[[], datetime] = _utcnow):
        self.path, self.daily_limit, self.monthly_limit, self._now = Path(path), daily_limit, monthly_limit, now
        self.spent_this_run = 0

    def _load(self) -> dict:
        today = self._now()
        day, month = today.strftime("%Y-%m-%d"), today.strftime("%Y-%m")
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError
        except (OSError, ValueError):
            data = {}
        d = {"day": data.get("day"), "day_count": data.get("day_count", 0), "month": data.get("month"),
             "month_count": data.get("month_count", 0)}
        for k in ("day_count", "month_count"):
            if not isinstance(d[k], int) or d[k] < 0:
                d[k] = 0
        if d["day"] != day:
            d["day"], d["day_count"] = day, 0
        if d["month"] != month:
            d["month"], d["month_count"] = month, 0
        return d

    def _save(self, d: dict) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(d), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass  # sin poder guardar, igual se respeta el límite durante esta corrida

    def usage(self) -> tuple[int, int]:
        d = self._load()
        return d["day_count"], d["month_count"]

    def can_spend(self) -> tuple[bool, str]:
        day, month = self.usage()
        if day >= self.daily_limit:
            return False, f"se llegó al tope diario de {self.daily_limit} consultas a VirusTotal"
        if month >= self.monthly_limit:
            return False, f"se llegó al tope mensual de {self.monthly_limit} consultas a VirusTotal"
        return True, ""

    def spend(self) -> None:
        d = self._load()
        d["day_count"] += 1
        d["month_count"] += 1
        self.spent_this_run += 1
        self._save(d)

    def exhaust_day(self) -> None:
        """VirusTotal dijo que la cuota se acabó: se marca el día como agotado aunque la cuenta local dijera menos."""
        d = self._load()
        d["day_count"] = max(d["day_count"], self.daily_limit)
        self._save(d)

    def snapshot(self) -> dict:
        day, month = self.usage()
        return {"day": day, "daily_limit": self.daily_limit, "month": month, "monthly_limit": self.monthly_limit,
                "run": self.spent_this_run,
                "near_limit": day >= 0.9 * self.daily_limit or month >= 0.9 * self.monthly_limit}


class RateLimiter:
    """Como máximo `per_minute` peticiones en cualquier ventana de 60 s: espera si hace falta."""

    def __init__(self, per_minute: int = 4, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep, on_wait: Callable[[float], None] | None = None):
        self.per_minute, self._clock, self._sleep, self._on_wait = per_minute, clock, sleep, on_wait
        self._stamps: deque[float] = deque()

    def acquire(self) -> None:
        now = self._clock()
        while self._stamps and now - self._stamps[0] >= 60:
            self._stamps.popleft()
        if len(self._stamps) >= self.per_minute:
            wait = self._stamps[0] + 60 - now + 0.5
            if self._on_wait:
                self._on_wait(wait)
            self._sleep(wait)
            now = self._clock()
            while self._stamps and now - self._stamps[0] >= 60:
                self._stamps.popleft()
        self._stamps.append(now)


class VtCache:
    """Resultado por hash en `data/cache/vt/<sha256>.json`: nunca se consulta dos veces lo mismo."""

    def __init__(self, directory: Path, days: int, negative_hours: int, now: Callable[[], float] = time.time):
        self.dir, self.days, self.negative_hours, self._now = Path(directory), days, negative_hours, now

    def _file(self, sha256: str) -> Path:
        return self.dir / f"{sha256}.json"

    def get(self, sha256: str) -> VtResult | None:
        try:
            d = json.loads(self._file(sha256).read_text(encoding="utf-8"))
            age = self._now() - float(d["fetched_at"])
            if d.get("found"):
                if age > self.days * 86400:
                    return None
                return VtResult(ENCONTRADO if not d.get("uploaded") else SUBIDO, d["stats"], tuple(tuple(x) for x in d["flagged"]),
                                d.get("last_analysis_date"), GUI_URL.format(sha256=sha256), cached=True, uploaded=bool(d.get("uploaded")))
            if age > self.negative_hours * 3600:
                return None
            return VtResult(NO_CONOCIDO, cached=True)
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def put(self, sha256: str, result: VtResult | None) -> None:
        """`None` guarda "VirusTotal no lo conoce" (caché corta)."""
        d = {"fetched_at": self._now(), "found": result is not None}
        if result is not None:
            d.update(stats=result.stats, flagged=[list(x) for x in result.flagged],
                     last_analysis_date=result.last_analysis_date, uploaded=result.uploaded)
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            self._file(sha256).write_text(json.dumps(d), encoding="utf-8")
        except OSError:
            pass


# --- cliente -------------------------------------------------------------------------


def _parse_report(stats: object, results: object, date: object, sha256: str, **extra) -> VtResult:
    stats = {k: int(v) for k, v in (stats or {}).items() if isinstance(v, int) and not isinstance(v, bool)} if isinstance(stats, dict) else {}
    flagged = []
    if isinstance(results, dict):
        for engine, r in results.items():
            if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious"):
                flagged.append((r["category"] != "malicious", str(engine)[:40], str(r.get("result") or r["category"])[:60]))
    flagged.sort()
    return VtResult(extra.pop("status", ENCONTRADO), stats, tuple((e, label) for _, e, label in flagged[:15]),
                    date if isinstance(date, int) else None, GUI_URL.format(sha256=sha256), **extra)


class VirusTotalClient:
    def __init__(self, api_key: str, config: Config, *, transport: Transport = http_get_json,
                 uploader: Uploader = upload_multipart, quota: QuotaTracker | None = None,
                 limiter: RateLimiter | None = None, cache: VtCache | None = None,
                 sleep: Callable[[float], None] = time.sleep, on_wait: Callable[[float], None] | None = None):
        self._key, self.config, self._transport, self._uploader, self._sleep = api_key, config, transport, uploader, sleep
        self.quota = quota or QuotaTracker(Path(config.data_dir) / "quota.json", config.vt_daily_limit, config.vt_monthly_limit)
        self.limiter = limiter or RateLimiter(config.vt_per_minute, sleep=sleep, on_wait=on_wait)
        self.cache = cache or VtCache(Path(config.data_dir) / "cache" / "vt", config.vt_cache_days, config.vt_negative_cache_hours)
        self.fatal: VtResult | None = None  # tras una clave inválida o una cuota agotada no se insiste
        self._errors_in_a_row = 0

    # -- peticiones ------------------------------------------------------------

    def _headers(self) -> dict:
        return {"x-apikey": self._key, "accept": "application/json"}

    def _spend(self) -> None:
        ok, why = self.quota.can_spend()
        if not ok:
            raise VtError("quota_local", why)
        self.limiter.acquire()
        self.quota.spend()

    def _send(self, send: Callable[[], tuple[int, object]]) -> tuple[int, object]:
        """Una petición con cuota y limitador, reintentando 429 por minuto (espera 60 s) y 5xx/red (una vez)."""
        rate_retries, server_retries = 2, 1
        while True:
            self._spend()
            try:
                status, payload = send()
                err = None if 200 <= status < 300 or status == 404 else _error_for(status, payload)
            except VtError as e:
                status, payload, err = 0, None, e
            if err is None:
                return status, payload
            if err.kind == "rate_limit" and rate_retries > 0:
                rate_retries -= 1
                self._sleep(60)
            elif err.kind in ("server", "connection") and server_retries > 0:
                server_retries -= 1
                self._sleep(5)
            else:
                raise err

    def _get(self, url: str) -> tuple[int, object]:
        return self._send(lambda: self._transport(url, self._headers(), self.config.vt_timeout_seconds))

    def _lookup(self, sha256: str) -> VtResult | None:
        status, payload = self._get(f"{self.config.vt_base_url}/files/{sha256}")
        if status == 404:
            return None
        attrs = (payload.get("data") or {}).get("attributes") or {} if isinstance(payload, dict) else {}
        stats = attrs.get("last_analysis_stats") or {}
        if not stats:  # VirusTotal conoce el hash pero nunca lo analizó
            return None
        return _parse_report(stats, attrs.get("last_analysis_results"), attrs.get("last_analysis_date"), sha256)

    # -- subida ---------------------------------------------------------------------

    def _upload_and_wait(self, sha256: str, path: Path, size: int) -> VtResult:
        base = self.config.vt_base_url
        url = f"{base}/files"
        if size > self.config.vt_direct_upload_max_bytes:
            _, payload = self._get(f"{base}/files/upload_url")
            url = str((payload or {}).get("data", "")) if isinstance(payload, dict) else ""
            if not url:
                raise VtError("other", "VirusTotal no entregó la dirección de subida")
        _, payload = self._send(lambda: self._uploader(url, self._headers(), path, max(self.config.vt_timeout_seconds, 120.0)))
        analysis_id = ((payload or {}).get("data") or {}).get("id") if isinstance(payload, dict) else None
        if not analysis_id:
            raise VtError("other", "VirusTotal no confirmó la subida")
        waited = 0.0
        while True:
            _, payload = self._get(f"{base}/analyses/{urllib.parse.quote(str(analysis_id), safe='')}")
            attrs = ((payload or {}).get("data") or {}).get("attributes") or {} if isinstance(payload, dict) else {}
            if attrs.get("status") == "completed":
                result = _parse_report(attrs.get("stats"), attrs.get("results"), attrs.get("date"), sha256,
                                       status=SUBIDO, uploaded=True)
                self.cache.put(sha256, result)
                return result
            if waited >= self.config.vt_analysis_timeout_seconds:
                return VtResult(ANALISIS_PENDIENTE, link=GUI_URL.format(sha256=sha256), uploaded=True,
                                error="el análisis en VirusTotal no terminó a tiempo; vuelve a consultar más tarde")
            self._sleep(self.config.vt_poll_seconds)
            waited += self.config.vt_poll_seconds

    # -- punto de entrada -------------------------------------------------------------

    def check(self, sha256: str, path: Path | None, size: int, confirm_upload: ConfirmUpload | None = None,
              network: bool = True) -> VtResult:
        sha = sha256.lower()
        cached = None if self.config.vt_refresh else self.cache.get(sha)
        if cached is not None and cached.status != NO_CONOCIDO:
            return cached
        if not network:
            return VtResult(OMITIDO, error=f"tope de {self.config.vt_max_files} archivos por corrida")
        if self.fatal is not None:
            return self.fatal
        try:
            if cached is None:  # (si el caché dice "no lo conoce", se ahorra la consulta pero se vuelve a pedir permiso)
                found = self._lookup(sha)
                if found is not None:
                    self.cache.put(sha, found)
                    self._errors_in_a_row = 0
                    return found
                self.cache.put(sha, None)
            self._errors_in_a_row = 0
            if size > self.config.vt_upload_max_bytes:
                return VtResult(DEMASIADO_GRANDE, link=GUI_URL.format(sha256=sha),
                                error=f"VirusTotal no lo conoce y pesa más de {self.config.vt_upload_max_bytes >> 20} MB: no se puede subir")
            if path is None or confirm_upload is None or not confirm_upload(path.name, size):
                return VtResult(SIN_PERMISO, error="VirusTotal no conoce este archivo y no se autorizó subirlo")
            return self._upload_and_wait(sha, path, size)
        except VtError as e:
            return self._fail(e)

    def _fail(self, e: VtError) -> VtResult:
        if e.kind in ("auth", "forbidden"):
            self.fatal = VtResult(ERROR, error=e.user_message())
            return self.fatal
        if e.kind in ("quota", "quota_local"):
            if e.kind == "quota":
                self.quota.exhaust_day()
            self.fatal = VtResult(CUOTA, error=e.user_message())
            return self.fatal
        if e.kind == "connection":  # ya se reintentó una vez: sin conexión no tiene sentido seguir
            self.fatal = VtResult(ERROR, error=f"{e.user_message()}; se deja de consultar")
            return self.fatal
        self._errors_in_a_row += 1
        result = VtResult(ERROR, error=e.user_message())
        if self._errors_in_a_row >= 3:
            self.fatal = VtResult(ERROR, error=f"{e.user_message()} (varios fallos seguidos: se deja de consultar)")
        return result


def get_vt_key(config: Config) -> str | None:
    from pepeav.keys import read_secret

    return read_secret(VT_KEY_NAMES, config.env_file)


# --- interpretación --------------------------------------------------------------------

_STATUS_NOTES = {
    NO_CONOCIDO: "VirusTotal no conoce este archivo: sin confirmar.",
    SIN_PERMISO: "VirusTotal no conoce este archivo y no se autorizó subirlo: sin confirmar.",
    DEMASIADO_GRANDE: "VirusTotal no conoce este archivo y es demasiado grande para subirlo: sin confirmar.",
    ANALISIS_PENDIENTE: "Se subió a VirusTotal pero el análisis no terminó a tiempo: sin confirmar.",
    CUOTA: "Cuota de VirusTotal agotada: sin confirmar.",
    ERROR: "No se pudo consultar VirusTotal: sin confirmar.",
    NO_DISPONIBLE: "No hay clave de VirusTotal: sin confirmar.",
    OMITIDO: "Quedó fuera del tope de consultas a VirusTotal de esta corrida: pendiente de confirmar.",
}


def decide_vt(result: VtResult, config: Config) -> Filter3Decision:
    if result.status not in (ENCONTRADO, SUBIDO):
        note = _STATUS_NOTES.get(result.status, "Sin resultado de VirusTotal.")
        return Filter3Decision(None, f"{note}{' (' + result.error + ')' if result.error and result.status in (ERROR, CUOTA) else ''}")
    total, bad = result.engines, result.malicious
    if total < config.vt_min_engines:
        return Filter3Decision(None, f"VirusTotal respondió con solo {total} motores: resultado no concluyente.")
    if bad == 0:
        return Filter3Decision("limpio", f"0 de {total} motores de VirusTotal lo marcan como malicioso.")
    if bad < config.vt_malicious_threshold:
        return Filter3Decision("sospechoso", f"{bad} de {total} motores lo marcan: probable falso positivo (revisa cuáles y qué dicen).")
    return Filter3Decision("peligroso", f"{bad} de {total} motores de VirusTotal lo marcan como malicioso.")
