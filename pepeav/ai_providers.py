"""Proveedores de IA intercambiables para el filtro 2: Gemini, cualquier API compatible con OpenAI
(Groq, OpenRouter, Mistral, DeepSeek, OpenAI, Ollama local...) y Claude.

Todos reciben lo mismo (prompt de sistema + mensaje + esquema JSON) y devuelven un `LLMReply` con el
texto; los fallos salen como `LLMError` con un tipo conocido. Gemini y los compatibles con OpenAI se
llaman con la biblioteca estándar (sin dependencias nuevas). La clave viaja SIEMPRE en una cabecera,
nunca en la URL, no se siguen redirecciones (para no reenviarla a otro sitio) y nunca se escribe en los
mensajes de error.
"""

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from pepeav.config import Config

PROVIDERS = ("gemini", "openai", "anthropic")
DEFAULT_MODELS = {"gemini": "gemini-3.5-flash-lite", "openai": "gpt-4o-mini", "anthropic": "claude-sonnet-5-5"}
KEY_ENV_NAMES = {
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "openai": ("AI_API_KEY", "OPENAI_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY"),
    "anthropic": ("ANTHROPIC_API_KEY",),
}
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
_RETRY_STATUSES = (429, 500, 502, 503, 504)
_sleep = time.sleep  # se reemplaza en las pruebas


class LLMError(Exception):
    """Fallo de un proveedor. `kind`: auth | permission | rate_limit | connection | server | other."""

    def __init__(self, kind: str, detail: str = ""):
        super().__init__(detail or kind)
        self.kind, self.detail = kind, detail

    def user_message(self) -> str:
        return {
            "auth": "clave de API inválida (revisa la clave del proveedor)",
            "permission": "la clave no tiene permiso para este modelo",
            "rate_limit": "límite de uso de la API alcanzado",
            "connection": "no hay conexión con la API",
        }.get(self.kind, self.detail or "error de la API")


@dataclass(frozen=True)
class LLMReply:
    text: str
    stop: str = "ok"  # ok | refusal | truncated
    input_tokens: int = 0
    output_tokens: int = 0


class LLMClient(Protocol):
    model: str

    def complete(self, system: str, user: str, schema: dict) -> LLMReply: ...


# --- transporte HTTP --------------------------------------------------------------

Transport = Callable[[str, dict, dict, float], tuple[int, object]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - no seguir redirecciones
        return None


def _check_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    loopback = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and loopback):
        raise LLMError("other", "la dirección de la API debe ser https (o http solo en localhost)")


def http_post_json(url: str, headers: dict, body: dict, timeout: float) -> tuple[int, object]:
    """POST con JSON; devuelve (estado HTTP, cuerpo ya interpretado). Lanza LLMError('connection') si no hay red."""
    _check_url(url)
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json", **headers})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read(8_000_000)
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read(200_000)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise LLMError("connection", type(e).__name__) from None
    try:
        return status, json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return status, {"raw": raw.decode("utf-8", errors="replace")[:300]}


def _error_for(status: int, payload: object, secret: str) -> LLMError:
    msg = ""
    if isinstance(payload, dict):
        err = payload.get("error")
        msg = str(err.get("message", "")) if isinstance(err, dict) else str(err or payload.get("raw", ""))
    msg = msg.replace(secret, "***")[:100] if secret else msg[:100]
    if status == 401 or (status == 400 and "api key" in msg.lower()):
        return LLMError("auth")
    if status == 403:
        return LLMError("permission")
    if status == 429:
        return LLMError("rate_limit")
    if status >= 500:
        return LLMError("server", f"error de la API ({status})")
    return LLMError("other", f"la API rechazó la consulta ({status}): {msg}" if msg else f"la API rechazó la consulta ({status})")


def _post(transport: Transport, url: str, headers: dict, body: dict, timeout: float, secret: str,
          retries: int = 2) -> object:
    """POST con reintentos para 429/5xx (hasta 2) y red/tiempo agotado (1). Devuelve el cuerpo si el estado es 2xx."""
    for attempt in range(retries + 1):
        try:
            status, payload = transport(url, headers, body, timeout)
            if 200 <= status < 300:
                return payload
            error = _error_for(status, payload, secret)
            retryable = status in _RETRY_STATUSES
        except LLMError as e:
            # Un fallo de red o un tiempo agotado se reintenta una sola vez (esperar de más no ayuda).
            error, retryable = e, e.kind == "connection" and attempt < 1
        if not retryable or attempt == retries:
            raise error
        _sleep(2**attempt)
    raise AssertionError("inalcanzable")


# --- Gemini -------------------------------------------------------------------------

_GEMINI_TYPES = {"object": "OBJECT", "string": "STRING", "number": "NUMBER", "array": "ARRAY", "boolean": "BOOLEAN"}


def to_gemini_schema(schema: dict) -> dict:
    """JSON Schema -> el subconjunto OpenAPI que acepta `responseSchema` (tipos en mayúsculas, sin additionalProperties)."""
    out: dict = {}
    if "type" in schema:
        out["type"] = _GEMINI_TYPES[schema["type"]]
    if "enum" in schema:
        out["enum"] = list(schema["enum"])
    if "properties" in schema:
        out["properties"] = {k: to_gemini_schema(v) for k, v in schema["properties"].items()}
        out["propertyOrdering"] = list(schema["properties"])
    if "required" in schema:
        out["required"] = list(schema["required"])
    if "items" in schema:
        out["items"] = to_gemini_schema(schema["items"])
    return out


class GeminiLLM:
    def __init__(self, api_key: str, model: str, timeout: float = 90.0, transport: Transport = http_post_json):
        self._key, self.model, self._timeout, self._transport = api_key, model, timeout, transport

    def complete(self, system: str, user: str, schema: dict) -> LLMReply:
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": to_gemini_schema(schema),
                "maxOutputTokens": 8192,  # los modelos que "piensan" gastan parte aquí
            },
        }
        url = GEMINI_URL.format(model=urllib.parse.quote(self.model, safe=""))
        data = _post(self._transport, url, {"x-goog-api-key": self._key}, body, self._timeout, self._key)
        if not isinstance(data, dict):
            raise LLMError("other", "respuesta inesperada de la API")
        usage = data.get("usageMetadata") or {}
        tokens = {"input_tokens": int(usage.get("promptTokenCount") or 0),
                  "output_tokens": int(usage.get("candidatesTokenCount") or 0) + int(usage.get("thoughtsTokenCount") or 0)}
        if (data.get("promptFeedback") or {}).get("blockReason"):
            return LLMReply("", "refusal", **tokens)
        candidates = data.get("candidates") or []
        if not candidates:
            return LLMReply("", "refusal", **tokens)
        cand = candidates[0]
        parts = (cand.get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if isinstance(p, dict) and not p.get("thought"))
        reason = str(cand.get("finishReason", "STOP"))
        if reason == "MAX_TOKENS":
            return LLMReply(text, "truncated", **tokens)
        if reason not in ("STOP", "FINISH_REASON_UNSPECIFIED"):
            return LLMReply(text, "refusal", **tokens)  # SAFETY, RECITATION, PROHIBITED_CONTENT...
        return LLMReply(text, "ok", **tokens)


# --- Compatible con OpenAI (Groq, OpenRouter, Mistral, DeepSeek, OpenAI, Ollama...) ----


class OpenAICompatLLM:
    def __init__(self, api_key: str, model: str, base_url: str, timeout: float = 90.0,
                 transport: Transport = http_post_json):
        self._key, self.model, self._timeout, self._transport = api_key, model, timeout, transport
        self._url = base_url.rstrip("/") + "/chat/completions"

    def complete(self, system: str, user: str, schema: dict) -> LLMReply:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {"type": "json_object"},  # el más aceptado; el esquema se valida a mano
        }
        data = _post(self._transport, self._url, {"Authorization": f"Bearer {self._key}"}, body, self._timeout, self._key)
        if not isinstance(data, dict):
            raise LLMError("other", "respuesta inesperada de la API")
        usage = data.get("usage") or {}
        tokens = {"input_tokens": int(usage.get("prompt_tokens") or 0), "output_tokens": int(usage.get("completion_tokens") or 0)}
        choices = data.get("choices") or []
        if not choices:
            return LLMReply("", "refusal", **tokens)
        msg = choices[0].get("message") or {}
        text = msg.get("content") or ""
        finish = choices[0].get("finish_reason")
        if msg.get("refusal") or finish == "content_filter":
            return LLMReply("", "refusal", **tokens)
        return LLMReply(text, "truncated" if finish == "length" else "ok", **tokens)


# --- Claude ---------------------------------------------------------------------------


class AnthropicLLM:
    def __init__(self, sdk_client, model: str, effort: str = "medium"):
        self._client, self.model, self._effort = sdk_client, model, effort

    def complete(self, system: str, user: str, schema: dict) -> LLMReply:
        import anthropic

        try:
            r = self._client.messages.create(
                model=self.model, max_tokens=6000, system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": self._effort, "format": {"type": "json_schema", "schema": {**schema}}},
            )
        except anthropic.AuthenticationError:
            raise LLMError("auth") from None
        except anthropic.PermissionDeniedError:
            raise LLMError("permission") from None
        except anthropic.RateLimitError:
            raise LLMError("rate_limit") from None
        except anthropic.APIConnectionError:
            raise LLMError("connection") from None
        except anthropic.APIStatusError as e:
            raise LLMError("server", f"error de la API ({e.status_code})") from None
        usage = getattr(r, "usage", None)
        tokens = {"input_tokens": getattr(usage, "input_tokens", 0) or 0, "output_tokens": getattr(usage, "output_tokens", 0) or 0}
        stop = getattr(r, "stop_reason", None)
        text = next((b.text for b in r.content if getattr(b, "type", "") == "text"), "")
        if stop == "refusal":
            return LLMReply("", "refusal", **tokens)
        return LLMReply(text, "truncated" if stop == "max_tokens" else "ok", **tokens)


# --- fábrica ----------------------------------------------------------------------------


def resolve_model(config: Config) -> str:
    if config.ai_provider not in DEFAULT_MODELS:
        raise ValueError(f"proveedor de IA desconocido: {config.ai_provider!r} (usa uno de {', '.join(PROVIDERS)})")
    return config.ai_model or DEFAULT_MODELS[config.ai_provider]


def key_env_names(config: Config) -> tuple[str, ...]:
    if config.ai_provider not in KEY_ENV_NAMES:
        raise ValueError(f"proveedor de IA desconocido: {config.ai_provider!r} (usa uno de {', '.join(PROVIDERS)})")
    return (config.ai_key_env,) if config.ai_key_env else KEY_ENV_NAMES[config.ai_provider]


def make_llm(config: Config, api_key: str) -> LLMClient:
    model = resolve_model(config)
    if config.ai_provider == "gemini":
        return GeminiLLM(api_key, model, config.ai_timeout_seconds)
    if config.ai_provider == "openai":
        return OpenAICompatLLM(api_key, model, config.ai_base_url, config.ai_timeout_seconds)
    if config.ai_provider == "anthropic":
        import anthropic

        return AnthropicLLM(anthropic.Anthropic(api_key=api_key, timeout=config.ai_timeout_seconds, max_retries=2),
                            model, config.ai_effort)
    raise ValueError(f"proveedor de IA desconocido: {config.ai_provider!r}")


def endpoint(config: Config) -> tuple[str, int]:
    """(host, puerto) del servicio de IA elegido, para comprobar la conexión antes de consultar."""
    if config.ai_provider == "gemini":
        return "generativelanguage.googleapis.com", 443
    if config.ai_provider == "anthropic":
        return "api.anthropic.com", 443
    parts = urllib.parse.urlsplit(config.ai_base_url)
    return parts.hostname or "localhost", parts.port or (443 if parts.scheme == "https" else 80)
