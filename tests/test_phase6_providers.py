"""Pruebas de los proveedores de IA (Gemini, compatible con OpenAI y Claude) con transportes SIMULADOS
y con un servidor HTTP local de verdad (sin salir a internet ni gastar dinero)."""

import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from pepeav import ai_providers
from pepeav.__main__ import main
from pepeav.ai_providers import (
    GEMINI_URL, AnthropicLLM, GeminiLLM, LLMError, OpenAICompatLLM, http_post_json, make_llm, resolve_model,
    to_gemini_schema,
)
from pepeav.ai_review import RESPONSE_SCHEMA, SYSTEM_PROMPT, review_file
from pepeav.config import Config
from pepeav.local.content import analyze_content
from pepeav.local.scoring import evaluate_filter1
from pepeav.scanner import scan_path

KEY = "clave-secreta-de-prueba-123"
GOOD = json.dumps({"veredicto": "peligroso", "confianza": 0.92, "razones": ["r1"], "dudas": []})


@pytest.fixture(autouse=True)
def _sin_esperas(monkeypatch):
    monkeypatch.setattr(ai_providers, "_sleep", lambda s: None)


class FakeTransport:
    """Transporte que responde con una lista de (estado, cuerpo) o excepciones, y guarda las llamadas."""

    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, url, headers, body, timeout):
        self.calls.append({"url": url, "headers": headers, "body": body, "timeout": timeout})
        r = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(r, Exception):
            raise r
        return r


def gemini_ok(text=GOOD, finish="STOP", **extra):
    return 200, {"candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": finish}],
                 "usageMetadata": {"promptTokenCount": 900, "candidatesTokenCount": 120, "thoughtsTokenCount": 30}, **extra}


def openai_ok(text=GOOD, finish="stop", **msg):
    return 200, {"choices": [{"message": {"content": text, **msg}, "finish_reason": finish}],
                 "usage": {"prompt_tokens": 800, "completion_tokens": 100}}


# ------------------------------- Gemini ---------------------------------------


def test_gemini_la_peticion_lleva_la_clave_en_la_cabecera_y_el_esquema_en_formato_gemini():
    t = FakeTransport(gemini_ok())
    r = GeminiLLM(KEY, "gemini-3.5-flash", 30, t).complete("SISTEMA", "MENSAJE", RESPONSE_SCHEMA)
    call = t.calls[0]
    assert call["url"] == GEMINI_URL.format(model="gemini-3.5-flash") and KEY not in call["url"]
    assert call["headers"] == {"x-goog-api-key": KEY} and call["timeout"] == 30
    body = call["body"]
    assert body["systemInstruction"]["parts"][0]["text"] == "SISTEMA"
    assert body["contents"] == [{"role": "user", "parts": [{"text": "MENSAJE"}]}]
    cfg = body["generationConfig"]
    assert cfg["responseMimeType"] == "application/json" and cfg["maxOutputTokens"] >= 4096 and "temperature" not in cfg
    schema = cfg["responseSchema"]
    assert schema["type"] == "OBJECT" and schema["required"] == ["veredicto", "confianza", "razones", "dudas"]
    props = schema["properties"]
    assert props["veredicto"] == {"type": "STRING", "enum": ["limpio", "sospechoso", "peligroso"]}
    assert props["confianza"] == {"type": "NUMBER"} and props["razones"] == {"type": "ARRAY", "items": {"type": "STRING"}}
    assert "additionalProperties" not in json.dumps(schema)
    assert r.text == GOOD and r.stop == "ok" and (r.input_tokens, r.output_tokens) == (900, 150)


def test_gemini_ignora_las_partes_de_pensamiento_y_une_el_texto():
    body = {"candidates": [{"content": {"parts": [{"text": "pensando...", "thought": True}, {"text": '{"a":'}, {"text": ' 1}'}]},
                            "finishReason": "STOP"}]}
    assert GeminiLLM(KEY, "m", 30, FakeTransport((200, body))).complete("s", "u", {}).text == '{"a": 1}'


@pytest.mark.parametrize("response,stop", [
    (gemini_ok(finish="MAX_TOKENS"), "truncated"),
    (gemini_ok(finish="SAFETY"), "refusal"),
    (gemini_ok(finish="PROHIBITED_CONTENT"), "refusal"),
    ((200, {"candidates": [], "promptFeedback": {"blockReason": "SAFETY"}}), "refusal"),
    ((200, {"candidates": []}), "refusal"),
    ((200, {"candidates": [{"content": {"parts": [{"text": "x"}]}}], "promptFeedback": {"blockReason": "OTHER"}}), "refusal"),
])
def test_gemini_cortes_y_bloqueos(response, stop):
    assert GeminiLLM(KEY, "m", 30, FakeTransport(response)).complete("s", "u", {}).stop == stop


def test_gemini_el_nombre_del_modelo_no_puede_alterar_la_ruta():
    t = FakeTransport(gemini_ok())
    GeminiLLM(KEY, "../../otra/cosa", 30, t).complete("s", "u", {})
    assert "/../" not in t.calls[0]["url"] and "%2F" in t.calls[0]["url"] and t.calls[0]["url"].endswith(":generateContent")


@pytest.mark.parametrize("response,kind", [
    ((400, {"error": {"code": 400, "message": "API key not valid. Please pass a valid API key.", "status": "INVALID_ARGUMENT"}}), "auth"),
    ((401, {"error": {"message": "x"}}), "auth"),
    ((403, {"error": {"message": "permission denied"}}), "permission"),
    ((429, {"error": {"message": "quota"}}), "rate_limit"),
    ((500, {"error": {"message": "boom"}}), "server"),
    ((503, {"raw": "no disponible"}), "server"),
    ((404, {"error": {"message": "models/xyz is not found"}}), "other"),
    ((400, {"error": {"message": "Invalid JSON payload"}}), "other"),
])
def test_gemini_errores_http_se_traducen_a_tipos_conocidos(response, kind):
    t = FakeTransport(response)
    with pytest.raises(LLMError) as e:
        GeminiLLM(KEY, "m", 30, t).complete("s", "u", {})
    assert e.value.kind == kind


def test_reintenta_en_429_y_5xx_pero_no_en_errores_de_clave():
    t = FakeTransport((429, {}), (503, {}), gemini_ok())
    assert GeminiLLM(KEY, "m", 30, t).complete("s", "u", {}).text == GOOD and len(t.calls) == 3
    t = FakeTransport((429, {}))
    with pytest.raises(LLMError) as e:
        GeminiLLM(KEY, "m", 30, t).complete("s", "u", {})
    assert e.value.kind == "rate_limit" and len(t.calls) == 3  # intento inicial + 2 reintentos
    t = FakeTransport((403, {}))
    with pytest.raises(LLMError):
        GeminiLLM(KEY, "m", 30, t).complete("s", "u", {})
    assert len(t.calls) == 1


def test_reintenta_los_fallos_de_red():
    t = FakeTransport(LLMError("connection", "URLError"), gemini_ok())
    assert GeminiLLM(KEY, "m", 30, t).complete("s", "u", {}).stop == "ok" and len(t.calls) == 2
    t = FakeTransport(LLMError("connection", "URLError"))
    with pytest.raises(LLMError) as e:
        GeminiLLM(KEY, "m", 30, t).complete("s", "u", {})
    assert e.value.kind == "connection" and len(t.calls) == 2  # la red se reintenta una sola vez


def test_la_clave_nunca_aparece_en_los_mensajes_de_error():
    t = FakeTransport((404, {"error": {"message": f"modelo no existe para la clave {KEY} ok"}}))
    with pytest.raises(LLMError) as e:
        GeminiLLM(KEY, "m", 30, t).complete("s", "u", {})
    assert KEY not in str(e.value) and KEY not in e.value.user_message() and "***" in e.value.user_message()


def test_el_esquema_de_gemini_cubre_todo_el_esquema_de_respuesta():
    out = to_gemini_schema(RESPONSE_SCHEMA)
    assert out["propertyOrdering"] == ["veredicto", "confianza", "razones", "dudas"]
    assert to_gemini_schema({"type": "boolean"}) == {"type": "BOOLEAN"}


# ------------------------------- compatible con OpenAI --------------------------


def test_openai_compat_la_peticion():
    t = FakeTransport(openai_ok())
    r = OpenAICompatLLM(KEY, "llama-3.3-70b", "https://api.groq.com/openai/v1/", 40, t).complete("SIS", "MSG", RESPONSE_SCHEMA)
    call = t.calls[0]
    assert call["url"] == "https://api.groq.com/openai/v1/chat/completions" and KEY not in call["url"]
    assert call["headers"] == {"Authorization": f"Bearer {KEY}"}
    assert call["body"]["model"] == "llama-3.3-70b" and call["body"]["response_format"] == {"type": "json_object"}
    assert call["body"]["messages"] == [{"role": "system", "content": "SIS"}, {"role": "user", "content": "MSG"}]
    assert "temperature" not in call["body"]
    assert r.text == GOOD and r.stop == "ok" and (r.input_tokens, r.output_tokens) == (800, 100)


@pytest.mark.parametrize("response,stop", [
    (openai_ok(finish="length"), "truncated"),
    (openai_ok(finish="content_filter"), "refusal"),
    (openai_ok(refusal="no puedo ayudar"), "refusal"),
    ((200, {"choices": []}), "refusal"),
    ((200, {"choices": [{"message": {"content": None}, "finish_reason": "stop"}]}), "ok"),
])
def test_openai_compat_cortes_y_bloqueos(response, stop):
    assert OpenAICompatLLM(KEY, "m", "https://x.test/v1", 30, FakeTransport(response)).complete("s", "u", {}).stop == stop


@pytest.mark.parametrize("status,kind", [(401, "auth"), (403, "permission"), (429, "rate_limit"), (502, "server"), (422, "other")])
def test_openai_compat_errores_http(status, kind):
    with pytest.raises(LLMError) as e:
        OpenAICompatLLM(KEY, "m", "https://x.test/v1", 30, FakeTransport((status, {"error": {"message": "x"}}))).complete("s", "u", {})
    assert e.value.kind == kind


# ------------------------------- transporte HTTP real (servidor local) ---------


class _Handler(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append({"path": self.path, "headers": dict(self.headers), "body": json.loads(body)})
        if self.path == "/redirige":
            self.send_response(302)
            self.send_header("Location", "https://otro.invalid/robar")
            self.end_headers()
            return
        status = 429 if self.path == "/limite" else 200
        out = json.dumps({"ok": True} if status == 200 else {"error": {"message": "limite"}}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


@pytest.fixture
def servidor():
    _Handler.seen = []
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_transporte_real_envia_json_y_cabeceras(servidor):
    status, data = http_post_json(servidor + "/v1", {"x-goog-api-key": KEY}, {"hola": "mundo"}, 10)
    assert (status, data) == (200, {"ok": True})
    seen = _Handler.seen[0]
    headers = {k.lower(): v for k, v in seen["headers"].items()}  # los nombres de cabecera no distinguen mayúsculas
    assert seen["body"] == {"hola": "mundo"} and headers["x-goog-api-key"] == KEY
    assert headers["content-type"] == "application/json"


def test_transporte_real_devuelve_los_errores_http_sin_lanzar(servidor):
    assert http_post_json(servidor + "/limite", {}, {}, 10)[0] == 429


def test_transporte_real_no_sigue_redirecciones(servidor):
    status, _ = http_post_json(servidor + "/redirige", {"Authorization": "Bearer " + KEY}, {}, 10)
    assert status == 302 and len(_Handler.seen) == 1  # no reenvió la clave a otro sitio


def test_transporte_real_solo_https_salvo_localhost():
    for url in ("http://example.com/x", "file:///etc/passwd", "ftp://x/y", "gopher://x"):
        with pytest.raises(LLMError) as e:
            http_post_json(url, {}, {}, 5)
        assert e.value.kind == "other"


def test_transporte_real_sin_servidor_es_error_de_conexion():
    with pytest.raises(LLMError) as e:
        http_post_json("http://127.0.0.1:9/nada", {}, {}, 3)
    assert e.value.kind == "connection"


def test_gemini_de_punta_a_punta_con_servidor_local(servidor, monkeypatch):
    monkeypatch.setattr(ai_providers, "GEMINI_URL", servidor + "/modelos/{model}:generateContent")
    # Un servidor que devuelve una respuesta de Gemini válida:
    monkeypatch.setattr(_Handler, "do_POST", _gemini_post)
    r = GeminiLLM(KEY, "gemini-x", 10).complete(SYSTEM_PROMPT, "mensaje", RESPONSE_SCHEMA)
    assert r.stop == "ok" and json.loads(r.text)["veredicto"] == "peligroso"


def _gemini_post(self):
    length = int(self.headers["Content-Length"])
    self.rfile.read(length)
    out = json.dumps(gemini_ok()[1]).encode()
    self.send_response(200)
    self.send_header("Content-Length", str(len(out)))
    self.end_headers()
    self.wfile.write(out)


# ------------------------------- Claude ---------------------------------------------


class FakeSDK:
    def __init__(self, result):
        self.result, self.calls, self.messages = result, [], self

    def create(self, **kw):
        self.calls.append(kw)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _sdk_reply(text=GOOD, stop="end_turn"):
    return SimpleNamespace(stop_reason=stop, content=[SimpleNamespace(type="text", text=text)],
                           usage=SimpleNamespace(input_tokens=1000, output_tokens=100))


def test_claude_parametros_validos_para_sonnet_5_5():
    sdk = FakeSDK(_sdk_reply())
    r = AnthropicLLM(sdk, "claude-sonnet-5-5", "medium").complete(SYSTEM_PROMPT, "msg", RESPONSE_SCHEMA)
    kw = sdk.calls[0]
    assert kw["model"] == "claude-sonnet-5-5" and kw["system"] == SYSTEM_PROMPT and kw["max_tokens"] >= 4000
    assert kw["output_config"]["effort"] == "medium" and kw["output_config"]["format"]["type"] == "json_schema"
    assert not {"temperature", "top_p", "top_k", "thinking", "tool_choice", "tools"} & set(kw)  # Sonnet 5.5 los rechaza
    assert kw["messages"] == [{"role": "user", "content": "msg"}]  # sin prefill
    assert r.text == GOOD and (r.input_tokens, r.output_tokens) == (1000, 100)


def test_claude_traduce_excepciones_y_cortes():
    import anthropic
    import httpx2

    def err(cls, status):
        return cls("x", response=httpx2.Response(status, request=httpx2.Request("POST", "https://a.test")), body=None)

    for exc, kind in ((err(anthropic.AuthenticationError, 401), "auth"), (err(anthropic.PermissionDeniedError, 403), "permission"),
                      (err(anthropic.RateLimitError, 429), "rate_limit"), (err(anthropic.InternalServerError, 500), "server"),
                      (anthropic.APIConnectionError(request=httpx2.Request("POST", "https://a.test")), "connection")):
        with pytest.raises(LLMError) as e:
            AnthropicLLM(FakeSDK(exc), "m").complete("s", "u", {})
        assert e.value.kind == kind
    assert AnthropicLLM(FakeSDK(_sdk_reply(stop="refusal")), "m").complete("s", "u", {}).stop == "refusal"
    assert AnthropicLLM(FakeSDK(_sdk_reply(stop="max_tokens")), "m").complete("s", "u", {}).stop == "truncated"


# ------------------------------- fábrica y configuración ----------------------------


def test_modelos_por_defecto_segun_el_proveedor():
    assert resolve_model(Config()) == "gemini-3.5-flash-lite"
    assert resolve_model(replace(Config(), ai_provider="anthropic")) == "claude-sonnet-5-5"
    assert resolve_model(replace(Config(), ai_provider="openai")) == "gpt-4o-mini"
    assert resolve_model(replace(Config(), ai_model="otro")) == "otro"


def test_make_llm_elige_el_proveedor():
    g = make_llm(Config(), "k")
    assert isinstance(g, GeminiLLM) and g.model == "gemini-3.5-flash-lite"
    o = make_llm(replace(Config(), ai_provider="openai", ai_base_url="https://api.groq.com/openai/v1", ai_model="llama-3.3-70b-versatile"), "k")
    assert isinstance(o, OpenAICompatLLM) and o._url == "https://api.groq.com/openai/v1/chat/completions"
    assert isinstance(make_llm(replace(Config(), ai_provider="anthropic"), "k"), AnthropicLLM)
    with pytest.raises(ValueError):
        make_llm(replace(Config(), ai_provider="inventado"), "k")


def test_review_file_funciona_de_punta_a_punta_con_gemini_simulado():
    content = analyze_content("foto.jpg", b"MZ" + b"\0" * 100, Config(ai_cache=False))
    f1 = evaluate_filter1(content, None, True)
    t = FakeTransport(gemini_ok())
    r = review_file(content, f1, None, Config(ai_cache=False), GeminiLLM(KEY, "gemini-x", 30, t))
    assert r.status == "ok" and r.verdict == "peligroso" and r.model == "gemini-x"
    assert KEY not in json.dumps(t.calls[0]["body"]) and KEY not in t.calls[0]["url"]


def test_cli_acepta_proveedor_modelo_y_url(tmp_path, capsys):
    (tmp_path / "p.exe").write_bytes(b"MZ" + b"\0" * 100)
    assert main([str(tmp_path), "--sin-firmas", "--proveedor", "anthropic", "--modelo", "claude-sonnet-5-5"]) == 0
    assert "ANTHROPIC_API_KEY" in " ".join(capsys.readouterr().out.split())
    assert main([str(tmp_path), "--sin-firmas", "--proveedor", "openai", "--ia-url", "https://api.groq.com/openai/v1"]) == 0
    assert "AI_API_KEY" in " ".join(capsys.readouterr().out.split())
    with pytest.raises(SystemExit):
        main([str(tmp_path), "--proveedor", "inventado"])
