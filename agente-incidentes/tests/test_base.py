"""Pluggable engine adapter (app/agents/base.py) with HTTP fully mocked."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import requests

from app.agents import base
from app.agents.base import LLMError

APP_DIR = Path(__file__).resolve().parent.parent / "app"


class FakeResponse:
    """Minimal stand-in for ``requests.Response``."""

    def __init__(self, status_code: int = 200, body: Any = None, headers: dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}
        self.text = "" if body is None else str(body)
        self.reason = "Reason"

    def json(self) -> Any:
        if self._body is None:
            raise ValueError("no JSON body")
        return self._body


def _completion(content: str, done_reason: str = "stop") -> dict[str, Any]:
    """Body of a non-streaming Ollama ``/api/chat`` response."""
    return {
        "model": "qwen2.5:7b-instruct",
        "message": {"role": "assistant", "content": content},
        "done": True,
        "done_reason": done_reason,
        "prompt_eval_count": 10,
        "eval_count": 5,
    }


class FakePost:
    """Scripted replacement for ``requests.post`` that records each call."""

    def __init__(self, *responses: FakeResponse | Exception) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture
def fake_post(monkeypatch: pytest.MonkeyPatch) -> FakePost:
    post = FakePost()
    monkeypatch.setattr(base.requests, "post", post)
    return post


def test_successful_completion(fake_post: FakePost) -> None:
    fake_post.responses.append(FakeResponse(body=_completion('{"ok": true}')))

    assert base.generate("system", "user", json_output=True) == '{"ok": true}'

    call = fake_post.calls[0]
    assert call["url"] == "http://localhost:11434/api/chat"
    assert "Authorization" not in (call.get("headers") or {})  # local engine: no credentials
    payload = call["json"]
    assert payload["model"] == "qwen2.5:7b-instruct"
    assert payload["messages"] == [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "user"},
    ]
    assert payload["stream"] is False
    assert payload["format"] == "json"
    assert payload["options"] == {"temperature": 0.2, "num_predict": 4096, "num_ctx": 16384}
    assert call["timeout"] > 0


def test_generic_settings_are_forwarded(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MAX_TOKENS", "1000")
    monkeypatch.setenv("LLM_TEMPERATURE", "0.7")
    monkeypatch.setenv("OLLAMA_NUM_CTX", "8192")
    fake_post.responses.append(FakeResponse(body=_completion("x")))
    base.generate("s", "u")
    assert fake_post.calls[0]["json"]["options"] == {"temperature": 0.7, "num_predict": 1000, "num_ctx": 8192}


def test_json_mode_is_opt_in(fake_post: FakePost) -> None:
    fake_post.responses.append(FakeResponse(body=_completion("texto livre")))
    base.generate("s", "u")
    assert "format" not in fake_post.calls[0]["json"]


def test_model_and_url_are_configurable(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_MODEL", "llama3.1:8b")
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:9999/")
    fake_post.responses.append(FakeResponse(body=_completion("x")))

    base.generate("s", "u")

    assert fake_post.calls[0]["url"] == "http://127.0.0.1:9999/api/chat"
    assert fake_post.calls[0]["json"]["model"] == "llama3.1:8b"
    assert base.engine_name() == "llama3.1:8b@127.0.0.1:9999"


def test_default_engine_name() -> None:
    assert base.engine_name() == "qwen2.5:7b-instruct@localhost:11434"


@pytest.mark.parametrize("url", ["localhost:11434", "ftp://localhost:11434", "http://"])
def test_invalid_url_fails_fast(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    monkeypatch.setenv("OLLAMA_URL", url)
    with pytest.raises(LLMError, match="not configured"):
        base.generate("s", "u")
    assert fake_post.calls == []


@pytest.mark.parametrize("name", ["OLLAMA_NUM_CTX"])
def test_invalid_num_ctx_fails_fast(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv(name, "muito")
    with pytest.raises(LLMError, match="not configured"):
        base.generate("s", "u")
    assert fake_post.calls == []


def test_busy_server_is_retried_honouring_retry_after(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(base, "_sleep", waits.append)
    fake_post.responses.extend(
        [FakeResponse(503, {"error": "server busy"}, {"retry-after": "2"}), FakeResponse(body=_completion("ok"))]
    )

    assert base.generate("s", "u") == "ok"
    assert len(fake_post.calls) == 2
    assert waits == [2.0]


def test_server_errors_exhaust_retries(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MAX_RETRIES", "2")
    fake_post.responses.extend([FakeResponse(500, {"error": "llama runner process has terminated"})] * 3)

    with pytest.raises(LLMError, match="500") as exc_info:
        base.generate("s", "u")
    assert "llama runner process has terminated" in str(exc_info.value)
    assert len(fake_post.calls) == 3


def test_connection_errors_are_retried_then_reported(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MAX_RETRIES", "1")
    fake_post.responses.extend([requests.ConnectionError("boom"), requests.Timeout("slow")])

    with pytest.raises(LLMError, match="unreachable") as exc_info:
        base.generate("s", "u")
    assert "ollama serve" in str(exc_info.value)  # actionable hint
    assert len(fake_post.calls) == 2


def test_missing_model_is_not_retried_and_explains_how_to_pull(fake_post: FakePost) -> None:
    fake_post.responses.append(FakeResponse(404, {"error": "model 'qwen2.5:7b-instruct' not found"}))

    with pytest.raises(LLMError) as exc_info:
        base.generate("s", "u")

    assert len(fake_post.calls) == 1
    assert "404" in str(exc_info.value)
    assert "ollama pull qwen2.5:7b-instruct" in str(exc_info.value)


def test_client_error_is_not_retried(fake_post: FakePost) -> None:
    fake_post.responses.append(FakeResponse(400, {"error": "invalid options"}))

    with pytest.raises(LLMError, match="400: invalid options"):
        base.generate("s", "u")
    assert len(fake_post.calls) == 1


def test_error_message_is_truncated(fake_post: FakePost) -> None:
    fake_post.responses.append(FakeResponse(400, {"error": "x" * 5000}))
    with pytest.raises(LLMError) as exc_info:
        base.generate("s", "u")
    assert len(str(exc_info.value)) < 400


def test_truncated_completion_is_still_returned(fake_post: FakePost, caplog: pytest.LogCaptureFixture) -> None:
    """``done_reason == "length"`` is logged; agents parse (and reject) defensively."""
    fake_post.responses.append(FakeResponse(body=_completion('{"resumo": "corta', done_reason="length")))
    assert base.generate("s", "u") == '{"resumo": "corta'
    assert "LLM_MAX_TOKENS" in caplog.text


@pytest.mark.parametrize(
    "body",
    [
        {"message": {}},
        {"foo": "bar"},
        None,
        ["not", "a", "dict"],
        _completion("   "),
        {"error": "model crashed"},
    ],
)
def test_malformed_or_empty_completion_raises(fake_post: FakePost, body: Any) -> None:
    fake_post.responses.append(FakeResponse(body=body))
    with pytest.raises(LLMError):
        base.generate("s", "u")


def test_no_other_module_knows_the_engine_provider() -> None:
    """Pluggable-engine contract: only base.py may reference the provider."""
    offenders = [
        str(path.relative_to(APP_DIR))
        for path in APP_DIR.rglob("*.py")
        if path.name != "base.py" and "ollama" in path.read_text(encoding="utf-8").lower()
    ]
    assert offenders == []


def test_no_module_still_references_the_previous_provider() -> None:
    """The Groq engine was fully replaced; no leftovers in the application code."""
    offenders = [
        str(path.relative_to(APP_DIR))
        for path in APP_DIR.rglob("*.py")
        if "groq" in path.read_text(encoding="utf-8").lower()
    ]
    assert offenders == []
