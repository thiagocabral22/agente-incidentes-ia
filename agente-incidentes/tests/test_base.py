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


def _completion(content: str) -> dict[str, Any]:
    return {"choices": [{"message": {"role": "assistant", "content": content}}], "usage": {"prompt_tokens": 10}}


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
    assert call["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert call["headers"]["Authorization"] == "Bearer test-key-not-real"
    assert call["json"]["model"] == "openai/gpt-oss-20b"
    assert call["json"]["messages"] == [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "user"},
    ]
    assert call["json"]["response_format"] == {"type": "json_object"}
    assert call["json"]["max_tokens"] == 4096
    assert call["json"]["reasoning_effort"] == "low"  # default model is a reasoning model
    assert call["timeout"] > 0


def test_reasoning_effort_override(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_REASONING_EFFORT", "Medium")
    monkeypatch.setenv("LLM_MAX_TOKENS", "1000")
    fake_post.responses.append(FakeResponse(body=_completion("x")))
    base.generate("s", "u")
    assert fake_post.calls[0]["json"]["reasoning_effort"] == "medium"
    assert fake_post.calls[0]["json"]["max_tokens"] == 1000


def test_json_mode_is_opt_in(fake_post: FakePost) -> None:
    fake_post.responses.append(FakeResponse(body=_completion("texto livre")))
    base.generate("s", "u")
    assert "response_format" not in fake_post.calls[0]["json"]


def test_model_and_url_are_configurable(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_MODEL", "outro-modelo")
    monkeypatch.setenv("GROQ_API_URL", "http://127.0.0.1:9999/v1/chat/completions")
    fake_post.responses.append(FakeResponse(body=_completion("x")))

    base.generate("s", "u")

    assert fake_post.calls[0]["json"]["model"] == "outro-modelo"
    assert "reasoning_effort" not in fake_post.calls[0]["json"]  # only for reasoning models
    assert base.engine_name() == "outro-modelo@127.0.0.1:9999"


def test_missing_api_key_fails_fast(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "")
    with pytest.raises(LLMError, match="not configured"):
        base.generate("s", "u")
    assert fake_post.calls == []


def test_rate_limit_is_retried_honouring_retry_after(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(base, "_sleep", waits.append)
    fake_post.responses.extend(
        [FakeResponse(429, {"error": {"message": "rate limit"}}, {"retry-after": "2"}), FakeResponse(body=_completion("ok"))]
    )

    assert base.generate("s", "u") == "ok"
    assert len(fake_post.calls) == 2
    assert waits == [2.0]


def test_server_errors_exhaust_retries(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MAX_RETRIES", "2")
    fake_post.responses.extend([FakeResponse(503, {"error": {"message": "over capacity"}})] * 3)

    with pytest.raises(LLMError, match="503"):
        base.generate("s", "u")
    assert len(fake_post.calls) == 3


def test_connection_errors_are_retried_then_reported(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MAX_RETRIES", "1")
    fake_post.responses.extend([requests.ConnectionError("boom"), requests.Timeout("slow")])

    with pytest.raises(LLMError, match="unreachable"):
        base.generate("s", "u")
    assert len(fake_post.calls) == 2


def test_client_error_is_not_retried_and_secret_is_redacted(fake_post: FakePost) -> None:
    fake_post.responses.append(FakeResponse(401, {"error": {"message": "Invalid API Key test-key-not-real"}}))

    with pytest.raises(LLMError) as exc_info:
        base.generate("s", "u")

    assert len(fake_post.calls) == 1
    assert "401" in str(exc_info.value)
    assert "test-key-not-real" not in str(exc_info.value)


def test_provider_account_id_is_redacted(fake_post: FakePost, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MAX_RETRIES", "0")
    message = "Rate limit reached in organization `org_01abcDEF234` on tokens per minute (TPM)"
    fake_post.responses.append(FakeResponse(429, {"error": {"message": message}}))

    with pytest.raises(LLMError) as exc_info:
        base.generate("s", "u")

    assert "org_01abcDEF234" not in str(exc_info.value)
    assert "org_***" in str(exc_info.value)


def test_json_mode_failure_falls_back_to_free_text(fake_post: FakePost) -> None:
    fake_post.responses.extend(
        [
            FakeResponse(400, {"error": {"message": "Failed to generate JSON", "code": "json_validate_failed"}}),
            FakeResponse(body=_completion('{"a": 1}')),
        ]
    )

    assert base.generate("s", "u", json_output=True) == '{"a": 1}'
    assert "response_format" in fake_post.calls[0]["json"]
    assert "response_format" not in fake_post.calls[1]["json"]


@pytest.mark.parametrize("body", [{"choices": []}, {"foo": "bar"}, None, _completion("   ")])
def test_malformed_or_empty_completion_raises(fake_post: FakePost, body: Any) -> None:
    fake_post.responses.append(FakeResponse(body=body))
    with pytest.raises(LLMError):
        base.generate("s", "u")


def test_no_other_module_knows_the_engine_provider() -> None:
    """Pluggable-engine contract: only base.py may reference the provider."""
    offenders = [
        str(path.relative_to(APP_DIR))
        for path in APP_DIR.rglob("*.py")
        if path.name != "base.py" and "groq" in path.read_text(encoding="utf-8").lower()
    ]
    assert offenders == []
