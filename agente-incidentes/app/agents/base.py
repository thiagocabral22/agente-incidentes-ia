"""Pluggable AI engine.

This is the ONLY module that knows which inference engine is in use. Every
agent talks to the model through :func:`generate`, a provider-agnostic
function that takes a system prompt and a user prompt and returns the raw
completion text. To swap engines, rewrite the body of :func:`generate` (and
:func:`engine_name`) and keep their signatures; nothing else in the code base
needs to change.

Current implementation: a local Ollama server, through its native
``POST /api/chat`` endpoint (non-streaming). Running the model locally means
incident data (IPs, e-mail addresses, hostnames, indicators) never leaves the
machine, and no API key or account is involved.

Engine-specific environment variables (read only here):

* ``OLLAMA_URL``     - optional, base URL of the Ollama server, defaults to
  ``http://localhost:11434``. Pointing it to ``scripts/fake_llm_server.py`` is
  how the offline smoke test runs. (``OLLAMA_HOST`` is deliberately *not*
  used: the Ollama server reads that variable itself, without a scheme.)
* ``OLLAMA_MODEL``   - optional, defaults to ``qwen2.5:7b-instruct``.
* ``OLLAMA_NUM_CTX`` - optional context window in tokens, defaults to
  ``16384``. Ollama's own default is much smaller and would silently truncate
  prompts carrying large detections plus a previous draft and feedback.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Protocol
from urllib.parse import urlparse

import requests

from app.config import get_settings

logger = logging.getLogger(__name__)

_DEFAULT_URL = "http://localhost:11434"
_DEFAULT_MODEL = "qwen2.5:7b-instruct"
_DEFAULT_NUM_CTX = 16384

# HTTP statuses worth retrying: timeouts, conflicts, busy server, server errors.
_RETRYABLE_STATUS = frozenset({408, 409, 429, 500, 502, 503, 504})
_MAX_BACKOFF_SECONDS = 30.0
_MAX_ERROR_CHARS = 300

# Indirection so tests can neutralise waiting without patching the time module.
_sleep = time.sleep


class LLMError(RuntimeError):
    """Raised when the AI engine cannot produce a completion."""


class LLMFn(Protocol):
    """Callable signature shared by :func:`generate` and test doubles."""

    def __call__(self, system_prompt: str, user_prompt: str, *, json_output: bool = False) -> str:
        """Return the model completion for the given prompts."""
        ...


def _engine_config() -> tuple[str, str]:
    """Return ``(base_url, model)`` from the environment (not validated)."""
    base_url = (os.getenv("OLLAMA_URL", "").strip() or _DEFAULT_URL).rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "").strip() or _DEFAULT_MODEL
    return base_url, model


def _num_ctx() -> int:
    """Context window to request from the engine."""
    raw = os.getenv("OLLAMA_NUM_CTX", "").strip()
    if not raw:
        return _DEFAULT_NUM_CTX
    try:
        value = int(raw)
    except ValueError as exc:
        raise LLMError(f"AI engine is not configured: OLLAMA_NUM_CTX must be an integer, got {raw!r}.") from exc
    if value < 1:
        raise LLMError("AI engine is not configured: OLLAMA_NUM_CTX must be >= 1.")
    return value


def _validated_url(base_url: str) -> str:
    """Fail fast (before any network call) on a malformed server URL."""
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise LLMError(
            f"AI engine is not configured: OLLAMA_URL must be an http(s) URL such as {_DEFAULT_URL}, "
            f"got {base_url!r} (see .env.example)."
        )
    return base_url


def engine_name() -> str:
    """Return an opaque, human-readable identifier of the engine in use.

    It is stored with every run for auditability (``model@host``). Callers must
    treat it as an opaque string.
    """
    base_url, model = _engine_config()
    return f"{model}@{urlparse(base_url).netloc or base_url}"


def _backoff_seconds(attempt: int) -> float:
    """Exponential backoff: 1s, 2s, 4s, ... capped at ``_MAX_BACKOFF_SECONDS``."""
    return min(2.0 ** (attempt - 1), _MAX_BACKOFF_SECONDS)


def _retry_after_seconds(response: requests.Response) -> float | None:
    """Parse a numeric ``Retry-After`` header, if present."""
    raw = response.headers.get("retry-after")
    if raw is None:
        return None
    try:
        return min(max(float(raw), 0.0), _MAX_BACKOFF_SECONDS)
    except ValueError:
        return None


def _error_message(response: requests.Response) -> str:
    """Extract a short error message from an error response (``{"error": "..."}``)."""
    message = ""
    try:
        body = response.json()
        if isinstance(body, dict):
            error = body.get("error")
            message = str(error.get("message", "") if isinstance(error, dict) else error or "")
    except ValueError:
        message = response.text
    return (message or response.reason or "unknown error")[:_MAX_ERROR_CHARS]


def generate(system_prompt: str, user_prompt: str, *, json_output: bool = False) -> str:
    """Send one chat request to the AI engine and return its text.

    Args:
        system_prompt: Instructions that define the agent's role.
        user_prompt: The task-specific content (data, draft, feedback...).
        json_output: Ask the engine to constrain the answer to valid JSON
            (Ollama's ``format: "json"``). Callers must still parse defensively.

    Returns:
        The raw completion text produced by the model.

    Raises:
        LLMError: if the engine is misconfigured, unreachable after retries,
            or returns an error / malformed payload.
    """
    settings = get_settings()
    base_url, model = _engine_config()
    url = f"{_validated_url(base_url)}/api/chat"

    payload: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "options": {
            "temperature": settings.llm_temperature,
            "num_predict": settings.llm_max_tokens,
            "num_ctx": _num_ctx(),
        },
    }
    if json_output:
        payload["format"] = "json"

    total_attempts = settings.llm_max_retries + 1
    attempt = 0
    while True:
        attempt += 1
        started = time.monotonic()
        try:
            response = requests.post(url, json=payload, timeout=settings.llm_timeout_seconds)
        except requests.RequestException as exc:
            if attempt < total_attempts:
                delay = _backoff_seconds(attempt)
                logger.warning("AI engine connection error (%s); retrying in %.1fs", type(exc).__name__, delay)
                _sleep(delay)
                continue
            raise LLMError(
                f"AI engine unreachable at {base_url} after {attempt} attempt(s): {type(exc).__name__}. "
                "Is the local server running (`ollama serve`)?"
            ) from exc

        status = response.status_code
        if status in _RETRYABLE_STATUS and attempt < total_attempts:
            delay = _retry_after_seconds(response) or _backoff_seconds(attempt)
            logger.warning("AI engine returned HTTP %s; retrying in %.1fs", status, delay)
            _sleep(delay)
            continue

        if status >= 400:
            message = _error_message(response)
            if status == 404:
                message += f" (download it with `ollama pull {model}`)"
            raise LLMError(f"AI engine returned HTTP {status}: {message}")

        try:
            body = response.json()
            content = body["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError("AI engine returned an unexpected response format") from exc
        if not isinstance(content, str) or not content.strip():
            raise LLMError("AI engine returned an empty completion")

        if body.get("done_reason") == "length":
            logger.warning("AI engine stopped at the token limit; raise LLM_MAX_TOKENS if this repeats")
        logger.info(
            "AI engine call ok (model=%s, attempt=%d, latency=%.0fms, prompt_tokens=%s, completion_tokens=%s)",
            model,
            attempt,
            (time.monotonic() - started) * 1000,
            body.get("prompt_eval_count", "?"),
            body.get("eval_count", "?"),
        )
        return content
