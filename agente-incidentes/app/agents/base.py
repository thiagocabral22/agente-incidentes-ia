"""Pluggable AI engine.

This is the ONLY module that knows which inference engine is in use. Every
agent talks to the model through :func:`generate`, a provider-agnostic
function that takes a system prompt and a user prompt and returns the raw
completion text. To swap engines (e.g. Groq -> a local Ollama server), rewrite
the body of :func:`generate` (and :func:`engine_name`) and keep their
signatures; nothing else in the code base needs to change.

Current implementation: Groq's OpenAI-compatible Chat Completions API.

Engine-specific environment variables (read only here):

* ``GROQ_API_KEY``  - required, never logged or echoed back.
* ``GROQ_MODEL``    - optional, defaults to ``openai/gpt-oss-20b``.
* ``GROQ_API_URL``  - optional, defaults to Groq's public endpoint. Pointing it
  to any OpenAI-compatible server (e.g. ``scripts/fake_llm_server.py``) is how
  the offline smoke test runs.
* ``GROQ_REASONING_EFFORT`` - optional (``low``/``medium``/``high``). For the
  reasoning models of the ``openai/gpt-oss`` family it defaults to ``low``: at
  the provider's default effort the model spent its whole token budget
  "thinking" and Groq's JSON mode failed (``json_validate_failed``) in the
  real end-to-end test. Not sent for other models unless set explicitly.
"""

from __future__ import annotations

import logging
import os
import re
import time
from typing import Any, Protocol
from urllib.parse import urlparse

import requests

from app.config import get_settings

logger = logging.getLogger(__name__)

_DEFAULT_API_URL = "https://api.groq.com/openai/v1/chat/completions"
_DEFAULT_MODEL = "openai/gpt-oss-20b"

# HTTP statuses worth retrying: timeouts, conflicts, rate limiting, server errors.
_RETRYABLE_STATUS = frozenset({408, 409, 429, 500, 502, 503, 504})
_MAX_BACKOFF_SECONDS = 30.0
_ORG_ID_RE = re.compile(r"\borg_[A-Za-z0-9]+")

# Indirection so tests can neutralise waiting without patching the time module.
_sleep = time.sleep


class LLMError(RuntimeError):
    """Raised when the AI engine cannot produce a completion."""


class LLMFn(Protocol):
    """Callable signature shared by :func:`generate` and test doubles."""

    def __call__(self, system_prompt: str, user_prompt: str, *, json_output: bool = False) -> str:
        """Return the model completion for the given prompts."""
        ...


def _engine_config() -> tuple[str, str, str]:
    """Return ``(api_key, model, api_url)`` from the environment."""
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    model = os.getenv("GROQ_MODEL", "").strip() or _DEFAULT_MODEL
    api_url = os.getenv("GROQ_API_URL", "").strip() or _DEFAULT_API_URL
    return api_key, model, api_url


def _reasoning_effort(model: str) -> str:
    """Reasoning effort to request, or ``""`` to omit the parameter."""
    explicit = os.getenv("GROQ_REASONING_EFFORT", "").strip().lower()
    if explicit:
        return explicit
    return "low" if model.startswith("openai/gpt-oss") else ""


def engine_name() -> str:
    """Return an opaque, human-readable identifier of the engine in use.

    It is stored with every run for auditability (``model@host``). Callers must
    treat it as an opaque string.
    """
    _, model, api_url = _engine_config()
    return f"{model}@{urlparse(api_url).netloc or api_url}"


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


def _error_details(response: requests.Response, api_key: str) -> tuple[str, str]:
    """Extract ``(error_code, message)`` from an error response, redacting secrets."""
    code = ""
    message = ""
    try:
        body = response.json()
        error = body.get("error", {}) if isinstance(body, dict) else {}
        if isinstance(error, dict):
            code = str(error.get("code") or "")
            message = str(error.get("message") or "")
    except ValueError:
        message = response.text
    message = (message or response.reason or "unknown error")[:300]
    if api_key:
        message = message.replace(api_key, "***")
    # Provider account identifiers (e.g. Groq's "org_...") must not reach API clients.
    message = _ORG_ID_RE.sub("org_***", message)
    return code, message


def generate(system_prompt: str, user_prompt: str, *, json_output: bool = False) -> str:
    """Send one chat completion request to the AI engine and return its text.

    Args:
        system_prompt: Instructions that define the agent's role.
        user_prompt: The task-specific content (data, draft, feedback...).
        json_output: Ask the engine to constrain the answer to a JSON object
            (OpenAI-style "JSON mode"; Ollama offers the same via ``format``).
            Callers must still parse defensively.

    Returns:
        The raw completion text produced by the model.

    Raises:
        LLMError: if the engine is not configured, unreachable after retries,
            or returns an error / malformed payload.
    """
    settings = get_settings()
    api_key, model, api_url = _engine_config()
    if not api_key:
        raise LLMError("AI engine is not configured: GROQ_API_KEY is empty (see .env.example).")

    payload: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": settings.llm_temperature,
        "max_tokens": settings.llm_max_tokens,
    }
    effort = _reasoning_effort(model)
    if effort:
        payload["reasoning_effort"] = effort
    if json_output:
        payload["response_format"] = {"type": "json_object"}
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    total_attempts = settings.llm_max_retries + 1
    attempt = 0
    while True:
        attempt += 1
        started = time.monotonic()
        try:
            response = requests.post(
                api_url, json=payload, headers=headers, timeout=settings.llm_timeout_seconds
            )
        except requests.RequestException as exc:
            if attempt < total_attempts:
                delay = _backoff_seconds(attempt)
                logger.warning("AI engine connection error (%s); retrying in %.1fs", type(exc).__name__, delay)
                _sleep(delay)
                continue
            raise LLMError(f"AI engine unreachable after {attempt} attempt(s): {type(exc).__name__}") from exc

        status = response.status_code
        if status in _RETRYABLE_STATUS and attempt < total_attempts:
            delay = _retry_after_seconds(response) or _backoff_seconds(attempt)
            logger.warning("AI engine returned HTTP %s; retrying in %.1fs", status, delay)
            _sleep(delay)
            continue

        if status >= 400:
            code, message = _error_details(response, api_key)
            # Groq rejects completions that are not valid JSON in JSON mode.
            # Fall back once to free-form output: agents parse defensively.
            if status == 400 and code == "json_validate_failed" and "response_format" in payload:
                logger.warning("AI engine could not honour JSON mode; retrying without it")
                payload = {key: value for key, value in payload.items() if key != "response_format"}
                continue
            raise LLMError(f"AI engine returned HTTP {status}: {message}")

        try:
            body = response.json()
            content = body["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError("AI engine returned an unexpected response format") from exc
        if not isinstance(content, str) or not content.strip():
            raise LLMError("AI engine returned an empty completion")

        usage = body.get("usage") or {}
        logger.info(
            "AI engine call ok (model=%s, attempt=%d, latency=%.0fms, prompt_tokens=%s, completion_tokens=%s)",
            model,
            attempt,
            (time.monotonic() - started) * 1000,
            usage.get("prompt_tokens", "?"),
            usage.get("completion_tokens", "?"),
        )
        return content
