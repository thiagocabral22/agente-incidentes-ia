"""Application configuration.

Settings are read from environment variables, optionally loaded from a local
``.env`` file (see ``.env.example``). Only *generic* settings live here.
Engine-specific settings (API key, model name, endpoint) are read exclusively
by :mod:`app.agents.base`, so that swapping the AI engine never touches this
module.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent

# Load .env once, at import time. Variables already present in the process
# environment take precedence over the file (python-dotenv default), which is
# what allows tests and CI to inject their own values.
load_dotenv(PROJECT_ROOT / ".env")


def _env_int(name: str, default: int) -> int:
    """Read an integer environment variable, falling back to ``default``."""
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}") from exc


def _env_float(name: str, default: float) -> float:
    """Read a float environment variable, falling back to ``default``."""
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be a number, got {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    """Immutable bag of generic application settings."""

    db_path: Path
    max_attempts: int
    log_level: str
    llm_timeout_seconds: float
    llm_temperature: float
    llm_max_retries: int
    llm_max_tokens: int


def get_settings() -> Settings:
    """Build a :class:`Settings` snapshot from the current environment.

    It is evaluated on every call (instead of cached) so tests can change the
    environment with ``monkeypatch`` and get fresh values.
    """
    db_path = Path(os.getenv("DB_PATH", "data/incidentes.db"))
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path

    max_attempts = _env_int("MAX_ATTEMPTS", 3)
    if max_attempts < 1:
        raise ValueError("MAX_ATTEMPTS must be >= 1")

    return Settings(
        db_path=db_path,
        max_attempts=max_attempts,
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        llm_timeout_seconds=_env_float("LLM_TIMEOUT_SECONDS", 60.0),
        llm_temperature=_env_float("LLM_TEMPERATURE", 0.2),
        llm_max_retries=max(0, _env_int("LLM_MAX_RETRIES", 3)),
        llm_max_tokens=max(1, _env_int("LLM_MAX_TOKENS", 4096)),
    )
