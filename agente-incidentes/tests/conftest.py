"""Shared fixtures and test doubles.

No test may reach the network or use the real API key: an autouse fixture
replaces the key with a dummy value, points the database to a temporary file
and makes every ``requests`` call raise.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import requests

from app.agents.redator import REDATOR_SYSTEM_PROMPT
from app.agents.revisor import REVISOR_SYSTEM_PROMPT
from app.models import DetectionInput

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """Isolate every test from the network, the real .env and the real DB."""
    monkeypatch.setenv("GROQ_API_KEY", "test-key-not-real")
    for name in (
        "GROQ_API_URL",
        "GROQ_MODEL",
        "GROQ_REASONING_EFFORT",
        "MAX_ATTEMPTS",
        "LLM_MAX_TOKENS",
        "LLM_MAX_RETRIES",
        "LLM_TEMPERATURE",
        "LLM_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "test.db"))

    def _network_disabled(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("Network access is disabled in tests")

    monkeypatch.setattr(requests.sessions.Session, "request", _network_disabled)
    monkeypatch.setattr("app.agents.base._sleep", lambda _seconds: None)
    yield


# --------------------------------------------------------------------------- #
# Input fixtures
# --------------------------------------------------------------------------- #
def load_example(name: str) -> dict[str, Any]:
    """Load one of the example detection payloads as a dict."""
    return json.loads((EXAMPLES_DIR / name).read_text(encoding="utf-8"))


@pytest.fixture
def bruteforce_input() -> DetectionInput:
    """Brute-force detection from ``examples/exemplo_bruteforce.json``."""
    return DetectionInput.model_validate(load_example("exemplo_bruteforce.json"))


@pytest.fixture
def phishing_input() -> DetectionInput:
    """Phishing detection from ``examples/exemplo_phishing.json``."""
    return DetectionInput.model_validate(load_example("exemplo_phishing.json"))


def bruteforce_draft(**overrides: Any) -> dict[str, Any]:
    """A draft that is fully grounded in ``exemplo_bruteforce.json``."""
    draft: dict[str, Any] = {
        "resumo": (
            "O IP 203.0.113.77 realizou 1247 tentativas de login SSH malsucedidas contra "
            "srv-web-01.empresa-exemplo.com.br em cerca de 22 minutos. Em seguida houve um login "
            "bem-sucedido com o usuário deploy, o que indica provável comprometimento da conta."
        ),
        "indicadores": [
            "203.0.113.77",
            "srv-web-01.empresa-exemplo.com.br",
            "deploy",
            "tentativas_falhas: 1247",
            "2026-11-15T03:26:58Z",
        ],
        "severidade": "crítica",
        "justificativa_severidade": "O ataque de força bruta resultou em acesso bem-sucedido à conta deploy.",
        "acoes_recomendadas": [
            "Bloquear o IP 203.0.113.77 no firewall de borda e no fail2ban.",
            "Desabilitar a conta deploy e rotacionar suas credenciais imediatamente.",
            "Auditar a sessão SSH iniciada em 2026-11-15T03:26:58Z em srv-web-01.",
        ],
    }
    draft.update(overrides)
    return draft


def phishing_draft(**overrides: Any) -> dict[str, Any]:
    """A draft that is fully grounded in ``exemplo_phishing.json``."""
    draft: dict[str, Any] = {
        "resumo": (
            "Um e-mail de phishing que se passa pela Microsoft foi entregue a "
            "financeiro@empresa-exemplo.com.br a partir de um domínio registrado há 3 dias. "
            "A mensagem falhou em SPF, DKIM e DMARC e direciona para um formulário de captura de credenciais."
        ),
        "indicadores": [
            "no-reply@secure-m1crosoft-verify.com",
            "hxxps://secure-m1crosoft-verify[.]com/login/office365/verify?user=financeiro",
            "198.51.100.23",
            "spf: fail",
            "autenticacao.dmarc: fail",
            "regras_acionadas: SPF_FAIL, DKIM_FAIL",
        ],
        "severidade": "alta",
        "justificativa_severidade": "Há coleta ativa de credenciais e a mensagem chegou à caixa de entrada.",
        "acoes_recomendadas": [
            "Remover a mensagem de todas as caixas de entrada e bloquear o domínio secure-m1crosoft-verify.com.",
            "Bloquear http://203.0.113.45/o365/sessao.php no proxy web.",
            "Verificar se o usuário financeiro acessou o link e, se sim, redefinir a senha e revogar sessões.",
        ],
    }
    draft.update(overrides)
    return draft


def review_json(aprovado: bool, problemas: list[str] | None = None, sugestoes: list[str] | None = None) -> str:
    """Serialize a reviewer completion."""
    return json.dumps({"aprovado": aprovado, "problemas": problemas or [], "sugestoes": sugestoes or []})


# --------------------------------------------------------------------------- #
# Fake AI engine
# --------------------------------------------------------------------------- #
@dataclass
class EngineCall:
    """One recorded call to the fake engine."""

    system_prompt: str
    user_prompt: str
    json_output: bool


@dataclass
class FakeEngine:
    """Drop-in replacement for ``app.agents.base.generate``.

    Completions are scripted per agent (routed by system prompt). A scripted
    ``Exception`` instance is raised instead of returned. An unexpected extra
    call fails the test.
    """

    redator: list[str | Exception] = field(default_factory=list)
    revisor: list[str | Exception] = field(default_factory=list)
    calls: list[EngineCall] = field(default_factory=list)

    def __call__(self, system_prompt: str, user_prompt: str, *, json_output: bool = False) -> str:
        self.calls.append(EngineCall(system_prompt, user_prompt, json_output))
        if system_prompt == REDATOR_SYSTEM_PROMPT:
            queue, role = self.redator, "Redator"
        elif system_prompt == REVISOR_SYSTEM_PROMPT:
            queue, role = self.revisor, "Revisor"
        else:  # pragma: no cover - defensive
            raise AssertionError("Unknown system prompt")
        if not queue:
            raise AssertionError(f"Unexpected extra call to the {role} agent")
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    @property
    def redator_calls(self) -> list[EngineCall]:
        """Calls made by the Redator agent."""
        return [c for c in self.calls if c.system_prompt == REDATOR_SYSTEM_PROMPT]

    @property
    def revisor_calls(self) -> list[EngineCall]:
        """Calls made by the AI layer of the Revisor agent."""
        return [c for c in self.calls if c.system_prompt == REVISOR_SYSTEM_PROMPT]
