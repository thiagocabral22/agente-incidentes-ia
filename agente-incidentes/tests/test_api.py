"""REST API tests with FastAPI's TestClient (AI engine mocked)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.agents.base import LLMError
from app.config import get_settings
from app.main import create_app
from tests.conftest import FakeEngine, bruteforce_draft, load_example, phishing_draft, review_json


@pytest.fixture
def engine(monkeypatch: pytest.MonkeyPatch) -> FakeEngine:
    """Replace the real engine function for the whole app."""
    fake = FakeEngine()
    monkeypatch.setattr("app.agents.base.generate", fake)
    return fake


@pytest.fixture
def client() -> Iterator[TestClient]:
    """App bound to the temporary DB configured by the autouse fixture."""
    with TestClient(create_app(get_settings())) as test_client:
        yield test_client


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_generate_phishing_report_and_fetch_it(client: TestClient, engine: FakeEngine) -> None:
    engine.redator.append(json.dumps(phishing_draft()))
    engine.revisor.append(review_json(True))

    response = client.post("/incidentes/gerar", json=load_example("exemplo_phishing.json"))

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["aprovado_final"] is True
    assert body["relatorio_final"]["severidade"] == "alta"
    assert body["entrada"]["tipo"] == "phishing"
    assert len(body["tentativas"]) == 1

    fetched = client.get(f"/incidentes/{body['id']}")
    assert fetched.status_code == 200
    assert fetched.json() == body

    listing = client.get("/incidentes")
    assert listing.status_code == 200
    assert [item["id"] for item in listing.json()] == [body["id"]]
    assert listing.json()[0]["severidade_final"] == "alta"


def test_generate_bruteforce_with_one_rejection(client: TestClient, engine: FakeEngine) -> None:
    engine.redator.extend([json.dumps(bruteforce_draft(severidade="média")), json.dumps(bruteforce_draft())])
    engine.revisor.extend(
        [review_json(False, ["Houve login bem-sucedido; a severidade deveria ser crítica."]), review_json(True)]
    )

    response = client.post("/incidentes/gerar", json=load_example("exemplo_bruteforce.json"))

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["aprovado_final"] is True
    assert [t["aprovado"] for t in body["tentativas"]] == [False, True]
    assert body["tentativas"][0]["revisao_ia"]["problemas"]
    assert body["relatorio_final"]["severidade"] == "crítica"


def test_unknown_run_returns_404(client: TestClient) -> None:
    response = client.get("/incidentes/00000000-0000-4000-8000-000000000000")
    assert response.status_code == 404


def test_malformed_run_id_returns_422(client: TestClient) -> None:
    assert client.get("/incidentes/1%20OR%201=1").status_code == 422


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(tipo="ransomware"),
        lambda p: p.update(dados={}),
        lambda p: p.pop("timestamp"),
        lambda p: p.update(timestamp="ontem à noite"),
        lambda p: p.update(fonte=""),
        lambda p: p.update(dados={"blob": "x" * 40_000}),
    ],
    ids=["tipo-invalido", "dados-vazio", "sem-timestamp", "timestamp-invalido", "fonte-vazia", "dados-grande"],
)
def test_invalid_input_returns_422(client: TestClient, engine: FakeEngine, mutate: Any) -> None:
    payload = load_example("exemplo_bruteforce.json")
    mutate(payload)
    response = client.post("/incidentes/gerar", json=payload)
    assert response.status_code == 422
    assert engine.calls == [], "invalid input must never reach the AI engine"


def test_engine_failure_returns_502_and_keeps_audit_trail(client: TestClient, engine: FakeEngine) -> None:
    engine.redator.append(LLMError("AI engine returned HTTP 503: over capacity"))

    response = client.post("/incidentes/gerar", json=load_example("exemplo_bruteforce.json"))

    assert response.status_code == 502
    detail = response.json()["detail"]
    assert "503" in detail["erro"]
    stored = client.get(f"/incidentes/{detail['execucao_id']}")
    assert stored.status_code == 200
    assert stored.json()["aprovado_final"] is False


def test_unconfigured_engine_returns_502_without_network(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real ``base.generate`` (not mocked) fails fast when the engine URL is invalid."""
    monkeypatch.setenv("OLLAMA_URL", "nao-e-uma-url")
    response = client.post("/incidentes/gerar", json=load_example("exemplo_phishing.json"))
    assert response.status_code == 502
    assert "not configured" in response.json()["detail"]["erro"]
