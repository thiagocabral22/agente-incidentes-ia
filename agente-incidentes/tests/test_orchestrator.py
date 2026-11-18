"""Write -> check -> review loop, with the AI engine mocked."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.agents.base import LLMError
from app.models import DetectionInput
from app.orchestrator import EngineFailureError, Orchestrator
from app.storage import RunStorage
from tests.conftest import FakeEngine, bruteforce_draft, review_json


@pytest.fixture
def storage(tmp_path: Path) -> RunStorage:
    return RunStorage(tmp_path / "runs.db")


def _orchestrator(engine: FakeEngine, storage: RunStorage | None = None, max_attempts: int = 3) -> Orchestrator:
    return Orchestrator(storage, max_attempts=max_attempts, llm=engine)


def test_approved_on_first_attempt(bruteforce_input: DetectionInput, storage: RunStorage) -> None:
    engine = FakeEngine(redator=[json.dumps(bruteforce_draft())], revisor=[review_json(True)])

    result = _orchestrator(engine, storage).run(bruteforce_input)

    assert result.aprovado_final is True
    assert result.motivo is None
    assert len(result.tentativas) == 1
    assert result.relatorio_final is not None
    assert result.relatorio_final.severidade == "crítica"
    assert result.relatorio_final.tentativa == 1
    assert len(engine.calls) == 2
    assert all(call.json_output for call in engine.calls)


def test_one_rejection_then_approval(bruteforce_input: DetectionInput, storage: RunStorage) -> None:
    """Required scenario: the AI reviewer rejects once, the Redator fixes it, then approval."""
    generic = bruteforce_draft(acoes_recomendadas=["Investigar o incidente.", "Monitorar o ambiente."])
    fixed = bruteforce_draft()
    engine = FakeEngine(
        redator=[json.dumps(generic), json.dumps(fixed)],
        revisor=[
            review_json(
                False,
                problemas=["As ações recomendadas são genéricas demais."],
                sugestoes=["Cite o IP a bloquear e a conta a desabilitar."],
            ),
            review_json(True),
        ],
    )

    result = _orchestrator(engine, storage).run(bruteforce_input)

    # Outcome
    assert result.aprovado_final is True
    assert [t.aprovado for t in result.tentativas] == [False, True]
    assert result.relatorio_final is not None
    assert result.relatorio_final.tentativa == 2
    assert result.relatorio_final.acoes_recomendadas == fixed["acoes_recomendadas"]

    # History: both layers recorded for both attempts
    first, second = result.tentativas
    assert first.checklist.aprovado and first.revisao_ia is not None and not first.revisao_ia.aprovado
    assert second.checklist.aprovado and second.revisao_ia is not None and second.revisao_ia.aprovado

    # Feedback loop: second Redator prompt carries the reviewer feedback and the previous draft
    assert len(engine.redator_calls) == 2 and len(engine.revisor_calls) == 2
    retry_prompt = engine.redator_calls[1].user_prompt
    assert "As ações recomendadas são genéricas demais." in retry_prompt
    assert "Cite o IP a bloquear e a conta a desabilitar." in retry_prompt
    assert "<rascunho_anterior>" in retry_prompt and "Investigar o incidente." in retry_prompt
    assert "<rascunho_anterior>" not in engine.redator_calls[0].user_prompt

    # Persistence: the stored run is identical to the returned one
    assert storage.get(result.id) == result


def test_checklist_failure_skips_ai_review(bruteforce_input: DetectionInput) -> None:
    hallucinated = bruteforce_draft(indicadores=["203.0.113.77", "198.51.100.200"])
    engine = FakeEngine(
        redator=[json.dumps(hallucinated), json.dumps(bruteforce_draft())],
        revisor=[review_json(True)],
    )

    result = _orchestrator(engine).run(bruteforce_input)

    assert result.aprovado_final is True
    first = result.tentativas[0]
    assert not first.checklist.aprovado
    assert first.revisao_ia is None, "the AI reviewer must not run when the checklist fails"
    assert first.relatorio is None
    assert len(engine.revisor_calls) == 1  # only for the second (valid) draft
    assert "198.51.100.200" in engine.redator_calls[1].user_prompt


def test_gives_up_after_max_attempts(bruteforce_input: DetectionInput) -> None:
    engine = FakeEngine(
        redator=[json.dumps(bruteforce_draft(resumo=f"Resumo versão {i}.")) for i in range(1, 4)],
        revisor=[review_json(False, problemas=[f"Problema {i}"]) for i in range(1, 4)],
    )

    result = _orchestrator(engine).run(bruteforce_input)

    assert result.aprovado_final is False
    assert len(result.tentativas) == 3
    assert result.motivo is not None and "3 tentativa(s)" in result.motivo and "Problema 3" in result.motivo
    # Returns the last report (it passed the checklist, so it is grounded)
    assert result.relatorio_final == result.tentativas[-1].relatorio
    assert result.relatorio_final is not None and result.relatorio_final.resumo == "Resumo versão 3."
    assert len(engine.calls) == 6


def test_never_returns_a_report_that_failed_the_checklist(bruteforce_input: DetectionInput) -> None:
    hallucinated = json.dumps(bruteforce_draft(indicadores=["192.0.2.99"]))
    engine = FakeEngine(redator=[hallucinated] * 3)

    result = _orchestrator(engine).run(bruteforce_input)

    assert result.aprovado_final is False
    assert result.relatorio_final is None
    assert engine.revisor_calls == []
    assert result.motivo is not None and "checklist determinístico" in result.motivo
    assert all(t.rascunho["indicadores"] == ["192.0.2.99"] for t in result.tentativas)


def test_non_json_draft_is_treated_as_checklist_failure(bruteforce_input: DetectionInput) -> None:
    engine = FakeEngine(
        redator=["Claro! Aqui está o relatório: resumo...", json.dumps(bruteforce_draft())],
        revisor=[review_json(True)],
    )

    result = _orchestrator(engine).run(bruteforce_input)

    assert result.aprovado_final is True
    first = result.tentativas[0]
    assert "_saida_bruta" in first.rascunho
    assert "JSON" in first.checklist.problemas[0]
    retry_prompt = engine.redator_calls[1].user_prompt
    assert "<rascunho_anterior>" not in retry_prompt  # garbage is never fed back as a draft
    assert "JSON" in retry_prompt


def test_draft_wrapped_in_markdown_fence_is_accepted(bruteforce_input: DetectionInput) -> None:
    fenced = f"```json\n{json.dumps(bruteforce_draft())}\n```"
    engine = FakeEngine(redator=[fenced], revisor=[review_json(True)])
    assert _orchestrator(engine).run(bruteforce_input).aprovado_final is True


def test_unparseable_review_fails_closed(bruteforce_input: DetectionInput) -> None:
    engine = FakeEngine(redator=[json.dumps(bruteforce_draft())], revisor=["ok!", "aprovado, eu acho"])

    result = _orchestrator(engine, max_attempts=1).run(bruteforce_input)

    assert result.aprovado_final is False
    assert len(engine.revisor_calls) == 2  # one retry, then fail closed
    review = result.tentativas[0].revisao_ia
    assert review is not None and not review.aprovado


def test_engine_failure_persists_partial_run(bruteforce_input: DetectionInput, storage: RunStorage) -> None:
    engine = FakeEngine(
        redator=[json.dumps(bruteforce_draft(indicadores=["192.0.2.99"])), LLMError("rate limited")],
    )

    with pytest.raises(EngineFailureError) as exc_info:
        _orchestrator(engine, storage).run(bruteforce_input)

    saved = storage.get(exc_info.value.run_id)
    assert saved is not None
    assert saved.aprovado_final is False
    assert saved.motivo is not None and "rate limited" in saved.motivo
    assert len(saved.tentativas) == 1  # the completed attempt is kept for audit


def test_max_attempts_is_configurable(bruteforce_input: DetectionInput) -> None:
    engine = FakeEngine(redator=[json.dumps(bruteforce_draft())], revisor=[review_json(False, ["x"])])
    result = _orchestrator(engine, max_attempts=1).run(bruteforce_input)
    assert len(result.tentativas) == 1 and result.aprovado_final is False


def test_invalid_max_attempts_is_rejected() -> None:
    with pytest.raises(ValueError):
        Orchestrator(max_attempts=0, llm=FakeEngine())


def test_default_engine_is_resolved_from_base_module(
    bruteforce_input: DetectionInput, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Patching ``app.agents.base.generate`` is enough to swap the engine everywhere."""
    engine = FakeEngine(redator=[json.dumps(bruteforce_draft())], revisor=[review_json(True)])
    monkeypatch.setattr("app.agents.base.generate", engine)

    result = Orchestrator(max_attempts=3).run(bruteforce_input)

    assert result.aprovado_final is True
    assert len(engine.calls) == 2


def test_reviewer_sees_its_own_previous_review_even_after_a_checklist_failure(
    bruteforce_input: DetectionInput,
) -> None:
    """Attempt 1: AI rejects. Attempt 2: checklist rejects. Attempt 3: AI must still see attempt 1's review."""
    hallucinated = bruteforce_draft(indicadores=["203.0.113.99"])
    engine = FakeEngine(
        redator=[
            json.dumps(bruteforce_draft(severidade="alta")),
            json.dumps(hallucinated),
            json.dumps(bruteforce_draft()),
        ],
        revisor=[
            review_json(False, problemas=["Severidade incorreta."], sugestoes=["Use 'crítica'."]),
            review_json(True),
        ],
    )

    result = _orchestrator(engine).run(bruteforce_input)

    assert result.aprovado_final is True
    assert [t.revisao_ia is not None for t in result.tentativas] == [True, False, True]
    first_review, second_review = engine.revisor_calls
    assert "<revisao_anterior>" not in first_review.user_prompt
    assert "<revisao_anterior>" in second_review.user_prompt
    assert "Use 'crítica'." in second_review.user_prompt
