"""Deterministic checklist (Revisor layer 1), tested in isolation -- no AI involved."""

from __future__ import annotations

from typing import Any

import pytest

from app.agents.revisor import run_checklist
from app.models import SEVERIDADES, DetectionInput, IncidentReport
from tests.conftest import bruteforce_draft, phishing_draft


def _problems(draft: dict[str, Any], entrada: DetectionInput) -> list[str]:
    result = run_checklist(draft, entrada)
    assert result.aprovado is (not result.problemas)
    return result.problemas


# --------------------------------------------------------------------------- #
# Passing cases
# --------------------------------------------------------------------------- #
def test_grounded_bruteforce_draft_passes(bruteforce_input: DetectionInput) -> None:
    result = run_checklist(bruteforce_draft(), bruteforce_input)
    assert result.aprovado, result.problemas
    assert result.problemas == []


def test_grounded_phishing_draft_passes(phishing_input: DetectionInput) -> None:
    """Covers defanged URLs, ``campo: valor``, dotted paths and comma lists."""
    result = run_checklist(phishing_draft(), phishing_input)
    assert result.aprovado, result.problemas


def test_accepts_incident_report_model(bruteforce_input: DetectionInput) -> None:
    report = IncidentReport(**bruteforce_draft(), tentativa=1)
    assert run_checklist(report, bruteforce_input).aprovado


@pytest.mark.parametrize("severidade", SEVERIDADES)
def test_every_valid_severity_passes(bruteforce_input: DetectionInput, severidade: str) -> None:
    assert run_checklist(bruteforce_draft(severidade=severidade), bruteforce_input).aprovado


@pytest.mark.parametrize(
    "indicador",
    [
        "secure-m1crosoft-verify.com",  # substring of a URL / e-mail value
        "SECURE-M1CROSOFT-VERIFY.COM",  # case-insensitive
        "  198.51.100.23  ",  # surrounding whitespace
        '"spf: fail"',  # quoted
        "dkim = fail",  # alternative separator
        "score_risco: 92",  # numeric value
        "formulario_credenciais: true",  # boolean value
        "URGENCY_LANGUAGE",  # list item
    ],
)
def test_indicator_grounding_variants_pass(phishing_input: DetectionInput, indicador: str) -> None:
    draft = phishing_draft(indicadores=[indicador])
    assert run_checklist(draft, phishing_input).aprovado


def test_cidr_range_in_actions_is_not_a_hallucination(bruteforce_input: DetectionInput) -> None:
    acoes = ["Bloquear temporariamente a faixa 203.0.113.0/24 no firewall de borda."]
    assert run_checklist(bruteforce_draft(acoes_recomendadas=acoes), bruteforce_input).aprovado


# --------------------------------------------------------------------------- #
# Failing cases: missing / empty sections
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "campo", ["resumo", "indicadores", "severidade", "justificativa_severidade", "acoes_recomendadas"]
)
def test_missing_section_fails(bruteforce_input: DetectionInput, campo: str) -> None:
    draft = bruteforce_draft()
    del draft[campo]
    problemas = _problems(draft, bruteforce_input)
    assert any(campo in p and "ausente" in p for p in problemas)


@pytest.mark.parametrize("valor", ["", "   ", "\n\t"])
def test_empty_summary_fails(bruteforce_input: DetectionInput, valor: str) -> None:
    problemas = _problems(bruteforce_draft(resumo=valor), bruteforce_input)
    assert any("resumo" in p and "vazia" in p for p in problemas)


def test_non_text_summary_fails(bruteforce_input: DetectionInput) -> None:
    problemas = _problems(bruteforce_draft(resumo=["lista", "em vez de texto"]), bruteforce_input)
    assert any("resumo" in p for p in problemas)


def test_empty_justification_fails(bruteforce_input: DetectionInput) -> None:
    problemas = _problems(bruteforce_draft(justificativa_severidade=""), bruteforce_input)
    assert any("justificativa_severidade" in p for p in problemas)


@pytest.mark.parametrize("valor", [[], "203.0.113.77", None])
def test_indicators_must_be_non_empty_list(bruteforce_input: DetectionInput, valor: Any) -> None:
    problemas = _problems(bruteforce_draft(indicadores=valor), bruteforce_input)
    assert any("indicadores" in p for p in problemas)


@pytest.mark.parametrize("item", ["", {"ip": "203.0.113.77"}, None])
def test_invalid_indicator_items_fail(bruteforce_input: DetectionInput, item: Any) -> None:
    problemas = _problems(bruteforce_draft(indicadores=["203.0.113.77", item]), bruteforce_input)
    assert any("Indicador inválido" in p for p in problemas)


@pytest.mark.parametrize("valor", [[], None, "Bloquear o IP"])
def test_actions_must_have_at_least_one_item(bruteforce_input: DetectionInput, valor: Any) -> None:
    problemas = _problems(bruteforce_draft(acoes_recomendadas=valor), bruteforce_input)
    assert any("acoes_recomendadas" in p for p in problemas)


def test_blank_action_fails(bruteforce_input: DetectionInput) -> None:
    problemas = _problems(bruteforce_draft(acoes_recomendadas=["Bloquear 203.0.113.77.", "  "]), bruteforce_input)
    assert any("acoes_recomendadas" in p for p in problemas)


# --------------------------------------------------------------------------- #
# Failing cases: severity
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("severidade", ["moderada", "high", "Alta", "critica", "", None, 4])
def test_invalid_severity_fails(bruteforce_input: DetectionInput, severidade: Any) -> None:
    problemas = _problems(bruteforce_draft(severidade=severidade), bruteforce_input)
    assert any("Severidade inválida" in p for p in problemas)


# --------------------------------------------------------------------------- #
# Failing cases: hallucinations
# --------------------------------------------------------------------------- #
def test_hallucinated_indicator_fails(bruteforce_input: DetectionInput) -> None:
    draft = bruteforce_draft(indicadores=["203.0.113.77", "198.51.100.200"])
    result = run_checklist(draft, bruteforce_input)
    assert not result.aprovado
    assert len(result.problemas) == 1
    assert "198.51.100.200" in result.problemas[0]
    assert result.sugestoes, "the Redator must get guidance on how to fix it"


@pytest.mark.parametrize(
    "indicador",
    [
        "IP de origem: 203.0.113.77",  # invented label, not a field name
        "ip_alvo: 203.0.113.77",  # real field, but paired with another field's value
        "usuario: administrator",  # real field, invented value
        "2026-11-15T04:00:00Z",  # invented timestamp
        "regras: SPF_FAIL",  # unknown field
    ],
)
def test_indicators_not_literally_in_data_fail(bruteforce_input: DetectionInput, indicador: str) -> None:
    problemas = _problems(bruteforce_draft(indicadores=[indicador]), bruteforce_input)
    assert any(indicador in p for p in problemas)


def test_hallucinated_ip_in_summary_fails(bruteforce_input: DetectionInput) -> None:
    resumo = "O IP 192.0.2.10 realizou 1247 tentativas de login contra o servidor."
    problemas = _problems(bruteforce_draft(resumo=resumo), bruteforce_input)
    assert any('"resumo"' in p and "192.0.2.10" in p for p in problemas)


def test_hallucinated_url_in_actions_fails(phishing_input: DetectionInput) -> None:
    acoes = ["Bloquear https://login-falso.example/entrar no proxy."]
    problemas = _problems(phishing_draft(acoes_recomendadas=acoes), phishing_input)
    assert any("acoes_recomendadas" in p and "login-falso.example" in p for p in problemas)


def test_hallucinated_email_in_justification_fails(phishing_input: DetectionInput) -> None:
    justificativa = "O remetente atacante@outro-dominio.com.br já foi visto em campanhas anteriores."
    problemas = _problems(phishing_draft(justificativa_severidade=justificativa), phishing_input)
    assert any("atacante@outro-dominio.com.br" in p for p in problemas)


def test_hallucinated_hash_in_summary_fails(phishing_input: DetectionInput) -> None:
    fake_hash = "a" * 64
    problemas = _problems(phishing_draft(resumo=f"O anexo tem hash {fake_hash}."), phishing_input)
    assert any(fake_hash in p for p in problemas)


def test_defanged_real_url_in_summary_passes(phishing_input: DetectionInput) -> None:
    resumo = "O link aponta para hxxp://203.0.113[.]45/o365/sessao.php, que coleta credenciais."
    assert run_checklist(phishing_draft(resumo=resumo), phishing_input).aprovado


def test_problems_accumulate(bruteforce_input: DetectionInput) -> None:
    draft = {"resumo": "", "indicadores": ["10.9.9.9"], "severidade": "urgente", "acoes_recomendadas": []}
    problemas = _problems(draft, bruteforce_input)
    assert len(problemas) >= 5  # empty summary, missing justification, severity, indicator, actions
