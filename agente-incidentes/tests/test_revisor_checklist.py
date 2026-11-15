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


@pytest.mark.parametrize(
    "indicador",
    [
        # Forms produced by the real model in the E2E runs (accurate data):
        "usuarios_alvo[0].usuario: root",  # list-index path
        "usuarios_alvo[2].tentativas_falhas: 134",
        "geolocalizacao:pais:Países Baixos",  # ':' as path separator
        "janela_tempo:inicio:2026-11-15T03:05:12Z",  # ':' inside the value too
        "reputacao_ip:visto_anteriormente:false",
        "usuarios_alvo:root",  # parent object as the field
        "login_bem_sucedido > usuario: deploy",
        # Other accepted forms:
        "porta: 22",  # short value is fine when tied to its field
        "taxa_por_minuto: 55.9",
        "Tentativas falhas: 1247",  # label normalises to the real field name
        "IP de origem: 203.0.113.77",  # free label, literal value
        "Usuário comprometido: deploy",
    ],
)
def test_field_value_indicators_pass(bruteforce_input: DetectionInput, indicador: str) -> None:
    assert run_checklist(bruteforce_draft(indicadores=[indicador]), bruteforce_input).aprovado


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
        "IP de origem: 198.51.100.200",  # free label, invented value
        "2026-11-15T04:00:00Z",  # invented timestamp
        "Login: 2026-11-16T03:26:58Z",  # wrong date; a split inside the value must not ground it
        "geolocalizacao:pais:Brasil",  # real field, invented value
        "usuarios_alvo.root: 812",  # not a field path; bare number cannot stand alone
    ],
)
def test_indicators_not_in_data_fail(bruteforce_input: DetectionInput, indicador: str) -> None:
    problemas = _problems(bruteforce_draft(indicadores=[indicador]), bruteforce_input)
    assert len(problemas) == 1 and indicador in problemas[0]


@pytest.mark.parametrize(
    ("indicador", "campo"),
    [
        ("ip_alvo: 203.0.113.77", "ip_alvo"),  # real field paired with another field's value
        ("usuario: administrator", "usuario"),  # real field, invented value
        ("tentativas_falhas: 12", "tentativas_falhas"),  # numbers must match exactly
    ],
)
def test_field_value_mismatch_is_explained(bruteforce_input: DetectionInput, indicador: str, campo: str) -> None:
    problemas = _problems(bruteforce_draft(indicadores=[indicador]), bruteforce_input)
    assert len(problemas) == 1
    assert f'o campo "{campo}"' in problemas[0] and "não tem" in problemas[0]


@pytest.mark.parametrize("indicador", ["1", "22", "1247", "55.9", "false", "no", "Total de tentativas: 1247"])
def test_ambiguous_bare_values_fail(bruteforce_input: DetectionInput, indicador: str) -> None:
    """A bare "1" is a substring of almost anything, so it cannot prove grounding
    (the real E2E run produced exactly this indicator)."""
    problemas = _problems(bruteforce_draft(indicadores=["203.0.113.77", indicador]), bruteforce_input)
    assert len(problemas) == 1
    assert "curto ou genérico" in problemas[0] and "campo: valor" in problemas[0]


@pytest.mark.parametrize("indicador", ["porta: 2", "taxa_por_minuto: 55"])
def test_short_field_values_must_match_exactly(bruteforce_input: DetectionInput, indicador: str) -> None:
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
