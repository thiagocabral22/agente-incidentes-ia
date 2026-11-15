"""Pydantic schemas shared by the API, the agents and the orchestrator.

Field names are kept in Portuguese because they are part of the public API
contract (the reports are written in Portuguese); code and docs are English.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severidade = Literal["baixa", "média", "alta", "crítica"]
SEVERIDADES: tuple[str, ...] = get_args(Severidade)

TipoDeteccao = Literal["phishing", "bruteforce"]

# Upper bound for the serialized ``dados`` payload. Detection output is sent to
# the LLM verbatim, so an unbounded payload would mean unbounded cost/latency
# (and a cheap denial-of-wallet vector for an exposed API).
MAX_DADOS_CHARS = 30_000


class DetectionInput(BaseModel):
    """Structured output of an upstream detector (phishing or brute force).

    ``dados`` is intentionally a free-form dictionary: the orchestrator never
    depends on the exact shape produced by a given detector, so the real
    detectors can be plugged in later without schema changes.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "tipo": "bruteforce",
                "fonte": "bruteforce-detector",
                "timestamp": "2026-11-15T03:27:44Z",
                "dados": {"ip_origem": "203.0.113.77", "usuario_alvo": "root", "tentativas_falhas": 1247},
            }
        }
    )

    tipo: TipoDeteccao
    dados: dict[str, Any] = Field(min_length=1, description="Raw indicators produced by the detector.")
    timestamp: datetime = Field(description="When the detection happened (ISO 8601).")
    fonte: str = Field(min_length=1, max_length=200, description="Detector name/version that produced the data.")

    @field_validator("dados")
    @classmethod
    def _limit_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Reject oversized payloads before they reach the AI engine."""
        size = len(json.dumps(value, ensure_ascii=False, default=str))
        if size > MAX_DADOS_CHARS:
            raise ValueError(f"'dados' is too large ({size} chars, max {MAX_DADOS_CHARS})")
        return value


class IncidentReport(BaseModel):
    """Incident report produced by the Redator agent.

    An ``IncidentReport`` only exists for drafts that passed the deterministic
    checklist, so every instance is guaranteed to be structurally valid and
    grounded in the input data.
    """

    resumo: str = Field(min_length=1)
    indicadores: list[str] = Field(min_length=1)
    severidade: Severidade
    justificativa_severidade: str = Field(min_length=1, description="One sentence justifying the severity.")
    acoes_recomendadas: list[str] = Field(min_length=1)
    tentativa: int = Field(ge=1)


class ReviewResult(BaseModel):
    """Outcome of a review layer (deterministic checklist or AI reviewer)."""

    aprovado: bool
    problemas: list[str] = Field(default_factory=list)
    sugestoes: list[str] = Field(default_factory=list)


class AttemptRecord(BaseModel):
    """One iteration of the write -> review loop."""

    numero: int = Field(ge=1)
    rascunho: dict[str, Any] = Field(description="Raw draft as returned by the Redator (untrusted).")
    relatorio: IncidentReport | None = Field(
        default=None, description="Typed report; only set when the draft passed the checklist."
    )
    checklist: ReviewResult = Field(description="Deterministic review layer (no AI cost).")
    revisao_ia: ReviewResult | None = Field(
        default=None, description="AI review layer; null when skipped because the checklist failed."
    )
    aprovado: bool


class RunResult(BaseModel):
    """Full history and outcome of one orchestration run."""

    id: str
    criado_em: datetime
    motor: str = Field(description="Opaque identifier of the AI engine that served the run.")
    entrada: DetectionInput
    tentativas: list[AttemptRecord]
    relatorio_final: IncidentReport | None = Field(
        description="Approved report, or the last checklist-valid report when not approved."
    )
    aprovado_final: bool
    motivo: str | None = Field(default=None, description="Why the run ended without approval.")


class RunSummary(BaseModel):
    """Compact view of a stored run, used by the listing endpoint."""

    id: str
    criado_em: datetime
    tipo: TipoDeteccao
    fonte: str
    aprovado_final: bool
    num_tentativas: int
    severidade_final: Severidade | None
