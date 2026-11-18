"""Write -> check -> review loop that coordinates the two agents.

Flow for each attempt (up to ``max_attempts``, 3 by default):

1. Redator writes a draft (with the previous feedback, if any).
2. Deterministic checklist. On failure the AI reviewer is *not* called: the
   checklist problems go straight back to the Redator (saves cost and time).
3. AI reviewer (only for drafts that passed the checklist).
4. Approved -> done. Rejected -> feedback to the Redator and try again.

Every run -- approved, rejected or interrupted by an engine failure -- is
persisted with its full history.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from app.agents import base, redator, revisor
from app.agents.base import LLMError, LLMFn
from app.agents.common import ModelOutputError
from app.config import get_settings
from app.models import AttemptRecord, DetectionInput, IncidentReport, ReviewResult, RunResult
from app.storage import RunStorage

logger = logging.getLogger(__name__)

_MAX_RAW_OUTPUT_CHARS = 4_000


class EngineFailureError(RuntimeError):
    """The AI engine failed mid-run; the partial run was persisted as ``run_id``."""

    def __init__(self, message: str, run_id: str) -> None:
        super().__init__(message)
        self.run_id = run_id


class Orchestrator:
    """Coordinates the Redator and Revisor agents for one detection at a time."""

    def __init__(
        self,
        storage: RunStorage | None = None,
        *,
        max_attempts: int | None = None,
        llm: LLMFn | None = None,
    ) -> None:
        """Create an orchestrator.

        Args:
            storage: Where runs are persisted; ``None`` disables persistence.
            max_attempts: Write/review iterations allowed (default from settings).
            llm: Engine function injected into both agents; ``None`` means
                :func:`app.agents.base.generate`.
        """
        self._storage = storage
        self._max_attempts = max_attempts if max_attempts is not None else get_settings().max_attempts
        if self._max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self._llm = llm

    @property
    def max_attempts(self) -> int:
        """Maximum number of write/review iterations."""
        return self._max_attempts

    def run(self, entrada: DetectionInput) -> RunResult:
        """Produce a reviewed incident report for ``entrada``.

        Raises:
            EngineFailureError: if the AI engine fails; the partial history is
                still persisted and its id is attached to the exception.
        """
        run_id = str(uuid.uuid4())
        criado_em = datetime.now(UTC)
        attempts: list[AttemptRecord] = []
        feedback: ReviewResult | None = None
        previous_draft: dict[str, Any] | None = None
        # Latest AI review of this run; survives checklist-only rejections so the
        # reviewer can stay consistent with what it asked for before.
        last_ai_review: ReviewResult | None = None
        logger.info("Run %s started (tipo=%s, fonte=%s)", run_id, entrada.tipo, entrada.fonte)

        try:
            for numero in range(1, self._max_attempts + 1):
                record = self._attempt(entrada, numero, feedback, previous_draft, last_ai_review)
                attempts.append(record)
                if record.aprovado:
                    break
                feedback = record.revisao_ia if record.revisao_ia is not None else record.checklist
                last_ai_review = record.revisao_ia or last_ai_review
                # Feed the draft back only if it was a real JSON draft.
                previous_draft = None if "_saida_bruta" in record.rascunho else record.rascunho
        except LLMError as exc:
            logger.error("Run %s interrupted by engine failure: %s", run_id, exc)
            result = self._build_result(
                run_id, criado_em, entrada, attempts,
                motivo=f"Execução interrompida por falha no motor de IA: {exc}",
            )
            self._persist(result)
            raise EngineFailureError(str(exc), run_id) from exc

        result = self._build_result(run_id, criado_em, entrada, attempts)
        self._persist(result)
        logger.info(
            "Run %s finished: aprovado=%s after %d attempt(s)", run_id, result.aprovado_final, len(attempts)
        )
        return result

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #
    def _attempt(
        self,
        entrada: DetectionInput,
        numero: int,
        feedback: ReviewResult | None,
        previous_draft: dict[str, Any] | None,
        last_ai_review: ReviewResult | None = None,
    ) -> AttemptRecord:
        """Run one write -> checklist -> (AI review) iteration."""
        try:
            draft = redator.write_report(
                entrada, feedback=feedback, rascunho_anterior=previous_draft, llm=self._llm
            )
        except ModelOutputError as exc:
            logger.warning("Attempt %d: Redator output is not JSON", numero)
            checklist = ReviewResult(
                aprovado=False,
                problemas=["A resposta do Redator não era um objeto JSON válido."],
                sugestoes=["Responda somente com o objeto JSON pedido, sem texto antes ou depois."],
            )
            raw = {"_saida_bruta": exc.raw[:_MAX_RAW_OUTPUT_CHARS]}
            return AttemptRecord(numero=numero, rascunho=raw, checklist=checklist, aprovado=False)

        checklist = revisor.run_checklist(draft, entrada)
        if not checklist.aprovado:
            logger.info("Attempt %d: checklist failed (%d problem(s)); AI review skipped",
                        numero, len(checklist.problemas))
            return AttemptRecord(numero=numero, rascunho=draft, checklist=checklist, aprovado=False)

        report = self._to_report(draft, numero)
        if report is None:  # defensive: the checklist should make this unreachable
            checklist = ReviewResult(
                aprovado=False, problemas=["O rascunho não corresponde ao formato de relatório esperado."]
            )
            return AttemptRecord(numero=numero, rascunho=draft, checklist=checklist, aprovado=False)

        review = revisor.review_report(entrada, report, revisao_anterior=last_ai_review, llm=self._llm)
        logger.info("Attempt %d: checklist ok, AI review aprovado=%s", numero, review.aprovado)
        return AttemptRecord(
            numero=numero,
            rascunho=draft,
            relatorio=report,
            checklist=checklist,
            revisao_ia=review,
            aprovado=review.aprovado,
        )

    @staticmethod
    def _to_report(draft: dict[str, Any], numero: int) -> IncidentReport | None:
        """Convert a checklist-approved draft into a typed report."""
        try:
            return IncidentReport(
                resumo=draft["resumo"].strip(),
                indicadores=[item.strip() for item in draft["indicadores"]],
                severidade=draft["severidade"],
                justificativa_severidade=draft["justificativa_severidade"].strip(),
                acoes_recomendadas=[item.strip() for item in draft["acoes_recomendadas"]],
                tentativa=numero,
            )
        except (KeyError, AttributeError, TypeError, ValidationError):
            logger.exception("Checklist-approved draft could not be converted to IncidentReport")
            return None

    def _build_result(
        self,
        run_id: str,
        criado_em: datetime,
        entrada: DetectionInput,
        attempts: list[AttemptRecord],
        motivo: str | None = None,
    ) -> RunResult:
        """Assemble the final :class:`RunResult` from the attempt history."""
        aprovado_final = bool(attempts) and attempts[-1].aprovado and motivo is None
        # Only reports that passed the checklist are ever returned: a draft with
        # hallucinated indicators is kept in the history for audit, never as
        # the final report.
        relatorio_final = next(
            (attempt.relatorio for attempt in reversed(attempts) if attempt.relatorio is not None), None
        )

        if not aprovado_final and motivo is None:
            last = attempts[-1]
            last_review = last.revisao_ia if last.revisao_ia is not None else last.checklist
            camada = "revisão por IA" if last.revisao_ia is not None else "checklist determinístico"
            problemas = "; ".join(last_review.problemas[:5]) or "sem detalhes"
            motivo = (
                f"Relatório não aprovado após {len(attempts)} tentativa(s). "
                f"Última reprovação ({camada}): {problemas}"
            )
            if relatorio_final is None:
                motivo += " Nenhum rascunho passou no checklist determinístico, então nenhum relatório é devolvido."

        return RunResult(
            id=run_id,
            criado_em=criado_em,
            motor=base.engine_name(),
            entrada=entrada,
            tentativas=attempts,
            relatorio_final=relatorio_final,
            aprovado_final=aprovado_final,
            motivo=motivo,
        )

    def _persist(self, result: RunResult) -> None:
        """Save the run, never letting a storage error hide the result."""
        if self._storage is None:
            return
        try:
            self._storage.save(result)
        except Exception:  # noqa: BLE001 - persistence must not break report delivery
            logger.exception("Failed to persist run %s", result.id)
