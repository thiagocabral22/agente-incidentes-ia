"""REST API (FastAPI) exposing the incident-report orchestrator.

Run locally with::

    uvicorn app.main:app --reload

Endpoints:

* ``POST /incidentes/gerar`` - run the two-agent pipeline on a detection;
* ``GET  /incidentes/{id}``  - fetch a stored run (full history);
* ``GET  /incidentes``       - list recent runs (summary);
* ``GET  /health``           - liveness probe (no AI call).
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query, Request, status

from app import __version__
from app.config import Settings, get_settings
from app.models import DetectionInput, RunResult, RunSummary
from app.orchestrator import EngineFailureError, Orchestrator
from app.storage import RunStorage

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory.

    Storage and orchestrator are created at startup (lifespan), so importing
    this module has no side effects such as creating the database file.

    Args:
        settings: Explicit settings (used by tests); defaults to the environment.
    """

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        resolved = settings or get_settings()
        logging.basicConfig(
            level=resolved.log_level,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
        storage = RunStorage(resolved.db_path)
        app.state.storage = storage
        app.state.orchestrator = Orchestrator(storage, max_attempts=resolved.max_attempts)
        logger.info("API ready (db=%s, max_attempts=%d)", resolved.db_path, resolved.max_attempts)
        yield

    app = FastAPI(
        title="Agente de Incidentes",
        version=__version__,
        description=(
            "Orquestrador de dois agentes de IA (Redator + Revisor) que transforma a saída de "
            "detectores de segurança em relatórios de incidente revisados."
        ),
        lifespan=lifespan,
    )

    @app.get("/health", tags=["infra"])
    def health() -> dict[str, str]:
        """Liveness probe. Does not call the AI engine."""
        return {"status": "ok", "versao": __version__}

    # Sync handlers on purpose: the engine client is blocking (requests), and
    # FastAPI runs sync handlers in a thread pool, keeping the event loop free.
    @app.post("/incidentes/gerar", response_model=RunResult, tags=["incidentes"])
    def gerar_incidente(entrada: DetectionInput, request: Request) -> RunResult:
        """Run Redator + Revisor on a detection and return the full run history."""
        orchestrator: Orchestrator = request.app.state.orchestrator
        try:
            return orchestrator.run(entrada)
        except EngineFailureError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "mensagem": "Falha no motor de IA; a execução parcial foi registrada.",
                    "erro": str(exc),
                    "execucao_id": exc.run_id,
                },
            ) from exc

    @app.get("/incidentes", response_model=list[RunSummary], tags=["incidentes"])
    def listar_incidentes(request: Request, limite: int = Query(20, ge=1, le=100)) -> list[RunSummary]:
        """List the most recent runs (newest first)."""
        storage: RunStorage = request.app.state.storage
        return storage.list_recent(limite)

    @app.get("/incidentes/{run_id}", response_model=RunResult, tags=["incidentes"])
    def obter_incidente(run_id: UUID, request: Request) -> RunResult:
        """Return a stored run by id."""
        storage: RunStorage = request.app.state.storage
        result = storage.get(str(run_id))
        if result is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execução não encontrada.")
        return result

    return app


app = create_app()
