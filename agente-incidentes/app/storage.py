"""SQLite persistence for orchestration runs (stdlib ``sqlite3`` only).

Two normalized tables:

* ``execucoes``  - one row per run: input, final report, outcome, metadata;
* ``tentativas`` - one row per attempt: raw draft, checklist result, AI
  review (the reviewer feedback history).

All statements are parameterized; no value is ever interpolated into SQL.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from app.models import AttemptRecord, DetectionInput, IncidentReport, ReviewResult, RunResult, RunSummary

_SCHEMA = """
CREATE TABLE IF NOT EXISTS execucoes (
    id                   TEXT PRIMARY KEY,
    criado_em            TEXT NOT NULL,
    motor                TEXT NOT NULL,
    tipo                 TEXT NOT NULL,
    fonte                TEXT NOT NULL,
    timestamp_deteccao   TEXT NOT NULL,
    aprovado_final       INTEGER NOT NULL CHECK (aprovado_final IN (0, 1)),
    num_tentativas       INTEGER NOT NULL,
    severidade_final     TEXT,
    motivo               TEXT,
    entrada_json         TEXT NOT NULL,
    relatorio_final_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_execucoes_criado_em ON execucoes (criado_em);

CREATE TABLE IF NOT EXISTS tentativas (
    execucao_id     TEXT NOT NULL REFERENCES execucoes (id) ON DELETE CASCADE,
    numero          INTEGER NOT NULL,
    aprovado        INTEGER NOT NULL CHECK (aprovado IN (0, 1)),
    rascunho_json   TEXT NOT NULL,
    relatorio_json  TEXT,
    checklist_json  TEXT NOT NULL,
    revisao_ia_json TEXT,
    PRIMARY KEY (execucao_id, numero)
);
"""


class RunStorage:
    """Repository for :class:`~app.models.RunResult` objects."""

    def __init__(self, db_path: Path) -> None:
        """Open (and create, if needed) the database at ``db_path``."""
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._transaction() as conn:
            conn.executescript(_SCHEMA)

    @property
    def db_path(self) -> Path:
        """Location of the SQLite database file."""
        return self._db_path

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """Yield a connection inside a transaction; commit or roll back, then close."""
        with closing(sqlite3.connect(self._db_path)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            with conn:
                yield conn

    def save(self, result: RunResult) -> None:
        """Insert or replace a run and all its attempts atomically."""
        final = result.relatorio_final
        with self._transaction() as conn:
            conn.execute("DELETE FROM tentativas WHERE execucao_id = ?", (result.id,))
            conn.execute(
                """
                INSERT OR REPLACE INTO execucoes (
                    id, criado_em, motor, tipo, fonte, timestamp_deteccao, aprovado_final,
                    num_tentativas, severidade_final, motivo, entrada_json, relatorio_final_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.id,
                    result.criado_em.isoformat(),
                    result.motor,
                    result.entrada.tipo,
                    result.entrada.fonte,
                    result.entrada.timestamp.isoformat(),
                    int(result.aprovado_final),
                    len(result.tentativas),
                    final.severidade if final else None,
                    result.motivo,
                    result.entrada.model_dump_json(),
                    final.model_dump_json() if final else None,
                ),
            )
            conn.executemany(
                """
                INSERT INTO tentativas (
                    execucao_id, numero, aprovado, rascunho_json, relatorio_json,
                    checklist_json, revisao_ia_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        result.id,
                        attempt.numero,
                        int(attempt.aprovado),
                        json.dumps(attempt.rascunho, ensure_ascii=False, default=str),
                        attempt.relatorio.model_dump_json() if attempt.relatorio else None,
                        attempt.checklist.model_dump_json(),
                        attempt.revisao_ia.model_dump_json() if attempt.revisao_ia else None,
                    )
                    for attempt in result.tentativas
                ],
            )

    def get(self, run_id: str) -> RunResult | None:
        """Load a run by id, or ``None`` if it does not exist."""
        with self._transaction() as conn:
            row = conn.execute("SELECT * FROM execucoes WHERE id = ?", (run_id,)).fetchone()
            if row is None:
                return None
            attempt_rows = conn.execute(
                "SELECT * FROM tentativas WHERE execucao_id = ? ORDER BY numero", (run_id,)
            ).fetchall()

        attempts = [
            AttemptRecord(
                numero=item["numero"],
                aprovado=bool(item["aprovado"]),
                rascunho=json.loads(item["rascunho_json"]),
                relatorio=(
                    IncidentReport.model_validate_json(item["relatorio_json"]) if item["relatorio_json"] else None
                ),
                checklist=ReviewResult.model_validate_json(item["checklist_json"]),
                revisao_ia=(
                    ReviewResult.model_validate_json(item["revisao_ia_json"]) if item["revisao_ia_json"] else None
                ),
            )
            for item in attempt_rows
        ]
        return RunResult(
            id=row["id"],
            criado_em=row["criado_em"],
            motor=row["motor"],
            entrada=DetectionInput.model_validate_json(row["entrada_json"]),
            tentativas=attempts,
            relatorio_final=(
                IncidentReport.model_validate_json(row["relatorio_final_json"])
                if row["relatorio_final_json"]
                else None
            ),
            aprovado_final=bool(row["aprovado_final"]),
            motivo=row["motivo"],
        )

    def list_recent(self, limit: int = 20) -> list[RunSummary]:
        """Return the most recent runs, newest first."""
        with self._transaction() as conn:
            rows = conn.execute(
                """
                SELECT id, criado_em, tipo, fonte, aprovado_final, num_tentativas, severidade_final
                FROM execucoes ORDER BY criado_em DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            RunSummary(
                id=row["id"],
                criado_em=row["criado_em"],
                tipo=row["tipo"],
                fonte=row["fonte"],
                aprovado_final=bool(row["aprovado_final"]),
                num_tentativas=row["num_tentativas"],
                severidade_final=row["severidade_final"],
            )
            for row in rows
        ]
