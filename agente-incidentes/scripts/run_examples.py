"""End-to-end check: send the example detections to a running API and save the results.

Usage (with the API already running, e.g. ``uvicorn app.main:app``)::

    python scripts/run_examples.py                      # -> examples/resultado_<tipo>.json
    python scripts/run_examples.py --sufixo _simulado   # -> examples/resultado_<tipo>_simulado.json

For each example it calls ``POST /incidentes/gerar``, saves the response,
then calls ``GET /incidentes/{id}`` to confirm the run was persisted.
Exit code is non-zero if any step fails.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import requests

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
EXAMPLES = {"phishing": "exemplo_phishing.json", "bruteforce": "exemplo_bruteforce.json"}


def _run_one(api: str, tipo: str, filename: str, sufixo: str) -> bool:
    """Run one example; return True when the API answered 200 and persisted the run."""
    payload: dict[str, Any] = json.loads((EXAMPLES_DIR / filename).read_text(encoding="utf-8"))
    response = requests.post(f"{api}/incidentes/gerar", json=payload, timeout=600)
    try:
        body: Any = response.json()
    except ValueError:
        body = {"texto": response.text}

    output = EXAMPLES_DIR / f"resultado_{tipo}{sufixo}.json"
    saved = body if response.ok else {"status_code": response.status_code, "resposta": body}
    output.write_text(json.dumps(saved, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if not response.ok:
        print(f"[{tipo}] HTTP {response.status_code}: {json.dumps(body, ensure_ascii=False)[:300]} -> {output.name}")
        return False

    stored = requests.get(f"{api}/incidentes/{body['id']}", timeout=30)
    persisted = stored.ok and stored.json() == body
    final = body.get("relatorio_final") or {}
    print(
        f"[{tipo}] HTTP 200 | aprovado_final={body['aprovado_final']} | "
        f"tentativas={len(body['tentativas'])} | severidade={final.get('severidade')} | "
        f"motor={body['motor']} | persistido={persisted} -> {output.name}"
    )
    for tentativa in body["tentativas"]:
        camada = "IA" if tentativa["revisao_ia"] else "checklist"
        problemas = (tentativa["revisao_ia"] or tentativa["checklist"])["problemas"]
        print(f"    tentativa {tentativa['numero']}: aprovado={tentativa['aprovado']} ({camada}) {problemas[:2]}")
    return persisted


def main() -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="Run the example detections through the API.")
    parser.add_argument("--api", default="http://127.0.0.1:8000", help="API base URL")
    parser.add_argument("--sufixo", default="", help="suffix for the output file names")
    parser.add_argument(
        "--pausa",
        type=float,
        default=0.0,
        help="seconds to wait between examples (useful with per-minute token limits on free tiers)",
    )
    args = parser.parse_args()

    health = requests.get(f"{args.api}/health", timeout=10)
    print(f"GET /health -> {health.status_code} {health.json()}")
    results: list[bool] = []
    for position, (tipo, name) in enumerate(EXAMPLES.items()):
        if position and args.pausa > 0:
            print(f"(aguardando {args.pausa:.0f}s antes do próximo exemplo)")
            time.sleep(args.pausa)
        results.append(_run_one(args.api.rstrip("/"), tipo, name, args.sufixo))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
