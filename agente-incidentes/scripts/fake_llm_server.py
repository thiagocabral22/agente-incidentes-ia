"""Offline, OpenAI-compatible stand-in for the AI engine -- smoke tests only.

THIS IS NOT AN AI. It is a deterministic script that speaks the Chat
Completions wire format, so the *real* stack (uvicorn -> FastAPI ->
orchestrator -> agents -> ``app/agents/base.py`` over HTTP -> SQLite) can be
exercised end to end when the real engine is unreachable (no network, no
key, rate limited...). Point the engine to it with::

    GROQ_API_URL=http://127.0.0.1:8765/v1/chat/completions GROQ_MODEL=simulador-local

Scripted behaviour, chosen to exercise both feedback paths of the loop:

* Redator, first attempt, ``bruteforce``: adds an invented IP (the source
  IP with its last octet + 1) -> the deterministic checklist rejects it as a
  hallucination and the AI review is skipped.
* Redator, first attempt, ``phishing``: writes generic actions -> passes the
  checklist, but the (simulated) AI reviewer rejects it.
* Redator, retry: corrected draft. Revisor: approves non-generic drafts.

Usage: ``python scripts/fake_llm_server.py [--port 8765]``
"""

from __future__ import annotations

import argparse
import json
import re
import time
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

_IOC_RE = re.compile(r"https?://[^\s\"']+|[\w.+-]+@[\w-]+(?:\.[\w-]+)+|\b\d{1,3}(?:\.\d{1,3}){3}\b")
_GENERIC_ACTIONS = {"Investigar o incidente.", "Monitorar o ambiente."}


def _block(text: str, tag: str) -> Any:
    """Decode the JSON block between ``<tag>`` and ``</tag>``."""
    match = re.search(rf"<{tag}>\n(.*?)\n</{tag}>", text, re.DOTALL)
    return json.loads(match.group(1)) if match else None


def _leaves(obj: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Any]]:
    """Yield ``(path, value)`` for every scalar in a nested structure."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from _leaves(value, (*path, key))
    elif isinstance(obj, list):
        for item in obj:
            yield from _leaves(item, path)
    else:
        yield path, obj


def _find(dados: dict[str, Any], key: str) -> Any:
    """First value stored under ``key`` anywhere in ``dados``."""
    return next((value for path, value in _leaves(dados) if path and path[-1] == key), None)


def _iocs(dados: dict[str, Any], limit: int = 5) -> list[str]:
    """IOC-looking values found in the data: URLs first, then IPv4, then e-mails."""
    found: list[str] = []
    for path, value in _leaves(dados):
        if isinstance(value, str) and path[-1:] != ("message_id",):
            for match in _IOC_RE.findall(value):
                if match not in found and not any(match in item for item in found):
                    found.append(match)

    def rank(item: str) -> int:
        return 0 if item.startswith("http") else 2 if "@" in item else 1

    return sorted(found, key=rank)[:limit]


def _redator(user_prompt: str) -> dict[str, Any]:
    """Scripted Redator answer."""
    dados = _block(user_prompt, "dados_deteccao") or {}
    tipo_match = re.search(r"Tipo de detecção: (\w+)", user_prompt)
    tipo = tipo_match.group(1) if tipo_match else "desconhecido"
    retry = "Problemas apontados" in user_prompt
    iocs = _iocs(dados)

    if tipo == "bruteforce":
        ip, usuario = _find(dados, "ip_origem"), _find(dados, "usuario")
        host, falhas = _find(dados, "host_alvo"), _find(dados, "tentativas_falhas")
        sucesso = _find(dados, "ocorreu") is True
        login = dados.get("login_bem_sucedido", {}) if isinstance(dados.get("login_bem_sucedido"), dict) else {}
        indicadores = [ip, host, f"tentativas_falhas: {falhas}"]
        if login.get("usuario"):
            indicadores.append(login["usuario"])
        if not retry and isinstance(ip, str) and ip.count(".") == 3:
            prefix, last = ip.rsplit(".", 1)
            indicadores.append(f"{prefix}.{(int(last) + 1) % 256}")  # invented IP -> hallucination
        draft = {
            "resumo": (
                f"O IP {ip} executou {falhas} tentativas de autenticação SSH malsucedidas contra {host}. "
                + (f"Ao final houve login bem-sucedido com a conta {login.get('usuario')}, indicando comprometimento provável." if sucesso else "Não houve login bem-sucedido.")
            ),
            "indicadores": indicadores,
            "severidade": "crítica" if sucesso else "alta",
            "justificativa_severidade": (
                "O ataque de força bruta resultou em acesso válido ao servidor." if sucesso
                else "Volume alto de tentativas, ainda sem acesso confirmado."
            ),
            "acoes_recomendadas": [
                f"Bloquear o IP {ip} no firewall de borda e no fail2ban do host {host}.",
                f"Desabilitar a conta {login.get('usuario', usuario)} e rotacionar suas credenciais e chaves SSH.",
                f"Auditar comandos e conexões da sessão aberta em {login.get('timestamp', 'horário do login')}.",
                "Desabilitar autenticação SSH por senha e exigir chave pública com MFA.",
            ],
        }
    else:
        dominio, score = _find(dados, "dominio"), _find(dados, "score_risco")
        spf = _find(dados, "spf")
        indicadores = [*iocs[:4], f"spf: {spf}", f"score_risco: {score}"]
        acoes = (
            ["Investigar o incidente.", "Monitorar o ambiente."]
            if not retry
            else [
                f"Remover a mensagem de todas as caixas postais e bloquear o domínio {dominio} no gateway de e-mail.",
                *[f"Bloquear {url} no proxy web." for url in iocs if url.startswith("http")][:1],
                "Verificar nos logs do proxy se algum destinatário acessou os links e, se sim, redefinir a senha e revogar as sessões.",
            ]
        )
        draft = {
            "resumo": (
                f"E-mail de phishing de credenciais vindo do domínio {dominio}, com falha de SPF, DKIM e DMARC "
                f"e score de risco {score}. A mensagem usa linguagem de urgência e leva a um formulário de login falso."
            ),
            "indicadores": indicadores,
            "severidade": "alta",
            "justificativa_severidade": "Há coleta ativa de credenciais e a mensagem chegou à caixa de entrada.",
            "acoes_recomendadas": acoes,
        }
    return draft


def _revisor(user_prompt: str) -> dict[str, Any]:
    """Scripted Revisor answer: reject generic actions, approve the rest."""
    report = _block(user_prompt, "relatorio") or {}
    generic = [a for a in report.get("acoes_recomendadas", []) if a in _GENERIC_ACTIONS]
    if generic:
        return {
            "aprovado": False,
            "problemas": [f'A ação "{a}" é genérica demais para ser executada.' for a in generic],
            "sugestoes": ["Cite o domínio/URL a bloquear e o que verificar nos logs."],
        }
    return {"aprovado": True, "problemas": [], "sugestoes": []}


class _Handler(BaseHTTPRequestHandler):
    """Minimal ``POST /v1/chat/completions`` implementation."""

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        if not self.headers.get("Authorization", "").startswith("Bearer "):
            self._send(401, {"error": {"message": "missing bearer token"}})
            return
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        messages = {m["role"]: m["content"] for m in body.get("messages", [])}
        system, user = messages.get("system", ""), messages.get("user", "")
        answer = _revisor(user) if "revisor técnico" in system else _redator(user)
        content = json.dumps(answer, ensure_ascii=False)
        self._send(200, {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": body.get("model", "simulador-local"),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": len(system + user) // 4, "completion_tokens": len(content) // 4},
        })

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    """Start the stand-in server."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), _Handler)
    print(f"Fake LLM server listening on http://{args.host}:{args.port}/v1/chat/completions", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
