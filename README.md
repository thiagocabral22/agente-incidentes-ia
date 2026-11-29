# Agente de Incidentes com IA

[![tests](https://github.com/thiagocabral22/agente-incidentes-ia/actions/workflows/tests.yml/badge.svg)](https://github.com/thiagocabral22/agente-incidentes-ia/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Dois agentes de IA que transformam a saída de detectores de segurança em relatórios de incidente revisados, com um portão determinístico contra alucinações.**

LLMs escrevem bem, mas inventam coisas. Num relatório de incidente, um IP alucinado pode levar alguém a bloquear o host errado, ou a não bloquear o certo. Aqui, o texto gerado pela IA só é aceito depois que **código** confere cada indicador contra os dados originais e um segundo agente revisa o julgamento.

```mermaid
flowchart LR
    DET["JSON do detector<br/>(phishing / força bruta)"] --> RED["Agente Redator<br/>(LLM)"]
    RED -->|rascunho| CHK["Checklist determinístico<br/>anti-alucinação"]
    CHK -->|reprovado + feedback| RED
    CHK -->|ok| REV["Agente Revisor<br/>(LLM)"]
    REV -->|reprovado + feedback| RED
    REV -->|aprovado| OUT["Relatório final<br/>+ histórico no SQLite"]
```

## Destaques

- **Anti-alucinação em código, não em prompt.** Todo indicador citado precisa existir nos dados de entrada, e IPs, URLs, e-mails e hashes inventados no texto livre são barrados. Um checklist não pode ser "convencido" por um texto bem escrito, nem por prompt injection.
- **Loop de revisão no estilo de um SOC.** O Redator recebe feedback específico e o rascunho anterior e corrige só o que foi apontado (até 3 tentativas). Se a revisão falha, o resultado é *não aprovado* (fail closed).
- **IA 100% local.** O modelo roda no [Ollama](https://ollama.com) (`qwen2.5:7b-instruct`): os dados do incidente nunca saem da máquina, sem chave de API nem provedor externo.
- **Motor de IA plugável.** Só um arquivo (`app/agents/base.py`) conhece o motor, e um teste quebra o build se outro módulo o mencionar. A troca de Groq para Ollama não tocou nenhum agente.
- **Validado com modelos reais.** Os testes end-to-end com modelos de verdade revelaram falhas de desenho que os testes unitários não pegavam. Elas estão documentadas, com o ajuste feito para cada uma. Depois dos ajustes: **8 de 8 execuções aprovadas** em no máximo 2 tentativas.
- **155 testes automatizados**, sem rede e sem GPU (o motor é mockado), rodando na CI.

## Rodando em 1 minuto

```bash
ollama pull qwen2.5:7b-instruct          # modelo local (~4,7 GB)

cd agente-incidentes
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload            # Swagger em http://127.0.0.1:8000/docs

curl -s -X POST http://127.0.0.1:8000/incidentes/gerar \
  -H "Content-Type: application/json" \
  -d @examples/exemplo_bruteforce.json
```

Sem GPU ou sem Ollama? Rode só os testes com `pytest`, ou use o motor simulado descrito na documentação.

## Stack

Python 3.11+ · FastAPI · Pydantic v2 · SQLite · Ollama · pytest · GitHub Actions

## Documentação completa

A documentação completa está em **[`agente-incidentes/README.md`](agente-incidentes/README.md)**: arquitetura, regras de aterramento dos indicadores, decisões de design, o que os testes com modelos reais revelaram, segurança, testes e próximos passos.

## Licença

[MIT](LICENSE)
