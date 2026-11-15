# Agente de Incidentes

**Orquestrador de dois agentes de IA que transforma a saída de detectores de segurança em relatórios de incidente revisados — com verificação anti-alucinação determinística.**

Projeto de portfólio na interseção de **segurança da informação** e **IA aplicada**. Ele recebe o JSON produzido por uma ferramenta de detecção (hoje: exemplos simulados de um analisador de phishing e de um detector de força bruta) e entrega um relatório de incidente estruturado: resumo, indicadores, severidade justificada e ações recomendadas.

O problema que ele ataca: LLMs escrevem bem, mas **inventam coisas**. Em um relatório de incidente, um IP alucinado pode levar alguém a bloquear o host errado — ou a não bloquear o certo. Por isso o texto gerado pela IA nunca é aceito sem passar por um portão determinístico que confere cada indicador contra os dados originais, seguido de uma revisão por um segundo agente.

---

## Como funciona

```mermaid
flowchart TD
    DET["Detector<br/>(phishing / força bruta)"] -->|JSON de detecção| API["POST /incidentes/gerar"]
    API --> ORQ{{"Orquestrador<br/>até 3 tentativas"}}
    ORQ --> RED["Agente Redator<br/>(LLM)"]
    RED -->|rascunho JSON| CHK["Revisor · camada 1<br/>checklist determinístico<br/>sem custo de IA"]
    CHK -->|reprovado + feedback| RED
    CHK -->|ok| REV["Revisor · camada 2<br/>revisão por IA (LLM)"]
    REV -->|reprovado + feedback| RED
    REV -->|aprovado| RES["RunResult<br/>histórico completo"]
    ORQ -.->|tentativas esgotadas<br/>aprovado_final = false| RES
    RES --> DB[("SQLite")]
    RED -.-> GEN["agents/base.py<br/>generate()"]
    REV -.-> GEN
    GEN -.-> GROQ["Groq API (hoje)"]
    GEN -.-> OLL["Ollama local (próximo passo)"]
```

1. O **Redator** recebe os dados de detecção e escreve um rascunho em JSON.
2. O **checklist determinístico** (camada 1 do Revisor) valida o rascunho:
   - todas as seções presentes e não vazias (`resumo`, `indicadores`, `severidade`, `justificativa_severidade`, `acoes_recomendadas`);
   - `severidade` é exatamente um de `baixa | média | alta | crítica`;
   - há pelo menos uma ação recomendada;
   - **todo indicador existe nos dados originais** — como valor/substring literal, ou no formato `campo: valor` com o nome real do campo;
   - nenhum IP, URL, e-mail ou hash citado no resumo, na justificativa ou nas ações está ausente dos dados.
3. Se o checklist reprova, o feedback volta direto ao Redator — **a revisão por IA nem é chamada**.
4. Se passa, a **revisão por IA** (camada 2) avalia coerência da severidade, clareza do resumo e se as ações são específicas o bastante para alguém agir.
5. Reprovado → o Redator recebe o rascunho anterior + os problemas apontados e corrige só o que foi pedido. Limite: 3 tentativas.
6. Toda execução (entrada, rascunhos brutos, resultados de cada camada, relatório final) é salva no SQLite.

## Estrutura

```
agente-incidentes/
├── app/
│   ├── main.py            # API REST (FastAPI)
│   ├── models.py          # Schemas Pydantic (contrato da API)
│   ├── orchestrator.py    # Loop redigir → checar → revisar
│   ├── config.py          # Configurações genéricas (.env)
│   ├── storage.py         # Persistência SQLite (sqlite3 da stdlib)
│   └── agents/
│       ├── base.py        # ÚNICO ponto de contato com o motor de IA
│       ├── common.py      # Renderização de prompts e parsing defensivo de JSON
│       ├── redator.py     # Agente Redator
│       └── revisor.py     # Agente Revisor (checklist + revisão por IA)
├── examples/              # Entradas de exemplo e resultados end-to-end
├── scripts/
│   ├── run_examples.py    # Roda os exemplos contra a API e salva os resultados
│   └── fake_llm_server.py # Motor falso compatível com OpenAI (testes offline)
└── tests/                 # Pytest — motor de IA sempre mockado
```

## Como rodar localmente

Pré-requisito: Python 3.11+.

```bash
cd agente-incidentes
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env               # depois edite e preencha GROQ_API_KEY
uvicorn app.main:app --reload
```

A API sobe em `http://127.0.0.1:8000` e a documentação interativa (Swagger) fica em `http://127.0.0.1:8000/docs`.

Variáveis de ambiente (todas opcionais, exceto a chave):

| Variável | Padrão | Uso |
|---|---|---|
| `GROQ_API_KEY` | — | Chave do motor de IA (lida só por `app/agents/base.py`) |
| `GROQ_MODEL` | `llama-3.1-8b-instant` | Modelo |
| `GROQ_API_URL` | endpoint público da Groq | Qualquer servidor compatível com OpenAI |
| `LLM_TIMEOUT_SECONDS` / `LLM_TEMPERATURE` / `LLM_MAX_RETRIES` | `60` / `0.2` / `3` | Parâmetros genéricos de chamada |
| `DB_PATH` | `data/incidentes.db` | Arquivo SQLite |
| `MAX_ATTEMPTS` | `3` | Limite de tentativas do loop |
| `LOG_LEVEL` | `INFO` | Nível de log |

## Exemplos de uso (curl)

```bash
# Healthcheck (não chama a IA)
curl -s http://127.0.0.1:8000/health

# Gerar relatório a partir do exemplo de phishing
curl -s -X POST http://127.0.0.1:8000/incidentes/gerar \
  -H "Content-Type: application/json" \
  -d @examples/exemplo_phishing.json | python -m json.tool

# Gerar relatório a partir do exemplo de força bruta
curl -s -X POST http://127.0.0.1:8000/incidentes/gerar \
  -H "Content-Type: application/json" \
  -d @examples/exemplo_bruteforce.json | python -m json.tool

# Buscar uma execução salva (use o "id" retornado acima)
curl -s http://127.0.0.1:8000/incidentes/<id> | python -m json.tool

# Listar as execuções mais recentes
curl -s "http://127.0.0.1:8000/incidentes?limite=10" | python -m json.tool
```

Ou rode os dois exemplos de uma vez e salve as respostas em `examples/resultado_<tipo>.json`:

```bash
python scripts/run_examples.py
```

### Formato da resposta (`RunResult`, resumido)

```jsonc
{
  "id": "df73829e-…",
  "criado_em": "2026-11-15T07:47:06Z",
  "motor": "llama-3.1-8b-instant@api.groq.com",   // qual motor/modelo atendeu (auditoria)
  "entrada": { "tipo": "bruteforce", "dados": { … }, … },
  "tentativas": [
    {
      "numero": 1,
      "rascunho": { … },                // saída bruta do Redator, exatamente como veio
      "relatorio": null,                // só existe se passou no checklist
      "checklist": { "aprovado": false, "problemas": ["O indicador \"IP de origem: 203.0.113.77\" não aparece nos dados de entrada (possível alucinação)…"], "sugestoes": [ … ] },
      "revisao_ia": null,               // pulada: o checklist reprovou
      "aprovado": false
    },
    { "numero": 2, "relatorio": { … }, "checklist": { "aprovado": true, … }, "revisao_ia": { "aprovado": true, … }, "aprovado": true }
  ],
  "relatorio_final": {
    "resumo": "O IP 203.0.113.77 executou 1247 tentativas de autenticação SSH malsucedidas…",
    "indicadores": ["203.0.113.77", "srv-web-01.empresa-exemplo.com.br", "tentativas_falhas: 1247", "deploy"],
    "severidade": "crítica",
    "justificativa_severidade": "O ataque de força bruta resultou em acesso válido ao servidor.",
    "acoes_recomendadas": ["Bloquear o IP 203.0.113.77 no firewall de borda…", "…"],
    "tentativa": 2
  },
  "aprovado_final": true,
  "motivo": null                        // preenchido quando não há aprovação
}
```

Exemplos completos: [`examples/resultado_bruteforce_simulado.json`](examples/resultado_bruteforce_simulado.json) e [`examples/resultado_phishing_simulado.json`](examples/resultado_phishing_simulado.json) (gerados com o motor simulado; veja "Teste end-to-end offline").

Códigos HTTP: `200` execução concluída (aprovada ou não — veja `aprovado_final`), `404` execução inexistente, `422` entrada inválida (nunca chega à IA), `502` falha no motor de IA (a execução parcial é registrada e o `execucao_id` volta no corpo).

## Motor de IA plugável

Nenhum módulo do projeto sabe qual provedor de IA está em uso, exceto um: **`app/agents/base.py`**. Todos os agentes falam com o modelo por uma única função:

```python
def generate(system_prompt: str, user_prompt: str, *, json_output: bool = False) -> str: ...
```

Hoje ela chama a API da Groq (formato Chat Completions, compatível com OpenAI), com retry e backoff para `429`/`5xx`, respeito ao `Retry-After`, fallback quando o modo JSON falha e redação da chave em mensagens de erro. Um teste automatizado (`test_no_other_module_knows_the_engine_provider`) quebra o build se qualquer outro arquivo de `app/` mencionar o provedor.

**Trocar para Ollama local** significa reescrever só o corpo de `generate()` (e `engine_name()`), mantendo a assinatura:

```python
def generate(system_prompt: str, user_prompt: str, *, json_output: bool = False) -> str:
    settings = get_settings()
    payload = {
        "model": os.getenv("OLLAMA_MODEL", "llama3.1:8b"),
        "messages": [{"role": "system", "content": system_prompt},
                     {"role": "user", "content": user_prompt}],
        "stream": False,
        "options": {"temperature": settings.llm_temperature},
    }
    if json_output:
        payload["format"] = "json"
    response = requests.post(f"{os.getenv('OLLAMA_URL', 'http://localhost:11434')}/api/chat",
                             json=payload, timeout=settings.llm_timeout_seconds)
    if response.status_code >= 400:
        raise LLMError(f"AI engine returned HTTP {response.status_code}")
    return response.json()["message"]["content"]
```

Atalho para experimentar sem mexer no código: o Ollama também expõe um endpoint compatível com OpenAI, então `GROQ_API_URL=http://localhost:11434/v1/chat/completions`, `GROQ_MODEL=llama3.1:8b` e qualquer valor em `GROQ_API_KEY` devem funcionar com o `base.py` atual (os nomes das variáveis só ficam enganosos).

## Decisões de design

**Por que um loop de revisão (e não uma chamada só)?** Um modelo pequeno acerta o formato e o conteúdo na maioria das vezes, mas não sempre. Em vez de aceitar o primeiro resultado ou descartar tudo, o sistema dá ao Redator um feedback *específico* ("o indicador X não existe nos dados", "a ação Y é genérica") junto com o rascunho anterior, e pede que ele corrija só aquilo. Isso imita o fluxo real de um SOC: analista escreve, revisor aponta, analista corrige.

**Por que checklist determinístico + revisão por IA juntos?** Eles verificam coisas diferentes:

- O **checklist** cobre o que dá para provar com código: estrutura, enum de severidade e, sobretudo, **aterramento nos dados** (anti-alucinação). É gratuito, instantâneo, reprodutível e não pode ser "convencido" por um texto bem escrito. Pedir a um LLM para detectar alucinação de outro LLM seria pouco confiável justamente onde mais importa.
- A **revisão por IA** cobre o que exige julgamento: a severidade combina com o contexto? O resumo está claro? As ações são acionáveis?
- A ordem importa: o checklist roda primeiro e, se reprova, **a IA revisora nem é chamada**. Rascunho estruturalmente inválido não merece uma segunda chamada paga.

**Por que um limite de tentativas (3)?** Para limitar custo, latência e loops infinitos (Redator e Revisor podem simplesmente discordar). No pior caso são 6 chamadas ao modelo por execução. Ao esgotar o limite, o sistema não esconde o problema: devolve `aprovado_final: false`, o `motivo` e o histórico completo para um humano decidir. O limite é configurável (`MAX_ATTEMPTS`).

Outras decisões:

- **Fail closed.** Se a resposta do revisor não for JSON válido (após uma nova tentativa), o relatório é considerado *não aprovado*. Falha nunca vira aprovação automática.
- **Relatório reprovado no checklist nunca é devolvido como `relatorio_final`.** Os rascunhos brutos ficam no histórico para auditoria, mas o relatório final, mesmo quando não aprovado, é sempre o último que passou no checklist (ou `null`).
- **`DetectionInput.dados` é um dicionário livre.** O orquestrador e o checklist não dependem do formato exato de nenhum detector: percorrem a estrutura inteira. Os detectores reais podem ser plugados sem mudar o schema.
- **Normalização mínima no Redator.** Só correções inequívocas (caixa e acento da severidade: `Media` → `média`; números viram strings). Qualquer outra coisa é rejeitada pelo checklist e corrigida pelo loop, não por adivinhação.
- **IOCs "defanged" são aceitos** (`hxxps://dominio[.]com`), por ser a convenção usada em relatórios de segurança.
- **Campo extra `justificativa_severidade`** no `IncidentReport`, porque a especificação pede "severidade justificada" com uma frase.

## Segurança

- **Prompt injection.** Os dados de detecção são conteúdo controlado pelo atacante (o assunto e o corpo de um phishing são escritos pelo atacante). Eles vão ao modelo dentro de delimitadores (`<dados_deteccao>…</dados_deteccao>`), com instrução explícita de nunca seguir instruções contidas neles. O JSON é serializado com `</` escapado como `<\/` (escape JSON válido), então um assunto contendo `</dados_deteccao>` não consegue fechar o bloco. E, principalmente, o checklist determinístico não pode ser manipulado por texto: mesmo que a injeção funcione, um indicador inventado é barrado.
- **Segredos.** A chave fica só no `.env` (ignorado pelo git), é lida só por `base.py`, nunca é logada e é redigida de mensagens de erro (há teste para isso).
- **Entrada limitada.** `dados` tem limite de tamanho (30 mil caracteres serializados) para evitar custo/latência ilimitados ("denial of wallet"); entradas inválidas são rejeitadas com `422` antes de qualquer chamada à IA.
- **SQL parametrizado** em todas as consultas; o `id` da rota é validado como UUID.
- **Dados de exemplo seguros.** IPs dos blocos de documentação (RFC 5737), ASN de uso privado (RFC 6996) e domínios fictícios.

## Testes

```bash
pytest
```

Nenhum teste depende de internet ou de chave válida: uma fixture `autouse` troca a chave por um valor falso, aponta o banco para um arquivo temporário e faz qualquer chamada HTTP real levantar exceção. O motor é substituído por um `FakeEngine` que devolve respostas roteiradas por agente.

| Arquivo | O que cobre |
|---|---|
| `tests/test_revisor_checklist.py` | Checklist isolado: casos que passam (variações de aterramento, IOCs "defanged", faixas CIDR) e que falham (seções ausentes/vazias, severidade inválida, indicadores e IOCs alucinados) |
| `tests/test_orchestrator.py` | Loop: aprovação direta, **1 reprovação seguida de 1 aprovação**, checklist reprovando sem chamar a IA, limite de tentativas, JSON inválido, fail closed, falha do motor com histórico persistido |
| `tests/test_api.py` | Endpoints com `TestClient`: geração com os dois exemplos, busca por id, listagem, 404, 422, 502 |
| `tests/test_base.py` | Adaptador do motor com HTTP mockado: payload, retry/backoff, `Retry-After`, redação da chave, fallback do modo JSON, e o teste que garante que só `base.py` conhece o provedor |
| `tests/test_agents.py` | Prompts (delimitação, escape de injeção, feedback no retry), parsing defensivo e normalização |

### Teste end-to-end offline

`scripts/fake_llm_server.py` é um servidor **falso** (não é IA, é um script determinístico) que fala o formato Chat Completions. Ele permite exercitar a pilha real — uvicorn → FastAPI → orquestrador → agentes → `base.py` via HTTP → SQLite — sem rede e sem chave, e foi roteirizado para passar pelos dois caminhos de feedback:

```bash
python scripts/fake_llm_server.py --port 8765 &
GROQ_API_URL=http://127.0.0.1:8765/v1/chat/completions GROQ_MODEL=simulador-local \
  uvicorn app.main:app --port 8000 &
python scripts/run_examples.py --sufixo _simulado
```

O campo `motor` da resposta (`simulador-local@127.0.0.1:8765`) deixa claro que o resultado veio do simulador.

## Próximos passos

- **Motor de IA local com Ollama**: reescrever `generate()` em `app/agents/base.py` (esboço acima) e renomear as variáveis de ambiente. Nenhum outro arquivo muda.
- **Integração com os detectores reais** de phishing e de força bruta: trocar os JSONs de `examples/` pela saída real deles. Como `dados` é genérico, a integração deve exigir no máximo ajustes nos exemplos e nos testes.
- Autenticação na API (chave de API ou OAuth2) e rate limiting antes de qualquer exposição fora de `localhost`.
- Processamento assíncrono (fila + `GET` de status) para não segurar a conexão durante até 6 chamadas ao modelo.
- Exportar o relatório final em Markdown/PDF ou enviá-lo para um SIEM/ticketing.
- Métricas por execução (tokens, latência, taxa de aprovação por tentativa) para comparar modelos/motores.
