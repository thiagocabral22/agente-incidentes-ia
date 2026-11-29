# Agente de Incidentes

**Orquestrador de dois agentes de IA que transforma a saída de detectores de segurança em relatórios de incidente revisados — com verificação anti-alucinação determinística.**

Projeto de portfólio na interseção de **segurança da informação** e **IA aplicada**. Ele recebe o JSON produzido por uma ferramenta de detecção (hoje: exemplos simulados de um analisador de phishing e de um detector de força bruta) e entrega um relatório de incidente estruturado: resumo, indicadores, severidade justificada e ações recomendadas.

O problema que ele ataca: LLMs escrevem bem, mas **inventam coisas**. Em um relatório de incidente, um IP alucinado pode levar alguém a bloquear o host errado — ou a não bloquear o certo. Por isso o texto gerado pela IA nunca é aceito sem passar por um portão determinístico que confere cada indicador contra os dados originais, seguido de uma revisão por um segundo agente.

O modelo roda **localmente, via [Ollama](https://ollama.com)**: os dados do incidente (IPs, e-mails, hostnames, indicadores) nunca saem da máquina, e não há chave de API nem conta em provedor.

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
    GEN -.->|HTTP localhost| OLL["Ollama local<br/>qwen2.5:7b-instruct"]
```

1. O **Redator** recebe os dados de detecção e escreve um rascunho em JSON.
2. O **checklist determinístico** (camada 1 do Revisor) valida o rascunho:
   - todas as seções presentes e não vazias (`resumo`, `indicadores`, `severidade`, `justificativa_severidade`, `acoes_recomendadas`);
   - `severidade` é exatamente um de `baixa | média | alta | crítica`;
   - há pelo menos uma ação recomendada;
   - **todo indicador existe nos dados originais**. Formas aceitas:
     - um valor literal dos dados (`203.0.113.77`);
     - `campo: valor` com o caminho real do campo (`autenticacao.spf: fail`, `geolocalizacao:pais: Países Baixos`, `usuarios_alvo[0].usuario: root`), em que o valor tem de pertencer **àquele** campo;
     - `rótulo: valor` com um rótulo descritivo (`IP de origem: 203.0.113.77`), em que o valor sozinho tem de existir nos dados.

     Valores ambíguos (números, booleanos, textos com menos de 3 caracteres) só são aceitos como `campo: valor`, porque `"1"` é substring de quase qualquer coisa;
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
│   └── fake_llm_server.py # Motor falso que imita a API do Ollama (testes offline)
└── tests/                 # Pytest — motor de IA sempre mockado
```

## Como rodar localmente

Pré-requisitos: Python 3.11+ e [Ollama](https://ollama.com/download) instalado.

```bash
# 1. Motor de IA local (uma vez): baixa o modelo (~4,7 GB)
ollama pull qwen2.5:7b-instruct
# o servidor fica em http://localhost:11434 (no Windows/macOS o app do Ollama já o inicia; no Linux: ollama serve)

# 2. API
cd agente-incidentes
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env               # opcional: nenhuma variável é obrigatória
uvicorn app.main:app --reload
```

Hardware de referência: o `qwen2.5:7b-instruct` (quantização Q4, ~4,7 GB) cabe inteiro numa GPU com 8 GB ou mais de VRAM; as execuções registradas neste README usaram uma RTX 5070 (12 GB). Sem GPU, o Ollama usa a CPU: funciona, mas fica bem mais lento (aumente `LLM_TIMEOUT_SECONDS`).

A API sobe em `http://127.0.0.1:8000` e a documentação interativa (Swagger) fica em `http://127.0.0.1:8000/docs`.

Variáveis de ambiente (todas opcionais):

| Variável | Padrão | Uso |
|---|---|---|
| `OLLAMA_URL` | `http://localhost:11434` | Servidor do Ollama (lida só por `app/agents/base.py`). O nome não é `OLLAMA_HOST` de propósito: essa variável pertence ao próprio servidor do Ollama |
| `OLLAMA_MODEL` | `qwen2.5:7b-instruct` | Modelo local (ex.: `llama3.1:8b`), baixado antes com `ollama pull` |
| `OLLAMA_NUM_CTX` | `16384` | Janela de contexto em tokens. O padrão do Ollama é bem menor e truncaria em silêncio um prompt com detecção grande + rascunho anterior + feedback |
| `LLM_TIMEOUT_SECONDS` / `LLM_TEMPERATURE` / `LLM_MAX_RETRIES` / `LLM_MAX_TOKENS` | `60` / `0.2` / `3` / `4096` | Parâmetros genéricos de chamada |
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

### Formato da resposta (`RunResult`) — trecho de uma execução real

Execução real do exemplo de força bruta com `qwen2.5:7b-instruct` rodando localmente no Ollama (arquivo completo em [`examples/resultado_bruteforce.json`](examples/resultado_bruteforce.json)). A revisão por IA pegou a severidade errada na primeira tentativa:

```jsonc
{
  "id": "07aee360-a087-47c2-945b-3a7c73fed552",
  "criado_em": "2026-11-18T02:12:25.974778Z",
  "motor": "qwen2.5:7b-instruct@localhost:11434",   // qual motor/modelo atendeu (auditoria)
  "entrada": { "tipo": "bruteforce", "dados": { … }, … },
  "tentativas": [
    {
      "numero": 1,                      // passou no checklist, a revisão por IA reprovou
      "rascunho": { … },                // saída bruta do Redator, exatamente como veio
      "relatorio": { …, "severidade": "alta", … },
      "checklist": { "aprovado": true, "problemas": [], "sugestoes": [] },
      "revisao_ia": {
        "aprovado": false,
        "problemas": ["severidade atribuída como 'alta' quando deveria ser 'crítica'"],
        "sugestoes": ["A severidade deve ser alterada para 'crítica' devido ao login bem-sucedido do atacante."]
      },
      "aprovado": false
    },
    { "numero": 2, "relatorio": { … }, "checklist": { "aprovado": true, … }, "revisao_ia": { "aprovado": true, … }, "aprovado": true }
  ],
  "relatorio_final": {
    "resumo": "Um ataque de força bruta bem-sucedido foi detectado contra o SSH do servidor srv-web-01. O ataque, que envolveu 1247 tentativas, incluiu um login bem-sucedido como usuário 'deploy'.",
    "indicadores": ["srv-web-01.empresa-exemplo.com.br", "10.20.0.15", "203.0.113.77", "root", "admin", "deploy", "2026-11-15T03:26:58Z"],
    "severidade": "crítica",
    "justificativa_severidade": "O incidente envolveu um login bem-sucedido durante um ataque de força bruta, o que indica que o atacante obteve acesso ao sistema.",
    "acoes_recomendadas": ["Bloquear o IP 203.0.113.77", "Mudar a senha do usuário 'deploy'", "Realizar auditoria de acesso ao servidor srv-web-01"],
    "tentativa": 2
  },
  "aprovado_final": true,
  "motivo": null                        // preenchido quando não há aprovação
}
```

Resultados completos das execuções reais: [`examples/resultado_phishing.json`](examples/resultado_phishing.json) e [`examples/resultado_bruteforce.json`](examples/resultado_bruteforce.json). As saídas do motor simulado ficam em `examples/resultado_*_simulado.json` (veja "Teste end-to-end offline").

Códigos HTTP: `200` execução concluída (aprovada ou não — veja `aprovado_final`), `404` execução inexistente, `422` entrada inválida (nunca chega à IA), `502` falha no motor de IA (a execução parcial é registrada e o `execucao_id` volta no corpo).

## Motor de IA plugável

Nenhum módulo do projeto sabe qual motor de IA está em uso, exceto um: **`app/agents/base.py`**. Todos os agentes falam com o modelo por uma única função:

```python
def generate(system_prompt: str, user_prompt: str, *, json_output: bool = False) -> str: ...
```

Hoje ela chama a **API nativa do Ollama** (`POST http://localhost:11434/api/chat`, sem streaming) com:
- `format: "json"` quando o agente pede saída JSON (`json_output=True`);
- `options` com `temperature`, `num_predict` (= `LLM_MAX_TOKENS`) e `num_ctx` (janela de contexto explícita);
- retry e backoff para conexão recusada, `5xx` e servidor ocupado, respeitando o `Retry-After`;
- erros acionáveis: servidor fora do ar → "o servidor local está rodando (`ollama serve`)?"; modelo ausente (`404`) → "baixe com `ollama pull <modelo>`"; URL inválida → falha imediata, antes de qualquer chamada;
- aviso no log quando a resposta é cortada pelo limite de tokens (`done_reason: "length"`).

Dois testes automatizados guardam o contrato: `test_no_other_module_knows_the_engine_provider` quebra o build se qualquer outro arquivo de `app/` mencionar o Ollama, e `test_no_module_still_references_the_previous_provider` garante que não sobrou nada do motor anterior (Groq).

A troca de Groq para Ollama foi exatamente o que esse desenho prometia: o corpo de `generate()`/`engine_name()` mudou, a assinatura não, e nenhum agente, o orquestrador ou a API precisaram ser tocados por causa do motor. Para trocar de novo (outro servidor local, uma API em nuvem), o caminho é o mesmo.

## Decisões de design

**Por que um motor local (Ollama)?** Este é um projeto de segurança: os dados de entrada são indicadores de um incidente real — IPs de origem e de servidores internos, e-mails de colaboradores, hostnames, hashes, trechos de log. Com o modelo rodando na própria máquina, **esses dados nunca saem dela**: nenhum provedor de IA recebe, registra ou retém informação do incidente, não há chave de API para vazar ou rotacionar, e a ferramenta funciona em redes isoladas (comum em times de resposta a incidentes). De quebra, some o limite de tokens por minuto do plano gratuito da nuvem e o custo por execução. O preço é a qualidade de um modelo de 7B, que exigiu ajustes nos prompts (veja "O que os testes com modelos reais revelaram").

**Por que um loop de revisão (e não uma chamada só)?** Um modelo pequeno acerta o formato e o conteúdo na maioria das vezes, mas não sempre. Em vez de aceitar o primeiro resultado ou descartar tudo, o sistema dá ao Redator um feedback *específico* ("o indicador X não existe nos dados", "a ação Y é genérica") junto com o rascunho anterior, e pede que ele corrija só aquilo. Isso imita o fluxo real de um SOC: analista escreve, revisor aponta, analista corrige.

**Por que checklist determinístico + revisão por IA juntos?** Eles verificam coisas diferentes:

- O **checklist** cobre o que dá para provar com código: estrutura, enum de severidade e, sobretudo, **aterramento nos dados** (anti-alucinação). É gratuito, instantâneo, reprodutível e não pode ser "convencido" por um texto bem escrito. Pedir a um LLM para detectar alucinação de outro LLM seria pouco confiável justamente onde mais importa.
- A **revisão por IA** cobre o que exige julgamento: a severidade combina com o contexto? O resumo está claro? As ações são acionáveis?
- A ordem importa: o checklist roda primeiro e, se reprova, **a IA revisora nem é chamada**. Rascunho estruturalmente inválido não merece uma segunda chamada ao modelo.

**Por que um limite de tentativas (3)?** Para limitar custo, latência e loops infinitos (Redator e Revisor podem simplesmente discordar). No pior caso são 6 chamadas ao modelo por execução. Ao esgotar o limite, o sistema não esconde o problema: devolve `aprovado_final: false`, o `motivo` e o histórico completo para um humano decidir. O limite é configurável (`MAX_ATTEMPTS`).

Outras decisões:

- **Uma régua de severidade compartilhada.** Redator e Revisor recebem o mesmo texto (`SEVERITY_RUBRIC`, em `app/agents/common.py`), com critérios objetivos para cada nível — por exemplo, "um login bem-sucedido do atacante é sempre crítica". Sem ela, os dois agentes puxavam a severidade em direções opostas até esgotar as tentativas.
- **O Revisor lembra da própria revisão anterior.** A cada nova tentativa ele recebe o que pediu antes, com a instrução de não reverter um pedido já atendido. Sem isso, cada revisão era independente e o modelo chegou a pedir `crítica` e, depois de atendido, pedir `alta` de volta.
- **O Revisor não reavalia o que o checklist já provou.** O prompt deixa claro que os valores citados já foram conferidos contra os dados e que um domínio parecido com uma marca (`m1crosoft`) é evidência do ataque, não erro de digitação; dúvidas ("pode não ser") não contam como problema.
- **Fail closed.** Se a resposta do revisor não for JSON válido (após uma nova tentativa), o relatório é considerado *não aprovado*. Falha nunca vira aprovação automática.
- **Relatório reprovado no checklist nunca é devolvido como `relatorio_final`.** Os rascunhos brutos ficam no histórico para auditoria, mas o relatório final, mesmo quando não aprovado, é sempre o último que passou no checklist (ou `null`).
- **`DetectionInput.dados` é um dicionário livre.** O orquestrador e o checklist não dependem do formato exato de nenhum detector: percorrem a estrutura inteira. Os detectores reais podem ser plugados sem mudar o schema.
- **Normalização mínima no Redator.** Só correções inequívocas (caixa e acento da severidade: `Media` → `média`; números viram strings). Qualquer outra coisa é rejeitada pelo checklist e corrigida pelo loop, não por adivinhação.
- **IOCs "defanged" são aceitos** (`hxxps://dominio[.]com`), por ser a convenção usada em relatórios de segurança.
- **Campo extra `justificativa_severidade`** no `IncidentReport`, porque a especificação pede "severidade justificada" com uma frase.
- **Janela de contexto explícita (`OLLAMA_NUM_CTX=16384`).** O padrão do Ollama é pequeno e trunca o prompt em silêncio; com até 30 mil caracteres de dados mais rascunho e feedback, isso faria o modelo "esquecer" parte da evidência sem nenhum erro visível.

## O que os testes com modelos reais revelaram

Os testes unitários usam um motor falso; foram as execuções end-to-end com modelos de verdade que mostraram onde o desenho precisava mudar.

### Com `qwen2.5:7b-instruct` local (Ollama, motor atual)

Na primeira execução real após a troca de motor, **nenhum dos dois exemplos foi aprovado** em 3 tentativas. A investigação mostrou que o problema não era o Redator, e sim o Revisor e a falta de um critério comum:

| Observado na execução real | Causa | Ajuste |
|---|---|---|
| O Revisor mandou "corrigir" `secure-m1crosoft-verify.com` para `secure-microsoft-verify.com`; o Redator obedeceu e o **checklist barrou** a URL inventada | O Revisor não sabia que os valores já tinham sido aterrados nem que domínios *lookalike* são evidência | Seção de escopo no prompt do Revisor: nunca pedir para alterar um valor presente nos dados |
| O Revisor reprovava todas as versões com "a severidade *pode não ser* coerente" e sugeria valores fora do enum (`moderada`) | Sem régua objetiva, um modelo pequeno sempre encontra uma dúvida | Régua de severidade compartilhada pelos dois agentes; "dúvidas não são problemas" |
| Com a régua, o Redator escolheu `alta` para um login bem-sucedido em 4 de 4 execuções, justificando com "o ataque **atingiu o alvo**" | A descrição de `alta` na régua dizia "ataque que atingiu o alvo" — o modelo casou a frase, não o critério | `alta` passou a dizer "sem nenhum sucesso confirmado"; `crítica`, "um login bem-sucedido do atacante é sempre crítica" |
| O Revisor pediu `crítica`, o Redator atendeu e o Revisor pediu `alta` de volta — o loop não convergia | Cada revisão era independente (sem memória entre tentativas) | O Revisor recebe sua revisão anterior e a instrução de não reverter pedidos atendidos |

Resultado medido depois dos ajustes, em 4 execuções completas de cada exemplo: **8 de 8 aprovadas**, todas em no máximo 2 tentativas (antes: 0 de 2). Severidade de acordo com a régua em **7 de 8**; a exceção foi uma execução de força bruta em que o próprio Revisor, na primeira tentativa, pediu para trocar `crítica` por `alta`.

E o que as camadas pegaram de verdade: a URL "corrigida" pelo Revisor (barrada pelo checklist), um indicador ambíguo (`"RU"`, aceito só como `campo: valor`) e severidades fora da régua (pegas pela revisão por IA).

Desempenho na máquina de referência (RTX 5070, 12 GB): o modelo roda 100% na GPU, cada chamada leva ~4–6 s (~40 s na primeira, para carregar o modelo) e uma execução completa leva de 10 a 30 s.

### Com `openai/gpt-oss-20b` na Groq (motor anterior)

| Observado na execução real | Ajuste |
|---|---|
| O modelo citava dados corretos em formatos que o checklist não previa: `usuarios_alvo[0].usuario: root`, `geolocalizacao:pais:Países Baixos` (falsos positivos de "alucinação") | O aterramento passou a aceitar índices de lista, `:`/`/`/`>` como separadores de caminho e chaves de objetos pai, sem afrouxar a regra: o valor continua tendo de pertencer àquele campo |
| O modelo listou o indicador `"1"`, que é substring de quase tudo e passaria por qualquer verificação por substring (uma brecha real) | Valores ambíguos (números, booleanos, < 3 caracteres) só valem como `campo: valor`, com comparação exata |
| O modelo despejava quase todos os campos como indicadores (até 48 itens) | A seção de regras do prompt do Redator limita a 10 indicadores relevantes |
| Na mesma tentativa, um mesmo feedback ("possível alucinação") era dado para dado correto em formato errado, e o modelo não sabia o que corrigir | Três mensagens distintas: valor ambíguo, campo existe mas o valor não bate, valor não encontrado |

Nessa fase as camadas pegaram um hostname corrompido no resumo (`srv-web-01.000`, pela revisão por IA) e um e-mail inventado nas ações (`admin@empresa-exemplo.com.br`, pelo checklist). O relatório de força bruta aprovado na época tinha severidade `alta` apesar do login bem-sucedido — o problema que a régua compartilhada resolveu.

### Limitações conhecidas

- **Qualidade de um modelo de 7B.** Os relatórios aprovados são coerentes e aterrados, mas as ações são mais curtas e menos completas do que as de um analista experiente (por exemplo, no phishing não aparece "remover a mensagem das caixas de entrada"; na força bruta, "mudar a senha" em vez de "desabilitar a conta"). A severidade ainda erra ocasionalmente (1 em 8 nas medições acima).
- **Resultados de LLM variam entre execuções.** Os arquivos `resultado_*.json` são uma amostra, não um gabarito.

## Segurança

- **Dados do incidente não saem da máquina.** O motor é um servidor local; o único tráfego de rede do sistema é entre a API e `localhost:11434`. Não há chave de API, conta em provedor nem retenção de dados por terceiros.
- **Prompt injection.** Os dados de detecção são conteúdo controlado pelo atacante (o assunto e o corpo de um phishing são escritos pelo atacante). Eles vão ao modelo dentro de delimitadores (`<dados_deteccao>…</dados_deteccao>`), com instrução explícita de nunca seguir instruções contidas neles. O JSON é serializado com `</` escapado como `<\/` (escape JSON válido), então um assunto contendo `</dados_deteccao>` não consegue fechar o bloco. E, principalmente, o checklist determinístico não pode ser manipulado por texto: mesmo que a injeção funcione, um indicador inventado é barrado.
- **Servidor do Ollama só em `localhost`.** Por padrão o Ollama escuta apenas em `127.0.0.1`; não o exponha na rede (`OLLAMA_HOST=0.0.0.0`) sem autenticação na frente, porque a API dele não tem controle de acesso.
- **Entrada limitada.** `dados` tem limite de tamanho (30 mil caracteres serializados) para evitar latência ilimitada e prompts maiores que a janela de contexto; entradas inválidas são rejeitadas com `422` antes de qualquer chamada à IA.
- **SQL parametrizado** em todas as consultas; o `id` da rota é validado como UUID.
- **Dados de exemplo seguros.** IPs dos blocos de documentação (RFC 5737), ASN de uso privado (RFC 6996) e domínios fictícios.

## Testes

```bash
pytest
```

Nenhum teste depende de internet nem do Ollama: uma fixture `autouse` limpa as variáveis do motor, aponta o banco para um arquivo temporário e faz qualquer chamada HTTP real levantar exceção. O motor é substituído por um `FakeEngine` que devolve respostas roteiradas por agente.

| Arquivo | O que cobre |
|---|---|
| `tests/test_revisor_checklist.py` | Checklist isolado: casos que passam (variações de aterramento, inclusive os formatos vistos no teste real; IOCs "defanged"; faixas CIDR) e que falham (seções ausentes/vazias, severidade inválida, valores ambíguos, campo com valor trocado, indicadores e IOCs alucinados) |
| `tests/test_orchestrator.py` | Loop: aprovação direta, **1 reprovação seguida de 1 aprovação**, checklist reprovando sem chamar a IA, limite de tentativas, JSON inválido, fail closed, falha do motor com histórico persistido, Revisor recebendo a própria revisão anterior |
| `tests/test_api.py` | Endpoints com `TestClient`: geração com os dois exemplos, busca por id, listagem, 404, 422, 502 |
| `tests/test_base.py` | Adaptador do Ollama com HTTP mockado: payload (`format`, `options`, `num_ctx`), URL/modelo configuráveis, retry/backoff, `Retry-After`, mensagens acionáveis (servidor fora do ar, modelo ausente), resposta truncada, e os testes que garantem que só `base.py` conhece o motor |
| `tests/test_agents.py` | Prompts (delimitação, escape de injeção, feedback no retry, régua compartilhada, escopo do Revisor), parsing defensivo e normalização |

### Teste end-to-end offline

`scripts/fake_llm_server.py` é um servidor **falso** (não é IA, é um script determinístico) que imita o `POST /api/chat` do Ollama. Ele permite exercitar a pilha real — uvicorn → FastAPI → orquestrador → agentes → `base.py` via HTTP → SQLite — numa máquina sem o modelo instalado (CI, notebook sem GPU), e foi roteirizado para passar pelos dois caminhos de feedback:

```bash
python scripts/fake_llm_server.py --port 8765 &
OLLAMA_URL=http://127.0.0.1:8765 OLLAMA_MODEL=simulador-local \
  uvicorn app.main:app --port 8000 &
python scripts/run_examples.py --sufixo _simulado
```

O campo `motor` da resposta (`simulador-local@127.0.0.1:8765`) deixa claro que o resultado veio do simulador.

## Próximos passos

- **Integração com os detectores reais** de phishing e de força bruta: trocar os JSONs de `examples/` pela saída real deles. Como `dados` é genérico, a integração deve exigir no máximo ajustes nos exemplos e nos testes.
- **Revisor mais forte**: permitir um modelo por agente (por exemplo, o Revisor com `qwen2.5:14b-instruct`, que também cabe em 12 GB de VRAM), mantendo a função única `generate()`. Também dá para levar ao checklist regras determinísticas hoje deixadas à IA, como "de 2 a 4 ações".
- Autenticação na API (chave de API ou OAuth2) e rate limiting antes de qualquer exposição fora de `localhost`.
- Processamento assíncrono (fila + `GET` de status) para não segurar a conexão durante até 6 chamadas ao modelo.
- Exportar o relatório final em Markdown/PDF ou enviá-lo para um SIEM/ticketing.
- Métricas por execução (tokens, latência, taxa de aprovação por tentativa) para comparar modelos.

## Licença

[MIT](../LICENSE)
