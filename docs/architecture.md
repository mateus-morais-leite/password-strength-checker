# Arquitetura — Password Strength Checker

Este documento descreve a organização modular, o fluxo de dados e as decisões técnicas adotadas no **Password Strength Checker**.

---

## 1. Princípios Arquiteturais

1. **Separação entre núcleo e interface:** toda a lógica de validação, análise, entropia, detecção de padrões e recomendações reside em `src/password_checker/` usando exclusivamente a biblioteca padrão do Python (`stdlib`). A interface web (`src/password_checker/web/`) atua apenas como camada de entrega e serialização.
2. **Modelos imutáveis e sem dados sensíveis:** os resultados são representados por `@dataclass(frozen=True)` e `StrEnum` em `models.py`. Nenhum objeto de resultado armazena a senha original.
3. **Isolamento de rede:** o motor principal é 100% offline. A consulta opcional ao *Have I Been Pwned* fica isolada em `breach.py` e só é executada quando solicitada explicitamente (`check_breach=True`).
4. **Complexidade proporcional:** evita camadas artificiais (como bancos de dados ou pipelines de build de frontend) desnecessárias para uma ferramenta local de análise.

---

## 2. Estrutura de Diretórios

```text
password-strength-checker/
├── src/
│   └── password_checker/
│       ├── __init__.py          # API pública do pacote
│       ├── models.py            # Dataclasses imutáveis, enums e exceções
│       ├── analyzer.py          # Orquestrador da análise e sistema de pontuação
│       ├── entropy.py           # Estimativa de entropia baseada em charset
│       ├── patterns.py          # Detecção offline de padrões previsíveis
│       ├── recommendations.py   # Geração de justificativas e recomendações em PT-BR
│       ├── breach.py            # Consulta opcional HIBP via k-anonymity (stdlib)
│       └── web/
│           ├── __init__.py
│           ├── app.py           # Aplicação FastAPI, middleware defensivo e rotas
│           └── static/
│               ├── index.html   # Interface web em PT-BR
│               ├── styles.css   # Tema escuro responsivo (sem fontes externas)
│               └── app.js       # Comunicação fetch, debounce e renderização segura
├── tests/
│   ├── test_analyzer.py         # Testes de pontuação, limites e recomendações
│   ├── test_api.py              # Testes dos endpoints HTTP e cabeçalhos
│   ├── test_breach.py           # Testes com mocks do fluxo HIBP k-anonymity
│   ├── test_entropy.py          # Testes do cálculo de entropia e charset
│   ├── test_patterns.py         # Testes de repetições, sequências, teclado e leetspeak
│   └── test_security.py         # Testes de não-exposição em logs e anti-ReDoS
├── docs/
│   ├── architecture.md
│   └── security.md
├── .github/workflows/tests.yml  # CI com Ruff e pytest
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## 3. Fluxo de Dados

```text
Usuário (Navegador em 127.0.0.1:8000)
   │
   │  POST /api/v1/analyze  {"password": "...", "check_breach": false|true}
   ▼
web/app.py (FastAPI + Middleware de cabeçalhos + Pydantic)
   │
   ├──► analyzer.analyze_password(password)
   │       ├── validate_password()        → tipo, não-vazio, <= 256, sem controle
   │       ├── evaluate_criteria()        → comprimento >= 12 e 4 classes
   │       ├── entropy.estimate_entropy() → H = L * log2(N) + nota de limitação
   │       ├── patterns.detect_patterns() → repetições, sequências, teclado, comuns
   │       ├── pontuação ponderada (0–100) + penalidades + tetos de segurança
   │       └── recommendations.build_*()  → motivos e ações em PT-BR
   │
   ├──► [Opcional: somente se check_breach=True]
   │    breach.check_password_breach(password)  (via thread pool)
   │       └── SHA-1 local → envia 5 chars (HTTPS) → compara sufixo localmente
   │
   ▼
Resposta JSON (AnalyzeResponse — sem incluir a senha) + Cache-Control: no-store
```

---

## 4. Sistema de Pontuação Ponderada (0 a 100)

A pontuação foi calibrada para refletir boas práticas modernas (como o NIST SP 800-63B), priorizando **comprimento** e **ausência de padrões previsíveis** sobre regras rígidas de composição:

| Componente | Peso máximo | Critério |
| --- | :---: | --- |
| Comprimento | 50 pts | Cresce progressivamente até 20+ caracteres |
| Variedade de classes | 30 pts | 1 classe (`5`), 2 (`14`), 3 (`23`), 4 (`30`) |
| Bônus de entropia e diversidade | 20 pts | Combina bits teóricos com proporção de caracteres únicos |

Sobre a pontuação base são aplicadas **penalidades por padrões detectados**:
- Senha notoriamente comum (exata ou via *leetspeak*): `-45 pts` + **teto `Muito Fraca`**.
- Palavra comum embutida: `-20 pts` (+ **teto `Média`** se representar `>= 45%` do tamanho).
- Sequência alfabética/numérica (`1234`, `abcd`, etc.): `-20 pts`.
- Padrão de teclado QWERTY (`qwerty`, `asdf`, `1qaz`, etc.): `-20 pts`.
- Caracteres ou blocos repetidos (`aaa`, `ababab`): `-15 pts`.
- Ano comum (`1950–2039`): `-10 pts`.

**Tetos adicionais por comprimento:**
- Menos de `6` caracteres: classificação limitada a `Muito Fraca` (máximo `19 pts`).
- Entre `6` e `7` caracteres: classificação limitada a `Fraca` (máximo `39 pts`).

**Faixas finais de classificação:**
- `0–19`: **Muito Fraca**
- `20–39`: **Fraca**
- `40–64`: **Média**
- `65–84`: **Forte**
- `85–100`: **Muito Forte**
