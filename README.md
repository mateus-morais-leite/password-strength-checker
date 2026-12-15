# Password Strength Checker

[![CI](https://github.com/mateus-morais-leite/password-strength-checker/actions/workflows/tests.yml/badge.svg)](https://github.com/mateus-morais-leite/password-strength-checker/actions/workflows/tests.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![Licença: MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-10b981.svg)](LICENSE)

Aplicação local desenvolvida em Python para avaliação de força de senhas, detecção de padrões previsíveis, estimativa transparente de entropia e recomendações práticas de segurança — com foco em boas práticas de **Cybersecurity** e engenharia de software.

![Interface do Password Strength Checker analisando uma senha fictícia](docs/assets/preview.png)

---

## Objetivo e Problema que Resolve

Muitas pessoas criam senhas que aparentam ser complexas por atenderem regras superficiais (como `P@ssw0rd` ou `Admin@2026!`), mas que são quebradas rapidamente por ataques de dicionário, *leetspeak* e padrões de teclado.

O **Password Strength Checker** oferece uma ferramenta **local, transparente e auditável** que:
- avalia senhas sem armazená-las nem registrá-las em logs;
- identifica padrões previsíveis que reduzem a segurança real;
- explica claramente por que uma senha recebeu determinada classificação;
- fornece recomendações objetivas para fortalecer a credencial.

---

## Funcionalidades

### Análise Offline (Núcleo em biblioteca padrão)
- Validação de entrada (tipo, entrada vazia, limite de `256` caracteres e bloqueio de caracteres de controle).
- Checklist de composição: comprimento mínimo recomendado (`12+`), minúsculas, maiúsculas, números e caracteres especiais.
- Detecção de padrões inseguros:
  - senhas notoriamente comuns (português e inglês), incluindo variações em *leetspeak*;
  - palavras-base previsíveis embutidas na senha;
  - caracteres e blocos repetidos em sequência (`aaa`, `ababab`);
  - sequências alfabéticas e numéricas crescentes ou decrescentes (`abcd`, `1234`, `9876`);
  - padrões geométricos de teclado QWERTY (`qwerty`, `asdf`, `zxcv`, `1qaz`);
  - anos comuns (`1950–2039`).
- Estimativa teórica de entropia ($H = L \cdot \log_2(N)$) acompanhada de aviso explícito sobre suas limitações.
- Pontuação ponderada (`0` a `100`) com penalidades e tetos de segurança, classificada em 5 níveis: **Muito Fraca**, **Fraca**, **Média**, **Forte** e **Muito Forte**.
- Explicação dos motivos da classificação e recomendações práticas em português brasileiro.

### Interface Web Local
- Painel escuro responsivo em PT-BR servido localmente em `127.0.0.1:8000` (FastAPI + HTML/CSS/JS puro, sem build step e sem CDNs externos).
- Análise em tempo real com *debounce*, barra de força, métricas, checklist de critérios e diagnóstico detalhado.
- Opções de mostrar/ocultar senha e limpar campo.

### Verificação de Vazamentos (Opcional / Opt-in)
- Integração opcional com a API do **Have I Been Pwned** usando **k-anonymity**:
  - desativada por padrão;
  - executada apenas mediante clique explícito em **Analisar**;
  - envia somente os 5 primeiros caracteres do hash SHA-1 via HTTPS com `Add-Padding: true`;
  - compara o sufixo localmente com `hmac.compare_digest` e trata erros de rede/timeout sem interromper a análise offline.

---

## Tecnologias Utilizadas

- **Python 3.11+** (testado em Python 3.12)
- **Biblioteca padrão (`stdlib`)** em todo o núcleo (`dataclasses`, `enum`, `math`, `re`, `hashlib`, `hmac`, `urllib.request`)
- **FastAPI** + **Uvicorn** para a interface web local
- **HTML5 / CSS3 / JavaScript puro** (sem dependências externas de frontend)
- **pytest** + **httpx** para testes automatizados
- **Ruff** (linter, formatador e regras de segurança `S` / *flake8-bandit*)
- **GitHub Actions** para integração contínua (CI)

---

## Arquitetura

O projeto segue o padrão `src/` layout com separação estrita entre o motor de análise (100% independente de framework web) e a camada HTTP/interface.

Para o detalhamento dos módulos, fluxo de dados e pesos do sistema de pontuação, consulte [docs/architecture.md](docs/architecture.md).

---

## Instalação

### 1. Clonar o repositório

```bash
git clone https://github.com/mateus-morais-leite/password-strength-checker.git
cd password-strength-checker
```

### 2. Criar e ativar o ambiente virtual (`venv`)

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Instalar as dependências

Para execução e desenvolvimento (incluindo `pytest`, `httpx` e `ruff`):
```bash
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

*(Também é possível instalar apenas o pacote e suas dependências de execução via `pip install -r requirements.txt`.)*

---

## Como Executar

Inicie o servidor local vinculado exclusivamente a `127.0.0.1:8000`:

```bash
python -m password_checker.web.app
```

Em seguida, abra no navegador:

```text
http://127.0.0.1:8000
```

Para encerrar o servidor, pressione `Ctrl+C` no terminal.

---

## Exemplos de Utilização

### Uso como biblioteca Python

```python
from password_checker import analyze_password

resultado = analyze_password("G7!mQ2#vL9@x")
print(resultado.score, resultado.strength.value)
print(resultado.entropy.bits, resultado.recommendations)
```

### Exemplos de resultados reais (usando apenas senhas fictícias)

| Entrada fictícia | Tamanho | Nota | Classificação | Entropia teórica | Padrões detectados |
| --- | :---: | :---: | --- | :---: | :---: |
| `123456` | 6 | 0 | Muito Fraca | 19.9 bits | 3 |
| `P@ssw0rd` | 8 | 9 | Muito Fraca | 52.4 bits | 1 |
| `Ab1!` | 4 | 19 | Muito Fraca | 26.2 bits | 0 |
| `Admin@2026!` | 11 | 42 | Média | 72.1 bits | 2 |
| `aaaaaaaaaaaa` | 12 | 26 | Fraca | 56.4 bits | 1 |
| `G7!mQ2#vL9@x` | 12 | 76 | Forte | 78.7 bits | 0 |
| `Tr0pical!Cajueiro#94_Vento` | 26 | 100 | Muito Forte | 170.4 bits | 0 |

### Uso da API HTTP local

```bash
curl -X POST http://127.0.0.1:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"password": "G7!mQ2#vL9@x", "check_breach": false}'
```

---

## Como Executar os Testes e Verificações de Qualidade

```bash
# Executar toda a suíte de testes (57 testes automatizados com dados fictícios)
pytest -v

# Verificar lint e regras de segurança estáticas (Ruff + Bandit)
ruff check src tests

# Verificar formatação do código
ruff format --check src tests
```

---

## Considerações de Segurança

- Nenhuma senha é salva em disco, registrada em logs ou devolvida nas respostas da API.
- O servidor escuta apenas em `127.0.0.1`, envia cabeçalhos defensivos (`CSP` estrito, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) e sanitiza erros HTTP 422 para nunca ecoar a entrada enviada.
- O frontend renderiza dados exclusivamente com `textContent` (sem `innerHTML`) e sem scripts/estilos inline.
- A consulta ao Have I Been Pwned é estritamente opt-in e utiliza *k-anonymity* com `Add-Padding: true`.

Leia a análise completa em [docs/security.md](docs/security.md).

---

## Limitações Conhecidas

- A estimativa de entropia baseada em conjunto de caracteres assume escolha aleatória uniforme e pode superestimar senhas humanas com palavras não presentes na lista offline.
- A lista embutida de senhas e termos comuns é intencionalmente enxuta; para checagem contra bilhões de credenciais vazadas, utilize a opção *Have I Been Pwned*.
- Por rodar em Python, strings de senha permanecem gerenciadas pelo coletor de lixo na RAM até serem coletadas.
- Projetado para uso local em `127.0.0.1`; não deve ser exposto diretamente na internet sem HTTPS, controle de taxa e hardening adicional de infraestrutura.

---

## Melhorias Futuras

- Interface CLI opcional (usando `getpass` para entrada oculta) reutilizando o mesmo núcleo.
- Avaliação dedicada para *passphrases* com estimativa baseada em quantidade de palavras.
- Exportação de relatório técnico sanitizado (JSON/Markdown sem a senha analisada).

---

## Licença

Distribuído sob a licença MIT. Consulte [LICENSE](LICENSE) para mais informações.
