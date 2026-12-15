# Segurança e Privacidade — Password Strength Checker

Este documento detalha o modelo de segurança, os controles defensivos implementados no código e as limitações conhecidas da ferramenta.

---

## 1. Princípios de Segurança Adotados

- **Zero persistência de senhas:** nenhuma senha é gravada em disco, banco de dados, arquivo temporário, cookie ou `localStorage`.
- **Zero exposição em logs e saídas:** os modelos de resultado (`PasswordAnalysis`, `PatternFinding`, `BreachCheckResult`) não possuem atributo para armazenar a senha. As mensagens de validação e erro nunca repetem o valor informado pelo usuário.
- **Execução local por padrão:** o servidor web vincula-se exclusivamente a `127.0.0.1` (loopback) e desabilita `access_log` por padrão.
- **Dependências enxutas:** o núcleo de análise (`models`, `entropy`, `patterns`, `recommendations`, `analyzer`, `breach`) usa apenas a biblioteca padrão do Python (`stdlib`), reduzindo a superfície de risco de cadeia de suprimentos (*supply chain*).

---

## 2. Controles Implementados por Camada

### Núcleo Python
- **Validação estrita (`validate_password`):** rejeita entradas que não sejam `str`, strings vazias, senhas acima de `256` caracteres e caracteres de controle (`ASCII < 32` ou `127`).
- **Prevenção contra ReDoS:** todas as verificações em `patterns.py` operam em tempo linear, evitando expressões regulares com quantificadores aninhados.
- **Normalização de *leetspeak*:** detecta substituições triviais (ex.: `@ -> a`, `0 -> o`, `3 -> e`, `1 -> i`) pré-normalizando a lista offline de senhas comuns, evitando falsos positivos de força.

### Backend FastAPI (`web/app.py`)
- **Transporte via `POST` JSON:** senhas nunca trafegam em query strings (`GET`), evitando exposição em históricos de navegador e logs HTTP.
- **Sanitização de erros HTTP 422:** o handler padrão do FastAPI para `RequestValidationError` inclui o campo `input` na resposta JSON. Sobrescrevemos esse handler para retornar uma mensagem genérica em PT-BR sem jamais ecoar o payload enviado.
- **Cabeçalhos defensivos em todas as respostas:**
  - `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - `Cache-Control: no-store, no-cache, must-revalidate` e `Pragma: no-cache` nas rotas `/api/*`
- **Operação offline sem CDNs:** `docs_url`, `redoc_url` e `openapi_url` ficam desabilitados por padrão para não carregar scripts externos nem expor rotas desnecessárias.

### Frontend (`web/static/`)
- **Prevenção contra XSS:** nenhum dado dinâmico é inserido via `innerHTML`; toda a interface é atualizada usando `document.createElement()` e `textContent`.
- **Compatibilidade com CSP estrito:** zero `<script>` inline, zero `style="..."` inline e zero fontes externas.
- **Higiene de formulário:** o campo usa `type="password"`, `autocomplete="new-password"`, `spellcheck="false"`, `autocorrect="off"` e `maxlength="256"`.

### Verificação de Vazamentos — Have I Been Pwned (`breach.py`)
- **Opt-in explícito:** desativada por padrão tanto na API (`check_breach=False`) quanto no checkbox da interface.
- **Sem vazamento durante a digitação:** mesmo com o checkbox marcado, a consulta externa só ocorre quando o usuário clica em **Analisar** (ou pressiona Enter) — nunca no *debounce* de digitação — impedindo o envio de prefixos intermediários.
- **Modelo *k-anonymity*:** calcula o hash SHA-1 localmente (com `usedforsecurity=False`, pois é usado apenas por exigência do protocolo HIBP, não para armazenamento), envia apenas os **5 primeiros caracteres** via HTTPS com `Add-Padding: true` e compara o sufixo de 35 caracteres localmente com `hmac.compare_digest`.
- **Resiliência:** timeout explícito (`5s`) e tratamento de falhas de rede sem interromper a análise offline.

---

## 3. Verificação Automatizada de Segurança

- **Análise estática (SAST):** o Ruff está configurado em `pyproject.toml` com o conjunto de regras `S` (*flake8-bandit*) além de `E`, `F`, `I`, `B` e `UP`.
- **Testes de segurança automatizados:**
  - `tests/test_security.py` valida com `caplog` em nível `DEBUG` que senhas fictícias não aparecem em logs, `repr()`, `str()`, respostas JSON ou mensagens de erro 422, além de verificar tempo de execução em entradas de `256` caracteres.
  - `tests/test_breach.py` valida com mocks que apenas o prefixo de 5 caracteres e o cabeçalho `Add-Padding: true` são enviados ao HIBP.

---

## 4. Limitações Conhecidas

1. **Entropia teórica não mede imprevisibilidade humana:** a fórmula $H = L \cdot \log_2(N)$ assume escolha aleatória uniforme. Embora as penalidades de padrões reduzam falsos positivos, a ferramenta não substitui modelos linguísticos completos nem dicionários de gigabytes.
2. **Lista offline enxuta:** a lista embutida em `patterns.py` cobre senhas e termos muito comuns (em português e inglês), mas não substitui uma consulta a bases extensas de vazamentos (como o HIBP opt-in).
3. **Sem proteção de memória em nível de SO:** em Python, strings são objetos gerenciados pelo coletor de lixo e não podem ser zeradas determinísticamente na RAM como em linguagens de baixo nível (C/Rust).
4. **Uso estritamente local:** a aplicação não foi desenhada para ser exposta diretamente na internet sem HTTPS/TLS, controle de taxa (*rate limiting*) e infraestrutura adequada.
