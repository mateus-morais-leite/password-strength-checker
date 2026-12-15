"""Verificação opcional de senhas comprometidas via Have I Been Pwned (k-anonymity).

Garantias de privacidade e segurança:
- A senha original e o hash SHA-1 completo nunca saem da máquina local.
- Apenas os 5 primeiros caracteres do hash SHA-1 são enviados à API HTTPS.
- O cabeçalho ``Add-Padding: true`` é enviado para mitigar análise de tamanho
  da resposta HTTP.
- A comparação do sufixo (35 caracteres) ocorre localmente com
  ``hmac.compare_digest``.
- Utiliza timeout explícito e tratamento defensivo de erros de rede.
"""

from __future__ import annotations

import hashlib
import hmac
import urllib.error
import urllib.request
from typing import Final

from password_checker.models import BreachCheckResult, BreachStatus

HIBP_RANGE_URL: Final[str] = "https://api.pwnedpasswords.com/range/{prefix}"
DEFAULT_TIMEOUT_SECONDS: Final[float] = 5.0
_USER_AGENT: Final[str] = "password-strength-checker/0.1.0"


def _sha1_prefix_suffix(password: str) -> tuple[str, str]:
    """Calcula o hash SHA-1 localmente e separa prefixo (5) e sufixo (35).

    Observação: SHA-1 é usado aqui exclusivamente por exigência do protocolo
    k-anonymity do Have I Been Pwned, nunca para armazenamento de senhas.
    """
    digest = (
        hashlib.sha1(password.encode("utf-8"), usedforsecurity=False)
        .hexdigest()
        .upper()
    )
    return digest[:5], digest[5:]


def _fetch_range_body(prefix: str, timeout: float) -> str:
    """Consulta a API HTTPS do HIBP enviando apenas o prefixo de 5 caracteres."""
    url = HIBP_RANGE_URL.format(prefix=prefix)
    if not url.startswith("https://"):
        raise ValueError("Apenas requisições HTTPS são permitidas.")

    request = urllib.request.Request(  # noqa: S310
        url,
        headers={
            "User-Agent": _USER_AGENT,
            "Add-Padding": "true",
        },
        method="GET",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        raw_bytes: bytes = response.read()
    return raw_bytes.decode("utf-8", errors="replace")


def _parse_breach_count(response_body: str, target_suffix: str) -> int:
    """Procura o sufixo localmente na resposta ``SUFIXO:CONTAGEM`` do HIBP."""
    for line in response_body.splitlines():
        if ":" not in line:
            continue
        suffix, count_str = line.split(":", 1)
        if hmac.compare_digest(suffix.strip().upper(), target_suffix):
            try:
                return int(count_str.strip())
            except ValueError:
                return 0
    return 0


def check_password_breach(
    password: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> BreachCheckResult:
    """Verifica se a senha aparece em vazamentos conhecidos usando k-anonymity.

    Em caso de falha de rede ou timeout, retorna ``BreachStatus.ERROR`` sem
    interromper a análise principal nem expor a senha.
    """
    prefix, suffix = _sha1_prefix_suffix(password)

    try:
        body = _fetch_range_body(prefix, timeout=timeout)
    except TimeoutError:
        return BreachCheckResult(
            status=BreachStatus.ERROR,
            breach_count=None,
            message=(
                "Tempo limite esgotado ao consultar o Have I Been Pwned. "
                "A análise offline continua válida."
            ),
        )
    except (urllib.error.URLError, OSError):
        return BreachCheckResult(
            status=BreachStatus.ERROR,
            breach_count=None,
            message=(
                "Não foi possível conectar ao Have I Been Pwned (verifique sua "
                "conexão). A análise offline continua válida."
            ),
        )

    count = _parse_breach_count(body, suffix)
    if count > 0:
        return BreachCheckResult(
            status=BreachStatus.PWNED,
            breach_count=count,
            message=(
                f"Alerta: esta senha apareceu em {count:,} ocorrências de "
                "vazamentos públicos conhecidos. Não a utilize."
            ).replace(",", "."),
        )

    return BreachCheckResult(
        status=BreachStatus.SAFE,
        breach_count=0,
        message=(
            "Nenhuma ocorrência encontrada na base pública do Have I Been Pwned "
            "(verificação via k-anonymity)."
        ),
    )
