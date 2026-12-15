"""Estimativa de entropia de senhas baseada no conjunto de caracteres (charset).

Calcula o limite teórico superior de entropia H = L * log2(N), onde L é o
comprimento da senha e N é o tamanho estimado do conjunto de caracteres.

Nota de segurança:
    A entropia baseada em charset assume que cada caractere foi escolhido de
    forma independente e uniformemente aleatória. Senhas criadas por humanos com
    palavras de dicionário, datas ou sequências de teclado possuem entropia real
    muito menor do que esta fórmula indica; por isso, penalidades de padrões são
    aplicadas separadamente.
"""

from __future__ import annotations

import math
import string

from password_checker.models import EntropyEstimate

_ASCII_LOWERCASE = frozenset(string.ascii_lowercase)
_ASCII_UPPERCASE = frozenset(string.ascii_uppercase)
_ASCII_DIGITS = frozenset(string.digits)
_ASCII_SYMBOLS = frozenset(string.punctuation)

# Estimativa conservadora para caracteres Unicode não-ASCII (como letras
# acentuadas ou símbolos), evitando inflar o cálculo com ~1,1 milhão de code points.
_NON_ASCII_POOL_SIZE = 64

ENTROPY_LIMITATION_NOTE = (
    "Estimativa calculada a partir do conjunto de caracteres, assumindo escolha "
    "aleatória uniforme. Palavras previsíveis, substituições comuns ou sequências "
    "reduzem drasticamente a entropia real."
)


def estimate_charset_size(password: str) -> int:
    """Estima o tamanho do conjunto de caracteres (N) com base nas classes presentes."""
    if not password:
        return 0

    has_lower = False
    has_upper = False
    has_digit = False
    has_symbol = False
    has_space = False
    has_non_ascii = False

    for char in password:
        if char in _ASCII_LOWERCASE:
            has_lower = True
        elif char in _ASCII_UPPERCASE:
            has_upper = True
        elif char in _ASCII_DIGITS:
            has_digit = True
        elif char in _ASCII_SYMBOLS:
            has_symbol = True
        elif char == " ":
            has_space = True
        elif ord(char) > 127:
            has_non_ascii = True

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32
    if has_space:
        pool_size += 1
    if has_non_ascii:
        pool_size += _NON_ASCII_POOL_SIZE

    return pool_size


def estimate_entropy(password: str) -> EntropyEstimate:
    """Retorna a estimativa teórica de entropia em bits para a senha informada."""
    charset_size = estimate_charset_size(password)
    if not password or charset_size <= 1:
        return EntropyEstimate(
            bits=0.0,
            charset_size=charset_size,
            limitation_note=ENTROPY_LIMITATION_NOTE,
        )

    bits = round(len(password) * math.log2(charset_size), 2)
    return EntropyEstimate(
        bits=bits,
        charset_size=charset_size,
        limitation_note=ENTROPY_LIMITATION_NOTE,
    )
