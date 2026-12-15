"""Testes unitários para o módulo de estimativa de entropia."""

from __future__ import annotations

import math

import pytest

from password_checker.entropy import (
    ENTROPY_LIMITATION_NOTE,
    estimate_charset_size,
    estimate_entropy,
)


def test_empty_password_returns_zero_entropy() -> None:
    """Entrada vazia deve retornar entropia zero e conjunto de tamanho zero."""
    result = estimate_entropy("")
    assert result.bits == 0.0
    assert result.charset_size == 0
    assert result.limitation_note == ENTROPY_LIMITATION_NOTE


@pytest.mark.parametrize(
    ("sample", "expected_charset"),
    [
        ("abcdef", 26),
        ("ABCDEF", 26),
        ("123456", 10),
        ("abc123", 36),
        ("Abc123!", 94),
        ("abc def", 27),
        ("ação", 26 + 64),
    ],
)
def test_charset_size_estimation(sample: str, expected_charset: int) -> None:
    """Verifica o tamanho estimado do conjunto de caracteres para diferentes classes."""
    assert estimate_charset_size(sample) == expected_charset


def test_entropy_formula_matches_expected_bits() -> None:
    """Confirma que o cálculo segue H = L * log2(N) arredondado em 2 casas."""
    sample = "K9!mP4#vR2@z"
    result = estimate_entropy(sample)
    expected = round(len(sample) * math.log2(94), 2)

    assert result.charset_size == 94
    assert result.bits == expected
    assert "aleatória uniforme" in result.limitation_note
