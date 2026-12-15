"""Testes unitários para detecção de padrões previsíveis e inseguros."""

from __future__ import annotations

import pytest

from password_checker.models import PatternType, StrengthLevel
from password_checker.patterns import detect_patterns


def _finding_types(sample: str) -> set[PatternType]:
    return {finding.pattern_type for finding in detect_patterns(sample)}


@pytest.mark.parametrize("sample", ["aaaX9!kLm", "K9!111mPq", "abababX9!k"])
def test_detects_repeated_characters_and_blocks(sample: str) -> None:
    """Detecta caracteres repetidos consecutivos e blocos curtos repetidos."""
    assert PatternType.REPEATED_CHARS in _finding_types(sample)


@pytest.mark.parametrize("sample", ["X9!abcd#K", "X9!dcba#K", "K!1234@mQ", "K!9876@mQ"])
def test_detects_sequential_characters(sample: str) -> None:
    """Detecta sequências alfabéticas e numéricas crescentes ou decrescentes."""
    assert PatternType.SEQUENTIAL_CHARS in _finding_types(sample)


@pytest.mark.parametrize(
    "sample", ["X9!qwerty#K", "X9!ytrewq#K", "K!asdf@92", "K!1qaz@92"]
)
def test_detects_keyboard_patterns(sample: str) -> None:
    """Detecta caminhadas em fileiras e diagonais QWERTY nos dois sentidos."""
    assert PatternType.KEYBOARD_PATTERN in _finding_types(sample)


@pytest.mark.parametrize("sample", ["123456", "password123", "P@ssw0rd", "S3nh@123"])
def test_detects_common_passwords_including_leetspeak(sample: str) -> None:
    """Senhas comuns (incluindo leetspeak) devem impor teto em Muito Fraca."""
    findings = detect_patterns(sample)
    common = [f for f in findings if f.pattern_type == PatternType.COMMON_PASSWORD]

    assert len(common) == 1
    assert common[0].caps_strength_to == StrengthLevel.VERY_WEAK


def test_detects_common_word_and_caps_when_dominant() -> None:
    """Palavra comum dominante na senha deve aplicar penalidade e teto em Média."""
    findings = detect_patterns("Admin@2026!")
    word_findings = [f for f in findings if f.pattern_type == PatternType.COMMON_WORD]

    assert len(word_findings) == 1
    assert word_findings[0].caps_strength_to == StrengthLevel.MEDIUM
    assert PatternType.YEAR_OR_DATE in {f.pattern_type for f in findings}


def test_detects_year_pattern() -> None:
    """Detecta anos comuns embutidos na senha."""
    assert PatternType.YEAR_OR_DATE in _finding_types("K9!vL2026#mQ")


def test_random_fictitious_password_has_no_findings() -> None:
    """Senha fictícia sem padrões previsíveis não deve gerar ocorrências."""
    assert detect_patterns("G7!mQ2#vL9@xR4") == ()
