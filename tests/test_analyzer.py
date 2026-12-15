"""Testes unitários para o orquestrador de análise, pontuação e recomendações."""

from __future__ import annotations

import pytest

from password_checker import (
    MAX_PASSWORD_LENGTH,
    PasswordValidationError,
    StrengthLevel,
    analyze_password,
)


def test_very_short_password_is_capped_at_very_weak() -> None:
    """Senhas com menos de 6 caracteres nunca devem passar de Muito Fraca."""
    result = analyze_password("Ab1!")
    assert result.strength == StrengthLevel.VERY_WEAK
    assert result.score <= 19
    assert result.criteria.min_length_met is False


def test_short_seven_char_password_is_capped_at_weak() -> None:
    """Senhas com 6 ou 7 caracteres nunca devem passar de Fraca."""
    result = analyze_password("G7!mQ2#")
    assert result.strength in (StrengthLevel.VERY_WEAK, StrengthLevel.WEAK)
    assert result.score <= 39


def test_long_diverse_fictitious_password_is_very_strong() -> None:
    """Passphrase fictícia longa com 4 classes deve receber Muito Forte."""
    result = analyze_password("Tr0pical!Cajueiro#94_Vento")
    assert result.strength == StrengthLevel.VERY_STRONG
    assert result.score >= 85
    assert result.criteria.min_length_met is True
    assert result.criteria.character_classes_count == 4
    assert result.findings == ()
    assert any("gerenciador de senhas" in rec for rec in result.recommendations)


def test_common_password_with_leetspeak_remains_very_weak() -> None:
    """Substituições simples de leetspeak não devem mascarar uma senha comum."""
    result = analyze_password("P@ssw0rd")
    assert result.strength == StrengthLevel.VERY_WEAK
    assert result.score <= 19
    assert any("Substitua imediatamente" in rec for rec in result.recommendations)


def test_repeated_characters_penalize_score_and_generate_recommendation() -> None:
    """Senhas com caracteres repetidos devem ser penalizadas e orientadas."""
    result = analyze_password("aaaaaaaaaaaa")
    assert result.strength in (StrengthLevel.VERY_WEAK, StrengthLevel.WEAK)
    assert any("repetidos" in rec for rec in result.recommendations)


def test_missing_character_classes_appear_in_recommendations() -> None:
    """Recomendações devem indicar quais classes de caracteres estão ausentes."""
    result = analyze_password("somenteletrasmin")
    assert result.criteria.has_lowercase is True
    assert result.criteria.has_uppercase is False
    assert result.criteria.has_digit is False
    assert result.criteria.has_special is False
    assert any("letras maiúsculas" in rec for rec in result.recommendations)
    assert any("números" in rec for rec in result.recommendations)
    assert any("caracteres especiais" in rec for rec in result.recommendations)


def test_exact_max_length_is_accepted() -> None:
    """Entrada exatamente no limite máximo permitido deve ser aceita."""
    pattern = "G7!mQ2#vL9@xR4$t"
    sample = (pattern * ((MAX_PASSWORD_LENGTH // len(pattern)) + 1))[
        :MAX_PASSWORD_LENGTH
    ]
    result = analyze_password(sample)
    assert result.length == MAX_PASSWORD_LENGTH


@pytest.mark.parametrize(
    "invalid_input",
    [
        "",
        "a" * (MAX_PASSWORD_LENGTH + 1),
        "Abc123!\x00",
        "Abc123!\n",
        None,
        123456,
    ],
)
def test_invalid_inputs_raise_validation_error(invalid_input: object) -> None:
    """Entradas vazias, longas demais, de tipo inválido ou com controle falham."""
    with pytest.raises(PasswordValidationError):
        analyze_password(invalid_input)  # type: ignore[arg-type]
