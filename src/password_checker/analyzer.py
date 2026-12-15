"""Orquestrador principal da análise de força de senhas.

Coordena validação de entrada, verificação de critérios de composição,
estimativa de entropia, detecção de padrões previsíveis, pontuação ponderada
(0 a 100) com teto de segurança e geração de recomendações.
"""

from __future__ import annotations

from password_checker.entropy import estimate_entropy
from password_checker.models import (
    MAX_PASSWORD_LENGTH,
    RECOMMENDED_MIN_LENGTH,
    CriteriaResult,
    EntropyEstimate,
    PasswordAnalysis,
    PasswordValidationError,
    PatternFinding,
    StrengthLevel,
)
from password_checker.patterns import detect_patterns
from password_checker.recommendations import build_reasons, build_recommendations

# Ordem crescente dos níveis de força para aplicação de tetos de segurança.
_STRENGTH_ORDER: tuple[StrengthLevel, ...] = (
    StrengthLevel.VERY_WEAK,
    StrengthLevel.WEAK,
    StrengthLevel.MEDIUM,
    StrengthLevel.STRONG,
    StrengthLevel.VERY_STRONG,
)

# Pontuação máxima permitida em cada faixa quando um teto é aplicado.
_STRENGTH_MAX_SCORE: dict[StrengthLevel, int] = {
    StrengthLevel.VERY_WEAK: 19,
    StrengthLevel.WEAK: 39,
    StrengthLevel.MEDIUM: 64,
    StrengthLevel.STRONG: 84,
    StrengthLevel.VERY_STRONG: 100,
}


def validate_password(password: str) -> None:
    """Valida tipo, limites de comprimento e caracteres de controle da entrada.

    Lança ``PasswordValidationError`` sem jamais incluir o valor da senha na
    mensagem de erro.
    """
    if not isinstance(password, str):
        raise PasswordValidationError("A senha informada deve ser um texto válido.")

    if not password:
        raise PasswordValidationError("A senha não pode estar vazia.")

    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordValidationError(
            f"A senha excede o limite máximo permitido de {MAX_PASSWORD_LENGTH} "
            "caracteres."
        )

    if any(ord(char) < 32 or ord(char) == 127 for char in password):
        raise PasswordValidationError(
            "A senha contém caracteres de controle não permitidos."
        )


def evaluate_criteria(password: str) -> CriteriaResult:
    """Avalia os critérios fundamentais de composição da senha."""
    return CriteriaResult(
        min_length_met=len(password) >= RECOMMENDED_MIN_LENGTH,
        has_lowercase=any(char.islower() for char in password),
        has_uppercase=any(char.isupper() for char in password),
        has_digit=any(char.isdigit() for char in password),
        has_special=any(not char.isalnum() for char in password),
    )


def _length_score(length: int) -> int:
    """Calcula a pontuação de comprimento (0 a 50 pontos)."""
    if length < 8:
        return length * 2
    if length < 12:
        return 16 + (length - 8) * 4
    if length < 16:
        return 32 + (length - 12) * 3
    if length < 20:
        return 44 + int((length - 16) * 1.5)
    return 50


def _variety_score(criteria: CriteriaResult) -> int:
    """Calcula a pontuação pela variedade de classes de caracteres (0 a 30 pontos)."""
    score_by_classes = {0: 0, 1: 5, 2: 14, 3: 23, 4: 30}
    return score_by_classes[criteria.character_classes_count]


def _entropy_bonus(password: str, entropy: EntropyEstimate) -> int:
    """Calcula bônus complementar por entropia e diversidade de caracteres (0 a 20)."""
    unique_ratio = len(set(password)) / len(password)

    if entropy.bits >= 80 and unique_ratio >= 0.6:
        return 20
    if entropy.bits >= 60 and unique_ratio >= 0.5:
        return 14
    if entropy.bits >= 45 and unique_ratio >= 0.4:
        return 8
    if entropy.bits >= 30:
        return 4
    return 0


def _score_to_strength(score: int) -> StrengthLevel:
    """Converte a pontuação numérica (0 a 100) em uma categoria de força."""
    if score < 20:
        return StrengthLevel.VERY_WEAK
    if score < 40:
        return StrengthLevel.WEAK
    if score < 65:
        return StrengthLevel.MEDIUM
    if score < 85:
        return StrengthLevel.STRONG
    return StrengthLevel.VERY_STRONG


def _apply_strength_caps(
    score: int,
    length: int,
    findings: tuple[PatternFinding, ...],
) -> tuple[int, StrengthLevel]:
    """Aplica tetos de segurança para senhas muito curtas ou padrões críticos."""
    strength = _score_to_strength(score)
    caps: list[StrengthLevel] = []

    if length < 6:
        caps.append(StrengthLevel.VERY_WEAK)
    elif length < 8:
        caps.append(StrengthLevel.WEAK)

    for finding in findings:
        if finding.caps_strength_to is not None:
            caps.append(finding.caps_strength_to)

    if not caps:
        return score, strength

    strictest_cap = min(caps, key=_STRENGTH_ORDER.index)
    if _STRENGTH_ORDER.index(strength) > _STRENGTH_ORDER.index(strictest_cap):
        strength = strictest_cap
        score = min(score, _STRENGTH_MAX_SCORE[strictest_cap])

    return score, strength


def analyze_password(password: str) -> PasswordAnalysis:
    """Executa a análise completa da senha e retorna um relatório sem expô-la."""
    validate_password(password)

    length = len(password)
    criteria = evaluate_criteria(password)
    entropy = estimate_entropy(password)
    findings = detect_patterns(password)

    base_score = (
        _length_score(length)
        + _variety_score(criteria)
        + _entropy_bonus(password, entropy)
    )
    total_penalty = sum(finding.penalty for finding in findings)
    raw_score = max(0, min(100, base_score - total_penalty))

    final_score, strength = _apply_strength_caps(raw_score, length, findings)

    reasons = build_reasons(
        length=length,
        criteria=criteria,
        entropy=entropy,
        findings=findings,
        strength=strength,
    )
    recommendations = build_recommendations(
        length=length,
        criteria=criteria,
        findings=findings,
        strength=strength,
    )

    return PasswordAnalysis(
        score=final_score,
        strength=strength,
        length=length,
        criteria=criteria,
        entropy=entropy,
        findings=findings,
        reasons=reasons,
        recommendations=recommendations,
    )
