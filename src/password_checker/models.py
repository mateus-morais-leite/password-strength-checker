"""Modelos de dados imutáveis e exceções de domínio para análise de senhas.

Invariante de segurança: nenhum modelo de resultado armazena a senha original,
evitando exposição acidental em logs, serializações JSON ou tracebacks.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

MAX_PASSWORD_LENGTH = 256
RECOMMENDED_MIN_LENGTH = 12


class PasswordValidationError(ValueError):
    """Exceção lançada quando a entrada de senha falha na validação.

    As mensagens de erro nunca devem incluir o valor bruto da senha.
    """


class StrengthLevel(StrEnum):
    """Níveis categóricos de força, ordenados do mais fraco ao mais forte."""

    VERY_WEAK = "Muito Fraca"
    WEAK = "Fraca"
    MEDIUM = "Média"
    STRONG = "Forte"
    VERY_STRONG = "Muito Forte"


class PatternType(StrEnum):
    """Categorias de padrões previsíveis ou inseguros em senhas."""

    REPEATED_CHARS = "repeated_characters"
    SEQUENTIAL_CHARS = "sequential_characters"
    KEYBOARD_PATTERN = "keyboard_pattern"
    COMMON_PASSWORD = "common_password"  # noqa: S105 (identificador de enum, não é segredo)
    COMMON_WORD = "common_word"
    YEAR_OR_DATE = "year_or_date"


class BreachStatus(StrEnum):
    """Estados possíveis da verificação opcional de vazamentos (HIBP)."""

    NOT_CHECKED = "not_checked"
    SAFE = "safe"
    PWNED = "pwned"
    ERROR = "error"


@dataclass(frozen=True)
class BreachCheckResult:
    """Resultado da consulta opcional ao Have I Been Pwned via k-anonymity."""

    status: BreachStatus
    breach_count: int | None
    message: str


@dataclass(frozen=True)
class CriteriaResult:
    """Checklist booleano dos critérios fundamentais de composição da senha."""

    min_length_met: bool
    has_lowercase: bool
    has_uppercase: bool
    has_digit: bool
    has_special: bool

    @property
    def character_classes_count(self) -> int:
        """Retorna quantas classes distintas de caracteres (0 a 4) estão presentes."""
        return sum(
            (
                self.has_lowercase,
                self.has_uppercase,
                self.has_digit,
                self.has_special,
            )
        )


@dataclass(frozen=True)
class EntropyEstimate:
    """Estimativa de entropia baseada em conjunto de caracteres, com limitações."""

    bits: float
    charset_size: int
    limitation_note: str


@dataclass(frozen=True)
class PatternFinding:
    """Padrão previsível individual detectado durante a inspeção da senha."""

    pattern_type: PatternType
    message: str
    penalty: int
    caps_strength_to: StrengthLevel | None = None


@dataclass(frozen=True)
class PasswordAnalysis:
    """Relatório completo de análise, sem armazenar a senha original."""

    score: int
    strength: StrengthLevel
    length: int
    criteria: CriteriaResult
    entropy: EntropyEstimate
    findings: tuple[PatternFinding, ...]
    reasons: tuple[str, ...]
    recommendations: tuple[str, ...]
