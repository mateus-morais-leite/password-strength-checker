"""Pacote principal do Password Strength Checker."""

from password_checker.analyzer import analyze_password
from password_checker.breach import check_password_breach
from password_checker.models import (
    MAX_PASSWORD_LENGTH,
    RECOMMENDED_MIN_LENGTH,
    BreachCheckResult,
    BreachStatus,
    CriteriaResult,
    EntropyEstimate,
    PasswordAnalysis,
    PasswordValidationError,
    PatternFinding,
    PatternType,
    StrengthLevel,
)

__version__ = "0.1.0"

__all__ = [
    "MAX_PASSWORD_LENGTH",
    "RECOMMENDED_MIN_LENGTH",
    "BreachCheckResult",
    "BreachStatus",
    "CriteriaResult",
    "EntropyEstimate",
    "PasswordAnalysis",
    "PasswordValidationError",
    "PatternFinding",
    "PatternType",
    "StrengthLevel",
    "__version__",
    "analyze_password",
    "check_password_breach",
]
