"""Geração de explicações e recomendações de segurança em português (PT-BR).

Traduz os resultados técnicos da análise em justificativas claras e ações
práticas para melhorar a segurança da senha, sem nunca expor o texto analisado.
"""

from __future__ import annotations

from password_checker.models import (
    RECOMMENDED_MIN_LENGTH,
    CriteriaResult,
    EntropyEstimate,
    PatternFinding,
    PatternType,
    StrengthLevel,
)


def build_reasons(
    *,
    length: int,
    criteria: CriteriaResult,
    entropy: EntropyEstimate,
    findings: tuple[PatternFinding, ...],
    strength: StrengthLevel,
) -> tuple[str, ...]:
    """Monta a lista de motivos que explicam a classificação recebida."""
    reasons: list[str] = []

    if length < 8:
        reasons.append(
            f"Comprimento muito curto ({length} caracteres), vulnerável a "
            "ataques de força bruta."
        )
    elif length < RECOMMENDED_MIN_LENGTH:
        reasons.append(
            f"Comprimento abaixo do recomendado ({length} caracteres; o ideal "
            f"é pelo menos {RECOMMENDED_MIN_LENGTH})."
        )
    elif length < 16:
        reasons.append(
            f"Bom comprimento ({length} caracteres), atendendo ao mínimo recomendado."
        )
    else:
        reasons.append(
            f"Excelente comprimento ({length} caracteres), aumentando "
            "significativamente o custo de quebra."
        )

    classes = criteria.character_classes_count
    if classes <= 1:
        reasons.append(
            "Utiliza apenas 1 classe de caracteres, reduzindo o espaço de busca."
        )
    elif classes == 2:
        reasons.append(
            "Combina 2 classes de caracteres; maior variedade melhora a resistência."
        )
    elif classes == 3:
        reasons.append("Combina 3 classes de caracteres.")
    else:
        reasons.append(
            "Combina todas as 4 classes de caracteres "
            "(maiúsculas, minúsculas, números e símbolos)."
        )

    reasons.append(
        f"Entropia teórica estimada em {entropy.bits:.1f} bits "
        f"(conjunto estimado de {entropy.charset_size} caracteres)."
    )

    for finding in findings:
        reasons.append(finding.message)

    if not findings and strength in (StrengthLevel.STRONG, StrengthLevel.VERY_STRONG):
        reasons.append(
            "Nenhum padrão previsível conhecido foi identificado na análise offline."
        )

    return tuple(reasons)


def build_recommendations(
    *,
    length: int,
    criteria: CriteriaResult,
    findings: tuple[PatternFinding, ...],
    strength: StrengthLevel,
) -> tuple[str, ...]:
    """Gera recomendações práticas e priorizadas para fortalecer a senha."""
    recommendations: list[str] = []
    found_types = {finding.pattern_type for finding in findings}

    if PatternType.COMMON_PASSWORD in found_types:
        recommendations.append(
            "Substitua imediatamente por uma senha exclusiva que não apareça "
            "em listas públicas de senhas comuns."
        )

    if length < RECOMMENDED_MIN_LENGTH:
        recommendations.append(
            f"Aumente o comprimento para pelo menos {RECOMMENDED_MIN_LENGTH} a 16 "
            "caracteres (ou use uma passphrase com 4 ou mais palavras aleatórias)."
        )
    elif length < 16 and strength != StrengthLevel.VERY_STRONG:
        recommendations.append(
            "Considere expandir a senha para 16 ou mais caracteres para atingir "
            "um nível ainda maior de segurança."
        )

    missing_classes: list[str] = []
    if not criteria.has_lowercase:
        missing_classes.append("letras minúsculas")
    if not criteria.has_uppercase:
        missing_classes.append("letras maiúsculas")
    if not criteria.has_digit:
        missing_classes.append("números")
    if not criteria.has_special:
        missing_classes.append("caracteres especiais")

    if missing_classes:
        formatted = ", ".join(missing_classes)
        recommendations.append(
            f"Adicione maior diversidade de caracteres incluindo: {formatted}."
        )

    if PatternType.COMMON_WORD in found_types:
        recommendations.append(
            "Evite palavras comuns de dicionário, mesmo trocando letras por "
            "números ou símbolos (como '@' ou '0')."
        )

    if PatternType.REPEATED_CHARS in found_types:
        recommendations.append("Elimine caracteres ou blocos repetidos em sequência.")

    if PatternType.SEQUENTIAL_CHARS in found_types:
        recommendations.append(
            "Remova sequências previsíveis de letras ou números "
            "(crescentes ou decrescentes)."
        )

    if PatternType.KEYBOARD_PATTERN in found_types:
        recommendations.append(
            "Evite sequências de teclas vizinhas no teclado (como fileiras QWERTY)."
        )

    if PatternType.YEAR_OR_DATE in found_types:
        recommendations.append(
            "Evite incluir anos ou datas previsíveis na composição da senha."
        )

    if not recommendations or strength in (
        StrengthLevel.STRONG,
        StrengthLevel.VERY_STRONG,
    ):
        recommendations.append(
            "Nunca reutilize esta senha em outros serviços; use um gerenciador "
            "de senhas confiável e ative a autenticação em dois fatores (MFA)."
        )

    return tuple(recommendations)
