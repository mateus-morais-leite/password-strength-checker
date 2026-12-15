"""Detecção offline de padrões previsíveis e inseguros em senhas.

Todas as verificações operam em tempo linear (sem expressões regulares com
backtracking exponencial, prevenindo ReDoS) e nunca incluem trechos da senha
fornecida pelo usuário nas mensagens retornadas.
"""

from __future__ import annotations

import re

from password_checker.models import PatternFinding, PatternType, StrengthLevel

# Mapeamento de substituições comuns (leetspeak) para detectar variações
# previsíveis como "P@ssw0rd" ou "S3nh@123".
_LEET_TABLE = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "3": "e",
        "1": "i",
        "!": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
    }
)

# Lista enxuta e offline de senhas notoriamente fracas (PT-BR e internacionais).
_COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "1234567890",
        "0123456789",
        "123123",
        "111111",
        "000000",
        "654321",
        "987654321",
        "password",
        "password1",
        "password123",
        "passw0rd",
        "qwerty",
        "qwerty123",
        "qwertyuiop",
        "asdfgh",
        "zxcvbn",
        "admin",
        "admin123",
        "administrator",
        "root",
        "toor",
        "letmein",
        "welcome",
        "welcome1",
        "iloveyou",
        "monkey",
        "dragon",
        "master",
        "football",
        "baseball",
        "abc123",
        "abcdef",
        "senha",
        "senha123",
        "senha1234",
        "minhasenha",
        "mudar123",
        "trocar123",
        "brasil",
        "brasil123",
        "futebol",
        "amor123",
        "teste123",
        "usuario",
        "acesso123",
        "seguranca",
        "padrao123",
    }
)

# Palavras-base comuns em ataques de dicionário e regras (wordlist + mangling).
_COMMON_WORDS: tuple[str, ...] = (
    "password",
    "passphrase",
    "qwerty",
    "admin",
    "welcome",
    "letmein",
    "dragon",
    "master",
    "secret",
    "login",
    "football",
    "shadow",
    "monkey",
    "senha",
    "mudar",
    "trocar",
    "brasil",
    "futebol",
    "teste",
    "usuario",
    "acesso",
    "seguranca",
    "empresa",
    "sistema",
    "padrao",
)

# Fileiras e diagonais comuns em teclados QWERTY.
_KEYBOARD_ROWS: tuple[str, ...] = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "qazwsx",
)

# Expressão regular linear (sem quantificadores aninhados) para anos comuns (1950-2039).
_YEAR_REGEX = re.compile(r"(?:19[5-9]\d|20[0-3]\d)")


def _normalize_leetspeak(text: str) -> str:
    """Normaliza a string para minúsculas e converte substituições leetspeak."""
    return text.lower().translate(_LEET_TABLE)


# Versão pré-normalizada das senhas comuns para permitir comparação consistente
# mesmo quando a senha comum inclui dígitos como "123" (ex.: "S3nh@123").
_NORMALIZED_COMMON_PASSWORDS: frozenset[str] = frozenset(
    _normalize_leetspeak(item) for item in _COMMON_PASSWORDS
)


def _has_repeated_chars(password: str, min_run: int = 3) -> bool:
    """Detecta repetições consecutivas do mesmo caractere ou blocos repetidos."""
    if len(password) < min_run:
        return False

    run_length = 1
    for index in range(1, len(password)):
        if password[index] == password[index - 1]:
            run_length += 1
            if run_length >= min_run:
                return True
        else:
            run_length = 1

    # Detecta padrão simples de bloco curto repetido consecutivamente (ex.: "ababab").
    for block_size in (2, 3):
        if len(password) >= block_size * 3:
            for start in range(len(password) - block_size * 3 + 1):
                chunk = password[start : start + block_size]
                if password[start : start + block_size * 3] == chunk * 3:
                    return True

    return False


def _has_sequential_chars(password: str, min_seq: int = 4) -> bool:
    """Detecta sequências alfabéticas ou numéricas crescentes/decrescentes."""
    if len(password) < min_seq:
        return False

    lowered = password.lower()
    asc_run = 1
    desc_run = 1

    for index in range(1, len(lowered)):
        prev_char = lowered[index - 1]
        curr_char = lowered[index]

        same_class = (prev_char.isdigit() and curr_char.isdigit()) or (
            "a" <= prev_char <= "z" and "a" <= curr_char <= "z"
        )
        if not same_class:
            asc_run = 1
            desc_run = 1
            continue

        diff = ord(curr_char) - ord(prev_char)
        if diff == 1:
            asc_run += 1
            desc_run = 1
        elif diff == -1:
            desc_run += 1
            asc_run = 1
        else:
            asc_run = 1
            desc_run = 1

        if asc_run >= min_seq or desc_run >= min_seq:
            return True

    return False


def _has_keyboard_pattern(password: str, min_length: int = 4) -> bool:
    """Detecta sequências adjacentes de teclas em layouts QWERTY (direto ou reverso)."""
    if len(password) < min_length:
        return False

    lowered = password.lower()
    for row in _KEYBOARD_ROWS:
        if len(row) < min_length:
            continue
        reversed_row = row[::-1]
        for start in range(len(row) - min_length + 1):
            window = row[start : start + min_length]
            if window in lowered:
                return True
            rev_window = reversed_row[start : start + min_length]
            if rev_window in lowered:
                return True

    return False


def _is_common_password(password: str) -> bool:
    """Verifica correspondência exata ou via leetspeak com senhas muito comuns."""
    lowered = password.lower().strip()
    if lowered in _COMMON_PASSWORDS:
        return True

    normalized = _normalize_leetspeak(lowered)
    return normalized in _NORMALIZED_COMMON_PASSWORDS


def _matched_common_word_length(password: str) -> int:
    """Retorna o maior comprimento de palavra comum encontrada na senha (ou 0)."""
    lowered = password.lower()
    normalized = _normalize_leetspeak(lowered)
    longest = 0

    for word in _COMMON_WORDS:
        if word in lowered or word in normalized:
            longest = max(longest, len(word))

    return longest


def _has_year_pattern(password: str) -> bool:
    """Detecta presença de anos recentes/comuns (1950 a 2039)."""
    return _YEAR_REGEX.search(password) is not None


def detect_patterns(password: str) -> tuple[PatternFinding, ...]:
    """Executa todas as verificações de padrões previsíveis na senha.

    Retorna uma tupla imutável de ocorrências encontradas, sem expor a senha.
    """
    findings: list[PatternFinding] = []

    is_common = _is_common_password(password)
    if is_common:
        findings.append(
            PatternFinding(
                pattern_type=PatternType.COMMON_PASSWORD,
                message=(
                    "A senha corresponde a um padrão amplamente conhecido em listas "
                    "de senhas fracas ou vazadas."
                ),
                penalty=45,
                caps_strength_to=StrengthLevel.VERY_WEAK,
            )
        )
    else:
        word_len = _matched_common_word_length(password)
        if word_len > 0:
            # Se a palavra comum domina boa parte da senha, impõe teto de segurança.
            ratio = word_len / max(len(password), 1)
            cap = StrengthLevel.MEDIUM if ratio >= 0.45 else None
            findings.append(
                PatternFinding(
                    pattern_type=PatternType.COMMON_WORD,
                    message=(
                        "Contém palavra comum ou variação previsível (como "
                        "substituições simples de letras por números ou símbolos)."
                    ),
                    penalty=20,
                    caps_strength_to=cap,
                )
            )

    if _has_repeated_chars(password):
        findings.append(
            PatternFinding(
                pattern_type=PatternType.REPEATED_CHARS,
                message=(
                    "Contém caracteres ou blocos repetidos em sequência, o que "
                    "reduz a imprevisibilidade da senha."
                ),
                penalty=15,
            )
        )

    if _has_sequential_chars(password):
        findings.append(
            PatternFinding(
                pattern_type=PatternType.SEQUENTIAL_CHARS,
                message=(
                    "Contém sequência alfabética ou numérica previsível "
                    "(como sequências crescentes ou decrescentes)."
                ),
                penalty=20,
            )
        )

    if _has_keyboard_pattern(password):
        findings.append(
            PatternFinding(
                pattern_type=PatternType.KEYBOARD_PATTERN,
                message=(
                    "Contém padrão geométrico de teclado (como teclas adjacentes "
                    "em sequência), facilmente testado por ferramentas de ataque."
                ),
                penalty=20,
            )
        )

    if _has_year_pattern(password):
        findings.append(
            PatternFinding(
                pattern_type=PatternType.YEAR_OR_DATE,
                message=(
                    "Contém um ano comum (1950–2039), padrão muito frequente "
                    "em regras de ataques de força bruta."
                ),
                penalty=10,
            )
        )

    return tuple(findings)
