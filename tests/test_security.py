"""Testes de segurança: privacidade, não-exposição em logs e casos extremos."""

from __future__ import annotations

import logging
import time

import pytest
from fastapi.testclient import TestClient

from password_checker import (
    MAX_PASSWORD_LENGTH,
    PasswordValidationError,
    analyze_password,
)
from password_checker.web.app import app

client = TestClient(app)


def test_password_is_never_exposed_in_logs_or_result(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Garante que a senha fictícia não vaza em logs, repr() ou relatório."""
    sentinel = "Ficticia!Segura#9876_XyZ"

    with caplog.at_level(logging.DEBUG):
        result = analyze_password(sentinel)

    assert sentinel not in caplog.text
    assert sentinel not in repr(result)
    assert sentinel not in str(result)
    assert not hasattr(result, "password")


def test_api_never_exposes_password_in_logs_or_json(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Garante que a rota HTTP não registra nem devolve a senha no corpo JSON."""
    sentinel = "Ficticia!Api#4321_MnP"

    with caplog.at_level(logging.DEBUG):
        response = client.post("/api/v1/analyze", json={"password": sentinel})

    assert response.status_code == 200
    assert sentinel not in response.text
    assert sentinel not in caplog.text


def test_validation_errors_never_echo_sensitive_input() -> None:
    """Mensagens de erro (núcleo e API) nunca devem ecoar o valor enviado."""
    oversized = "SegredoFicticio!" * 20
    assert len(oversized) > MAX_PASSWORD_LENGTH

    with pytest.raises(PasswordValidationError) as exc_info:
        analyze_password(oversized)
    assert "SegredoFicticio!" not in str(exc_info.value)

    api_resp = client.post("/api/v1/analyze", json={"password": oversized})
    assert api_resp.status_code == 422
    assert "SegredoFicticio!" not in api_resp.text

    malformed_resp = client.post(
        "/api/v1/analyze",
        json={"password": ["SegredoFicticio!"]},
    )
    assert malformed_resp.status_code == 422
    assert "SegredoFicticio!" not in malformed_resp.text


def test_max_length_adversarial_input_runs_fast() -> None:
    """Garante ausência de lentidão/ReDoS em entradas no limite máximo."""
    adversarial = ("aA1!qwerty1234" * 20)[:MAX_PASSWORD_LENGTH]

    start = time.perf_counter()
    result = analyze_password(adversarial)
    elapsed = time.perf_counter() - start

    assert result.length == MAX_PASSWORD_LENGTH
    assert elapsed < 0.2
