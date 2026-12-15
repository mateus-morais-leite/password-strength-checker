"""Testes unitários e de integração (com mocks) para Have I Been Pwned (k-anonymity)."""

from __future__ import annotations

import hashlib
import logging
import urllib.error
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from password_checker.breach import _sha1_prefix_suffix, check_password_breach
from password_checker.models import BreachCheckResult, BreachStatus
from password_checker.web.app import app

client = TestClient(app)


def _mock_urlopen_response(body: str) -> MagicMock:
    response = MagicMock()
    response.read.return_value = body.encode("utf-8")
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


def test_k_anonymity_sends_only_five_char_prefix_and_padding_header() -> None:
    """Garante que apenas o prefixo SHA-1 de 5 caracteres é enviado via HTTPS."""
    sentinel = "Ficticia!Hibp#2026_Test"
    expected_digest = (
        hashlib.sha1(sentinel.encode("utf-8"), usedforsecurity=False)
        .hexdigest()
        .upper()
    )
    prefix, suffix = _sha1_prefix_suffix(sentinel)

    assert prefix == expected_digest[:5]
    assert suffix == expected_digest[5:]
    assert len(prefix) == 5
    assert len(suffix) == 35

    captured_requests = []

    def fake_urlopen(request, timeout: float):
        captured_requests.append((request, timeout))
        return _mock_urlopen_response(f"{suffix}:42\r\n")

    with patch(
        "password_checker.breach.urllib.request.urlopen", side_effect=fake_urlopen
    ):
        result = check_password_breach(sentinel, timeout=3.0)

    assert result.status == BreachStatus.PWNED
    assert result.breach_count == 42
    assert len(captured_requests) == 1

    req, used_timeout = captured_requests[0]
    assert req.full_url == f"https://api.pwnedpasswords.com/range/{prefix}"
    assert sentinel not in req.full_url
    assert suffix not in req.full_url
    assert req.get_header("Add-padding") == "true"
    assert used_timeout == 3.0


def test_breach_check_returns_safe_when_suffix_absent_or_padded_zero() -> None:
    """Sufixo ausente ou com contagem 0 (padding) deve retornar estado seguro."""
    sentinel = "Ficticia!Unica#8842_Safe"
    _, suffix = _sha1_prefix_suffix(sentinel)
    body = f"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:10\r\n{suffix}:0\r\n"

    with patch(
        "password_checker.breach.urllib.request.urlopen",
        return_value=_mock_urlopen_response(body),
    ):
        result = check_password_breach(sentinel)

    assert result.status == BreachStatus.SAFE
    assert result.breach_count == 0


def test_breach_check_handles_timeout_gracefully() -> None:
    """Timeout de rede deve retornar BreachStatus.ERROR sem quebrar o fluxo."""
    with patch(
        "password_checker.breach.urllib.request.urlopen",
        side_effect=TimeoutError("timed out"),
    ):
        result = check_password_breach("Ficticia!Timeout#123")

    assert result.status == BreachStatus.ERROR
    assert result.breach_count is None
    assert "Tempo limite" in result.message


def test_breach_check_handles_network_error_gracefully() -> None:
    """Erro de rede/URLError deve retornar BreachStatus.ERROR sem expor a senha."""
    sentinel = "Ficticia!Offline#991"
    with patch(
        "password_checker.breach.urllib.request.urlopen",
        side_effect=urllib.error.URLError("offline"),
    ):
        result = check_password_breach(sentinel)

    assert result.status == BreachStatus.ERROR
    assert sentinel not in result.message


def test_api_does_not_call_hibp_by_default() -> None:
    """Por padrão (check_breach omitido ou False), nenhuma consulta externa ocorre."""
    with patch("password_checker.web.app.check_password_breach") as mock_check:
        response = client.post("/api/v1/analyze", json={"password": "G7!mQ2#vL9@x"})

    assert response.status_code == 200
    mock_check.assert_not_called()
    assert response.json()["breach"]["status"] == "not_checked"


def test_api_calls_hibp_only_when_opted_in_and_never_logs_password(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Quando check_breach=True, inclui resultado HIBP e mantém senha fora dos logs."""
    sentinel = "Ficticia!OptIn#7721_AbC"
    fake_breach = BreachCheckResult(
        status=BreachStatus.PWNED,
        breach_count=15,
        message="Alerta: esta senha apareceu em 15 ocorrências de vazamentos.",
    )

    with (
        caplog.at_level(logging.DEBUG),
        patch(
            "password_checker.web.app.check_password_breach", return_value=fake_breach
        ) as mock_check,
    ):
        response = client.post(
            "/api/v1/analyze",
            json={"password": sentinel, "check_breach": True},
        )

    assert response.status_code == 200
    mock_check.assert_called_once_with(sentinel)

    body = response.json()
    assert body["breach"]["status"] == "pwned"
    assert body["breach"]["breach_count"] == 15
    assert any("vazamentos públicos" in rec for rec in body["recommendations"])
    assert sentinel not in response.text
    assert sentinel not in caplog.text
