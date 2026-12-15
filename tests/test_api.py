"""Testes de integração da API FastAPI e cabeçalhos HTTP de segurança."""

from __future__ import annotations

from fastapi.testclient import TestClient

from password_checker.web.app import app

client = TestClient(app)


def test_index_serves_ptbr_html() -> None:
    """Rota raiz deve servir a interface HTML em português brasileiro."""
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert 'lang="pt-BR"' in response.text
    assert "Analisador de Senhas" in response.text


def test_health_endpoint_returns_ok() -> None:
    """Endpoint de saúde deve retornar status ok e versão do pacote."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "version" in data


def test_analyze_endpoint_returns_expected_schema() -> None:
    """POST /api/v1/analyze deve retornar o relatório completo para senha válida."""
    response = client.post("/api/v1/analyze", json={"password": "G7!mQ2#vL9@x"})
    assert response.status_code == 200

    body = response.json()
    assert body["strength"] == "Forte"
    assert 65 <= body["score"] <= 84
    assert body["length"] == 12
    assert body["criteria"]["character_classes_count"] == 4
    assert isinstance(body["reasons"], list) and body["reasons"]
    assert isinstance(body["recommendations"], list) and body["recommendations"]


def test_analyze_endpoint_rejects_empty_password() -> None:
    """Senha vazia deve retornar HTTP 422 com mensagem em PT-BR."""
    response = client.post("/api/v1/analyze", json={"password": ""})
    assert response.status_code == 422
    assert "vazia" in response.json()["detail"]


def test_analyze_endpoint_rejects_extra_fields_and_invalid_types() -> None:
    """Campos extras ou tipos inválidos devem retornar HTTP 422 sanitizado."""
    extra_resp = client.post(
        "/api/v1/analyze",
        json={"password": "G7!mQ2#vL9@x", "unexpected": True},
    )
    assert extra_resp.status_code == 422

    type_resp = client.post("/api/v1/analyze", json={"password": 999999})
    assert type_resp.status_code == 422


def test_security_headers_are_present() -> None:
    """Respostas devem incluir cabeçalhos defensivos e no-store na API."""
    response = client.post("/api/v1/analyze", json={"password": "G7!mQ2#vL9@x"})
    headers = response.headers

    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in headers["content-security-policy"]
    assert "no-store" in headers["cache-control"]


def test_swagger_and_openapi_are_disabled() -> None:
    """Documentação externa Swagger/OpenAPI deve ficar desabilitada por padrão."""
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
