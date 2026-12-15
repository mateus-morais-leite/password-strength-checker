"""Aplicação web local com FastAPI para o Password Strength Checker.

Decisões de segurança aplicadas:
- Vinculação padrão restrita a 127.0.0.1 (nunca exposta na rede por padrão).
- Senhas recebidas apenas via POST no corpo JSON (nunca via GET/query string).
- Cabeçalhos de segurança (CSP estrito, X-Frame-Options, nosniff, no-store).
- Handler customizado de erros de validação que omite o campo ``input`` para
  evitar ecoar dados sensíveis em respostas HTTP 422.
- Documentação Swagger/ReDoc desabilitada por padrão para manter operação 100%
  offline (sem carregar scripts de CDNs externos).
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

import anyio
import uvicorn
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict

from password_checker import (
    BreachCheckResult,
    BreachStatus,
    PasswordAnalysis,
    PasswordValidationError,
    __version__,
    analyze_password,
    check_password_breach,
)

STATIC_DIR: Final[Path] = Path(__file__).resolve().parent / "static"

_CSP_POLICY: Final[str] = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


class AnalyzeRequest(BaseModel):
    """Payload recebido pelo endpoint de análise de senhas."""

    model_config = ConfigDict(extra="forbid")

    password: str
    check_breach: bool = False


class CriteriaResponse(BaseModel):
    """Checklist de critérios de composição serializado em JSON."""

    min_length_met: bool
    has_lowercase: bool
    has_uppercase: bool
    has_digit: bool
    has_special: bool
    character_classes_count: int


class EntropyResponse(BaseModel):
    """Estimativa de entropia e nota de limitação serializadas em JSON."""

    bits: float
    charset_size: int
    limitation_note: str


class PatternFindingResponse(BaseModel):
    """Padrão inseguro identificado durante a análise."""

    pattern_type: str
    message: str
    penalty: int
    caps_strength_to: str | None = None


class BreachResponse(BaseModel):
    """Resultado da consulta opcional ao Have I Been Pwned (k-anonymity)."""

    status: str
    breach_count: int | None = None
    message: str


class AnalyzeResponse(BaseModel):
    """Relatório completo retornado pela API, sem nunca incluir a senha."""

    score: int
    strength: str
    length: int
    criteria: CriteriaResponse
    entropy: EntropyResponse
    findings: list[PatternFindingResponse]
    reasons: list[str]
    recommendations: list[str]
    breach: BreachResponse


def _serialize_analysis(
    result: PasswordAnalysis,
    breach: BreachCheckResult | None = None,
) -> AnalyzeResponse:
    """Converte os dataclasses imutáveis do núcleo no schema de resposta HTTP."""
    recommendations = list(result.recommendations)
    if breach is None:
        breach_payload = BreachResponse(
            status=BreachStatus.NOT_CHECKED.value,
            breach_count=None,
            message="Verificação de vazamentos não solicitada (modo 100% offline).",
        )
    else:
        breach_payload = BreachResponse(
            status=breach.status.value,
            breach_count=breach.breach_count,
            message=breach.message,
        )
        if breach.status == BreachStatus.PWNED:
            recommendations.insert(
                0,
                "Esta senha consta em vazamentos públicos conhecidos. "
                "Substitua-a imediatamente por uma senha exclusiva.",
            )

    return AnalyzeResponse(
        score=result.score,
        strength=result.strength.value,
        length=result.length,
        criteria=CriteriaResponse(
            min_length_met=result.criteria.min_length_met,
            has_lowercase=result.criteria.has_lowercase,
            has_uppercase=result.criteria.has_uppercase,
            has_digit=result.criteria.has_digit,
            has_special=result.criteria.has_special,
            character_classes_count=result.criteria.character_classes_count,
        ),
        entropy=EntropyResponse(
            bits=result.entropy.bits,
            charset_size=result.entropy.charset_size,
            limitation_note=result.entropy.limitation_note,
        ),
        findings=[
            PatternFindingResponse(
                pattern_type=finding.pattern_type.value,
                message=finding.message,
                penalty=finding.penalty,
                caps_strength_to=(
                    finding.caps_strength_to.value
                    if finding.caps_strength_to is not None
                    else None
                ),
            )
            for finding in result.findings
        ],
        reasons=list(result.reasons),
        recommendations=recommendations,
        breach=breach_payload,
    )


def create_app() -> FastAPI:
    """Fábrica da aplicação FastAPI com rotas, middleware e handlers seguros."""
    application = FastAPI(
        title="Password Strength Checker",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        """Adiciona cabeçalhos defensivos e bloqueia cache em rotas da API."""
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        response.headers["Content-Security-Policy"] = _CSP_POLICY

        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"

        return response

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        """Retorna erro 422 sanitizado sem ecoar o conteúdo enviado pelo cliente."""
        del request, exc
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "detail": (
                    "Requisição inválida. Envie um objeto JSON contendo apenas "
                    "o campo 'password' em formato de texto."
                )
            },
        )

    @application.get("/api/v1/health")
    async def health_check() -> dict[str, str]:
        """Endpoint simples para verificação de disponibilidade local."""
        return {"status": "ok", "version": __version__}

    @application.post(
        "/api/v1/analyze",
        response_model=AnalyzeResponse,
        status_code=status.HTTP_200_OK,
    )
    async def analyze_endpoint(
        payload: AnalyzeRequest,
    ) -> AnalyzeResponse | JSONResponse:
        """Avalia a força da senha enviada via POST sem registrá-la ou armazená-la."""
        try:
            analysis = analyze_password(payload.password)
        except PasswordValidationError as exc:
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content={"detail": str(exc)},
            )

        breach_result: BreachCheckResult | None = None
        if payload.check_breach:
            breach_result = await anyio.to_thread.run_sync(
                check_password_breach,
                payload.password,
            )

        return _serialize_analysis(analysis, breach_result)

    @application.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        """Serve a página principal da interface web local."""
        return FileResponse(STATIC_DIR / "index.html")

    if STATIC_DIR.exists():
        application.mount(
            "/static",
            StaticFiles(directory=STATIC_DIR),
            name="static",
        )

    return application


app = create_app()


def main() -> None:
    """Inicia o servidor local vinculado exclusivamente à interface loopback."""
    uvicorn.run(
        "password_checker.web.app:app",
        host="127.0.0.1",
        port=8000,
        access_log=False,
    )


if __name__ == "__main__":
    main()
