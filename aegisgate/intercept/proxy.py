"""Async OpenAI-compatible security reverse proxy intercepting LLM payloads."""

import json
from typing import Optional, Any
import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from aegisgate.config import AegisConfig, SentinelConfig
from aegisgate.policy.redaction import RedactionEngine, IntegrityCorruptionError


class AegisProxyApp:
    """
    ASGI Reverse Proxy application that intercepts outgoing LLM prompt payloads
    to detect, mask, or block sensitive credentials and API keys.
    """

    def __init__(
        self,
        config: Optional[AegisConfig] = None,
        upstream_client: Optional[httpx.AsyncClient] = None,
    ):
        self.config = config or AegisConfig()
        self.redaction_engine = RedactionEngine(self.config)
        self._custom_client = upstream_client

    def get_client(self) -> httpx.AsyncClient:
        if self._custom_client:
            return self._custom_client
        return httpx.AsyncClient(base_url=self.config.proxy_upstream_url, timeout=60.0)

    async def handle_health(self, request: Request) -> JSONResponse:
        return JSONResponse({
            "status": "healthy",
            "service": "AegisGate Security Proxy",
            "version": "0.1.0",
            "mode": self.config.mode,
            "entropy_threshold": self.config.entropy_threshold,
        })

    async def handle_proxy(self, request: Request) -> Response:
        """
        Intercepts incoming OpenAI-compatible completion requests (/v1/chat/completions, etc.).
        """
        path = request.url.path
        method = request.method
        headers = dict(request.headers)
        headers.pop("host", None)
        headers.pop("content-length", None)

        body_bytes = await request.body()
        body_str = body_bytes.decode("utf-8", errors="replace")

        findings_count = 0
        redacted_body = body_str

        if body_str.strip():
            # Classify and process secrets in outgoing body
            findings = self.redaction_engine.classifier.classify_text(body_str)
            findings_count = len(findings)

            if findings_count > 0:
                # Check security policy mode
                if self.config.mode == "block":
                    findings_summary = [
                        {
                            "rule_name": f.rule_name,
                            "category": f.category,
                            "confidence": f.confidence,
                            "entropy": f.entropy,
                            "token_masked": f.token[:4] + "*" * (len(f.token) - 4)
                            if len(f.token) > 4
                            else "****",
                        }
                        for f in findings
                    ]
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "SecretLeakageBlocked",
                            "message": f"AegisGate blocked outgoing request: {findings_count} credential(s) detected in payload.",
                            "findings": findings_summary,
                        },
                        headers={"X-AegisGate-Action": "BLOCKED"},
                    )

                # Mode is 'mask'
                try:
                    res = self.redaction_engine.redact_text(body_str, format_type="json")
                    redacted_body = res.redacted_text
                except IntegrityCorruptionError as e:
                    # Invariant 2: Anti-corruption hard block
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "StructuralIntegrityCorruption",
                            "message": f"Redaction would corrupt payload syntax; request blocked. {str(e)}",
                        },
                        headers={"X-AegisGate-Action": "CORRUPTION_BLOCKED"},
                    )

        # Forward request to upstream provider
        client = self.get_client()
        try:
            upstream_resp = await client.request(
                method=method,
                url=path,
                content=redacted_body.encode("utf-8"),
                headers=headers,
                params=dict(request.query_params),
            )

            # Construct proxy response with AegisGate audit headers
            response_headers = dict(upstream_resp.headers)
            response_headers["X-AegisGate-Action"] = "MASKED" if findings_count > 0 else "PASSED"
            response_headers["X-AegisGate-Secrets-Count"] = str(findings_count)

            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                headers=response_headers,
                media_type=upstream_resp.headers.get("content-type"),
            )
        except httpx.RequestError as exc:
            # If upstream cannot be reached, provide clear gateway error
            return JSONResponse(
                status_code=502,
                content={
                    "error": "BadGateway",
                    "message": f"Failed to forward request to upstream {self.config.proxy_upstream_url}: {str(exc)}",
                    "aegisgate_action": "MASKED" if findings_count > 0 else "PASSED",
                    "secrets_intercepted": findings_count,
                },
                headers={
                    "X-AegisGate-Action": "MASKED" if findings_count > 0 else "PASSED",
                    "X-AegisGate-Secrets-Count": str(findings_count),
                },
            )
        finally:
            if not self._custom_client:
                await client.aclose()


# Backward compatibility alias
SentinelProxyApp = AegisProxyApp


def create_proxy_app(
    config: Optional[AegisConfig] = None,
    upstream_client: Optional[httpx.AsyncClient] = None,
) -> Starlette:
    """Factory creating Starlette ASGI application with AegisGate proxy router."""
    handler = AegisProxyApp(config=config, upstream_client=upstream_client)

    routes = [
        Route("/health", handler.handle_health, methods=["GET"]),
        Route("/", handler.handle_health, methods=["GET"]),
        Route("/{path:path}", handler.handle_proxy, methods=["GET", "POST", "PUT", "DELETE"]),
    ]

    return Starlette(debug=False, routes=routes)
