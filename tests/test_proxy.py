"""Integration tests for AegisGate async reverse proxy."""

import json
import pytest
import httpx
from starlette.testclient import TestClient
from aegisgate.config import AegisConfig, SentinelConfig
from aegisgate.intercept.proxy import create_proxy_app


@pytest.fixture
def mock_upstream():
    """Mock upstream server capturing forwarded requests and responding with OpenAI mock."""
    captured = {}

    def app_handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["method"] = request.method
        captured["body"] = request.content.decode("utf-8")
        captured["headers"] = dict(request.headers)

        response_body = {
            "id": "chatcmpl-mock-123",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "Security check passed."},
                    "finish_reason": "stop",
                }
            ],
        }
        return httpx.Response(200, json=response_body)

    transport = httpx.MockTransport(app_handler)
    client = httpx.AsyncClient(transport=transport, base_url="https://api.openai.com")
    return client, captured


def test_proxy_health_endpoint():
    config = AegisConfig(mode="mask")
    app = create_proxy_app(config)
    client = TestClient(app)

    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert data["service"] == "AegisGate Security Proxy"
    assert data["mode"] == "mask"


def test_proxy_mask_mode_redacts_outgoing_payload(mock_upstream):
    upstream_client, captured = mock_upstream
    config = AegisConfig(mode="mask")
    app = create_proxy_app(config, upstream_client=upstream_client)
    client = TestClient(app)

    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": "Analyze my API connection with key sk-proj-1234567890abcdef1234567890abcdef and AWS AKIAIOSFODNN7EXAMPLE",
            }
        ],
    }

    res = client.post("/v1/chat/completions", json=payload)
    assert res.status_code == 200

    # Verify audit headers
    assert res.headers.get("X-AegisGate-Action") == "MASKED"
    assert res.headers.get("X-AegisGate-Secrets-Count") == "2"

    # Verify that upstream received redacted body, NEVER the raw secrets!
    upstream_body = json.loads(captured["body"])
    forwarded_content = upstream_body["messages"][0]["content"]
    assert "[REDACTED_API_KEY]" in forwarded_content
    assert "[REDACTED_AWS_KEY]" in forwarded_content
    assert "sk-proj-" not in forwarded_content
    assert "AKIAIOSFODNN7EXAMPLE" not in forwarded_content


def test_proxy_block_mode_rejects_leakage():
    config = AegisConfig(mode="block")
    app = create_proxy_app(config)
    client = TestClient(app)

    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": "Debug token ghp_111122223333444455556666777788889999",
            }
        ],
    }

    res = client.post("/v1/chat/completions", json=payload)
    assert res.status_code == 400
    assert res.headers.get("X-AegisGate-Action") == "BLOCKED"

    data = res.json()
    assert data["error"] == "SecretLeakageBlocked"
    assert "1 credential(s) detected" in data["message"]
    assert len(data["findings"]) == 1
    assert data["findings"][0]["rule_name"] == "GITHUB_PAT"


def test_proxy_clean_payload_passes_unmodified(mock_upstream):
    upstream_client, captured = mock_upstream
    config = AegisConfig(mode="mask")
    app = create_proxy_app(config, upstream_client=upstream_client)
    client = TestClient(app)

    clean_payload = {
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "Write a python function to compute factorial."}
        ],
    }

    res = client.post("/v1/chat/completions", json=clean_payload)
    assert res.status_code == 200
    assert res.headers.get("X-AegisGate-Action") == "PASSED"
    assert res.headers.get("X-AegisGate-Secrets-Count") == "0"

    forwarded = json.loads(captured["body"])
    assert forwarded["messages"][0]["content"] == "Write a python function to compute factorial."
