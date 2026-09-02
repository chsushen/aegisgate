"""Unit tests for deterministic redaction and anti-corruption syntax integrity."""

import json
import pytest
from aegisgate.config import AegisConfig, SentinelConfig
from aegisgate.policy.redaction import RedactionEngine, IntegrityCorruptionError
from aegisgate.policy.integrity import SyntaxIntegrityChecker


def test_deterministic_text_redaction():
    engine = RedactionEngine()
    text = "Deploying with key: sk-proj-1234567890abcdef1234567890abcdef and AWS: AKIAIOSFODNN7EXAMPLE"

    res = engine.redact_text(text)
    assert res.secrets_redacted == 2
    assert "[REDACTED_API_KEY]" in res.redacted_text
    assert "[REDACTED_AWS_KEY]" in res.redacted_text
    assert "sk-proj-" not in res.redacted_text
    assert "AKIAIOSFODNN7EXAMPLE" not in res.redacted_text
    assert res.integrity_passed is True


def test_json_payload_redaction_preserves_syntax():
    engine = RedactionEngine()
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": "Please debug my AWS key: AKIAIOSFODNN7EXAMPLE and token: ghp_111122223333444455556666777788889999",
            }
        ],
        "temperature": 0.7,
    }
    raw_json = json.dumps(payload)

    res = engine.redact_text(raw_json, format_type="json")
    assert res.secrets_redacted == 2

    # Structural Integrity Invariant: Must remain strictly valid JSON
    parsed = json.loads(res.redacted_text)
    user_msg = parsed["messages"][0]["content"]
    assert "[REDACTED_AWS_KEY]" in user_msg
    assert "[REDACTED_TOKEN]" in user_msg
    assert "AKIAIOSFODNN7EXAMPLE" not in user_msg


def test_python_code_redaction_preserves_ast_integrity():
    engine = RedactionEngine()
    code = """
import os

def authenticate():
    client_id = "tenant-prod-99"
    api_key = "sk-proj-aB8dK29fL01mN34pQ67rS89tU12vW34xY56zA1"
    return {"id": client_id, "key": api_key}
"""
    res = engine.redact_text(code, format_type="python")
    assert res.secrets_redacted >= 1

    # Structural Integrity Invariant: Must parse cleanly via ast.parse
    is_valid, err = SyntaxIntegrityChecker.check_python(res.redacted_text)
    assert is_valid is True, f"Syntax corrupted: {err}"
    assert "[REDACTED_API_KEY]" in res.redacted_text
    assert "sk-proj-" not in res.redacted_text


def test_anti_corruption_invariant_raises_error_on_syntax_break():
    # If the user's configuration enforces integrity, any broken syntax must raise IntegrityCorruptionError
    config = SentinelConfig(enforce_integrity=True)
    engine = RedactionEngine(config)

    # Corrupt string that is broken JSON
    broken_json = '{"model": "gpt-4", "key": "AKIAIOSFODNN7EXAMPLE", broken_quotes: }'

    # If format_type="json" is explicitly declared, it must fail integrity check
    with pytest.raises(IntegrityCorruptionError) as exc_info:
        engine.redact_text(broken_json, format_type="json")

    assert "Anti-Corruption Triggered" in str(exc_info.value)
