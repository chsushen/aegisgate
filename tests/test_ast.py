"""Unit tests for Python Abstract Syntax Tree (AST) credential scanner."""

import pytest
from aegisgate.core.ast_scanner import ASTCredentialScanner


def test_ast_scans_variable_assignments():
    code = """
def setup():
    api_key = "sk-proj-superSecretTokenVal12345"
    db_password = "superSecurePassword999!"
    normal_variable = "hello world"
    return api_key
"""
    findings = ASTCredentialScanner.scan_source(code)
    assert len(findings) >= 2

    context_names = [f.context_name for f in findings]
    assert "api_key" in context_names
    assert "db_password" in context_names
    assert "normal_variable" not in context_names

    api_key_finding = next(f for f in findings if f.context_name == "api_key")
    assert api_key_finding.finding_type == "ASSIGNMENT"
    assert api_key_finding.raw_value == "sk-proj-superSecretTokenVal12345"
    assert api_key_finding.line_number == 3


def test_ast_scans_dict_literals():
    code = """
client_config = {
    "host": "https://api.gateway.internal",
    "auth_token": "bearer_super_secret_token_12345",
    "port": 443
}
"""
    findings = ASTCredentialScanner.scan_source(code)
    assert len(findings) == 1
    assert findings[0].context_name == "auth_token"
    assert findings[0].finding_type == "DICT_KEY"
    assert findings[0].raw_value == "bearer_super_secret_token_12345"


def test_ast_scans_function_kwargs_and_env_defaults():
    code = """
import os

client = AIClient(endpoint="https://ai.example.com", api_key="sk-custom-secret-key-xyz-12345")
secret = os.getenv("SECRET_KEY", "fallbackHardcodedSecretKey98765!")
"""
    findings = ASTCredentialScanner.scan_source(code)
    assert len(findings) == 2

    types = {f.finding_type for f in findings}
    assert "CALL_ARG" in types
    assert "ENV_DEFAULT" in types

    call_arg = next(f for f in findings if f.finding_type == "CALL_ARG")
    assert call_arg.context_name == "api_key"
    assert call_arg.raw_value == "sk-custom-secret-key-xyz-12345"

    env_def = next(f for f in findings if f.finding_type == "ENV_DEFAULT")
    assert env_def.raw_value == "fallbackHardcodedSecretKey98765!"


def test_ast_scanner_gracefully_handles_invalid_python():
    non_python = """
This is some plain markdown text with json:
{"api_key": "some_secret_token"}
"""
    # Non-python code should not crash; returns empty list
    findings = ASTCredentialScanner.scan_source(non_python)
    assert findings == []
