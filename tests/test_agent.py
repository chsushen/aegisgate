"""Unit tests for AegisGate Autonomous Self-Healing Agent Layer."""

import ast
from pathlib import Path
import pytest

from aegisgate.agent import (
    AutonomousRemediator,
    RemediationPlanner,
    RemediationPlan,
    RemediationAction,
)
from aegisgate.config import AegisConfig
from aegisgate.policy.integrity import SyntaxIntegrityChecker


def test_plan_code_extracts_secrets_and_injects_import_os():
    remediator = AutonomousRemediator()
    code = """
def connect_service():
    api_key = "sk-proj-1234567890abcdef1234567890abcdef"
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    return {"key": api_key, "aws": aws_key}
"""
    rem_code, actions, env_entries = remediator.plan_code(code)

    assert len(actions) == 2
    assert "import os" in rem_code
    assert 'os.getenv("OPENAI_API_KEY", "")' in rem_code or 'os.getenv("API_KEY", "")' in rem_code
    assert 'os.getenv("AWS_ACCESS_KEY_ID", "")' in rem_code or 'os.getenv("AWS_KEY", "")' in rem_code
    assert "sk-proj-" not in rem_code
    assert "AKIAIOSFODNN7EXAMPLE" not in rem_code

    # Verify syntax integrity invariant
    is_valid, err = SyntaxIntegrityChecker.check_python(rem_code)
    assert is_valid is True, f"Syntax corrupted: {err}"

    # Verify extracted env map
    assert any("sk-proj-" in val for val in env_entries.values())
    assert any("AKIAIOSFODNN7EXAMPLE" in val for val in env_entries.values())


def test_ensure_import_os_preserves_module_docstring():
    remediator = AutonomousRemediator()
    code = '''"""
This is a module docstring that must remain at the top.
"""

def compute():
    token = "ghp_111122223333444455556666777788889999"
    return token
'''
    rem_code, actions, env_entries = remediator.plan_code(code)
    assert len(actions) == 1

    # Verify module docstring is preserved at top
    parsed = ast.parse(rem_code)
    assert ast.get_docstring(parsed) == "This is a module docstring that must remain at the top."
    assert "import os" in rem_code


def test_planner_derives_unique_environment_names():
    planner = RemediationPlanner()
    existing = set()

    name1 = planner.derive_env_var_name("api_key", "OPENAI_API_KEY", existing)
    name2 = planner.derive_env_var_name("api_key", "OPENAI_API_KEY", existing)
    name3 = planner.derive_env_var_name("api_key", "OPENAI_API_KEY", existing)

    assert name1 == "API_KEY"
    assert name2 == "API_KEY_2"
    assert name3 == "API_KEY_3"


def test_autonomous_remediation_e2e_on_disk(tmp_path):
    # Setup temporary git repo workspace
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    app_file = src_dir / "app.py"
    app_file.write_text(
        '''def init_clients():
    openai_key = "sk-proj-1234567890abcdef1234567890abcdef"
    github_pat = "ghp_111122223333444455556666777788889999"
    return True
''',
        encoding="utf-8",
    )

    remediator = AutonomousRemediator()
    plan = remediator.plan_workspace(tmp_path)

    assert plan.total_secrets == 2
    assert len(plan.target_files) == 1
    assert plan.gitignore_needs_update is True

    # Apply autonomous remediation
    result = remediator.apply_plan(plan, repo_root=tmp_path)
    assert result.success is True
    assert len(result.files_remediated) == 1
    assert result.gitignore_updated is True

    # Verify .env was generated with extracted secrets
    env_file = tmp_path / ".env"
    assert env_file.exists()
    env_content = env_file.read_text(encoding="utf-8")
    assert "sk-proj-" in env_content
    assert "ghp_" in env_content

    # Verify .gitignore was created and contains .env
    gi_file = tmp_path / ".gitignore"
    assert gi_file.exists()
    assert ".env" in gi_file.read_text(encoding="utf-8")

    # Verify source file was rewritten with os.getenv()
    updated_app = app_file.read_text(encoding="utf-8")
    assert "import os" in updated_app
    assert "os.getenv" in updated_app
    assert "sk-proj-" not in updated_app
    assert "ghp_" not in updated_app

    # Verify AST parse passes
    is_valid, err = SyntaxIntegrityChecker.check_python(updated_app)
    assert is_valid is True, f"Remediated file syntax error: {err}"


def test_ensure_import_os_preserves_future_imports_order():
    remediator = AutonomousRemediator()
    code = '''"""Module docstring."""
from __future__ import annotations

def run_task() -> str:
    api_key: str = "sk-proj-1234567890abcdef1234567890abcdef"
    return api_key
'''
    rem_code, actions, env_entries = remediator.plan_code(code)

    assert len(actions) == 1
    # Check that from __future__ comes before import os
    future_pos = rem_code.find("from __future__ import annotations")
    os_pos = rem_code.find("import os")
    doc_pos = rem_code.find('"""Module docstring."""')

    assert doc_pos != -1
    assert future_pos != -1
    assert os_pos != -1
    assert doc_pos < future_pos < os_pos, f"Import order violated: {rem_code}"

    # Verify that compile() succeeds without raising SyntaxError
    is_valid, err = SyntaxIntegrityChecker.check_python(rem_code)
    assert is_valid is True, f"Syntax integrity violated: {err}"
