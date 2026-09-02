"""Unit and integration tests for Git pre-commit firewall."""

import os
from pathlib import Path
import pytest
from aegisgate.config import AegisConfig, SentinelConfig
from aegisgate.intercept.precommit import PrecommitFirewall


def test_inspect_clean_diff():
    firewall = PrecommitFirewall()
    clean_diff = """diff --git a/src/math.py b/src/math.py
new file mode 100644
index 0000000..e69de29
--- /dev/null
+++ b/src/math.py
@@ -0,0 +1,5 @@
+def add(a: int, b: int) -> int:
+    \"\"\"Adds two numbers.\"\"\"
+    return a + b
+
+print("Testing math library")
"""
    report = firewall.inspect_diff_content(clean_diff)
    assert report.clean is True
    assert len(report.findings) == 0
    assert report.files_scanned == 1


def test_inspect_diff_with_hardcoded_secrets():
    firewall = PrecommitFirewall()
    leaky_diff = """diff --git a/app/config.py b/app/config.py
--- a/app/config.py
+++ b/app/config.py
@@ -10,2 +10,4 @@
 def setup():
+    AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
+    GITHUB_TOKEN = "ghp_111122223333444455556666777788889999"
     return True
"""
    report = firewall.inspect_diff_content(leaky_diff)
    assert report.clean is False
    assert len(report.findings) == 2

    rules = {f.rule_name for f in report.findings}
    assert "AWS_ACCESS_KEY" in rules
    assert "GITHUB_PAT" in rules

    # Check file path and line numbers
    assert report.findings[0].file_path == "app/config.py"
    assert report.findings[0].line_number == 10
    assert report.findings[1].line_number == 11


def test_allowlist_path_exemption():
    config = AegisConfig(allowlist_paths=["tests/*", "*.lock"])
    firewall = PrecommitFirewall(config=config)

    test_file_diff = """diff --git a/tests/test_mock.py b/tests/test_mock.py
--- a/tests/test_mock.py
+++ b/tests/test_mock.py
@@ -5,1 +5,2 @@
+MOCK_TOKEN = "ghp_111122223333444455556666777788889999"
"""
    report = firewall.inspect_diff_content(test_file_diff)
    # Excluded because file path matches 'tests/*'
    assert report.clean is True
    assert len(report.findings) == 0


def test_hook_installation_in_temp_repo(tmp_path):
    git_dir = tmp_path / ".git" / "hooks"
    git_dir.mkdir(parents=True)

    success = PrecommitFirewall.install_hook(repo_dir=str(tmp_path))
    assert success is True

    hook_path = git_dir / "pre-commit"
    assert hook_path.exists()
    assert os.access(hook_path, os.X_OK)  # Must be executable

    content = hook_path.read_text()
    assert "aegisgate check-diff" in content
