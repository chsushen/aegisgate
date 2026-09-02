"""Remediation action planner and diff generator for AegisGate autonomous agent."""

import difflib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from aegisgate.config import AegisConfig, load_config
from aegisgate.core.ast_scanner import ASTCredentialScanner, ASTFinding
from aegisgate.core.classifier import CredentialClassifier, DetectionResult


@dataclass
class RemediationAction:
    """Represents a planned refactor for a single detected credential."""

    file_path: str
    variable_name: str
    env_var_name: str
    secret_value: str
    line_number: int
    original_snippet: str
    remediated_snippet: str
    reason: str


@dataclass
class RemediationPlan:
    """Complete remediation plan across files, .env entries, and .gitignore."""

    target_files: List[str]
    actions: List[RemediationAction]
    env_entries: Dict[str, str] = field(default_factory=dict)
    gitignore_needs_update: bool = False
    unified_diffs: Dict[str, str] = field(default_factory=dict)
    total_secrets: int = 0


class RemediationPlanner:
    """
    Analyzes codebases to construct an actionable, deterministic remediation plan
    for extracting hardcoded credentials to environment variables.
    """

    def __init__(self, config: Optional[AegisConfig] = None):
        self.config = config or load_config()
        self.classifier = CredentialClassifier(self.config)

    def derive_env_var_name(self, context_name: str, rule_name: str, existing_names: set[str]) -> str:
        """Derives a clean, canonical uppercase environment variable name."""
        base = ""
        norm_context = re.sub(r"[^a-zA-Z0-9_]", "", context_name).upper()

        # Check if context already forms a strong environment variable name
        if norm_context and norm_context not in ("SECRET", "KEY", "TOKEN", "VALUE", "PASSWORD", "AUTH"):
            base = norm_context
        elif rule_name == "OPENAI_API_KEY":
            base = "OPENAI_API_KEY"
        elif rule_name == "AWS_ACCESS_KEY":
            base = "AWS_ACCESS_KEY_ID"
        elif rule_name == "GITHUB_PAT":
            base = "GITHUB_TOKEN"
        elif rule_name == "GOOGLE_API_KEY":
            base = "GOOGLE_API_KEY"
        elif rule_name == "SLACK_TOKEN":
            base = "SLACK_BOT_TOKEN"
        elif rule_name == "JWT_TOKEN" or rule_name == "BEARER_AUTH":
            base = "AUTH_BEARER_TOKEN"
        else:
            base = f"APP_{norm_context or 'SECRET_KEY'}"

        candidate = base
        counter = 2
        while candidate in existing_names:
            candidate = f"{base}_{counter}"
            counter += 1

        existing_names.add(candidate)
        return candidate

    def check_gitignore_status(self, repo_dir: Path) -> bool:
        """Determines whether .gitignore needs to be updated with .env entry."""
        gitignore_path = repo_dir / ".gitignore"
        if not gitignore_path.exists():
            return True

        content = gitignore_path.read_text(encoding="utf-8", errors="replace")
        lines = [line.strip() for line in content.splitlines()]
        # Check if .env or *.env is already ignored
        return not any(entry in (".env", "*.env", ".env*", ".env.local") for entry in lines)

    def generate_diff(self, file_path: str, original: str, remediated: str) -> str:
        """Generates a standard unified diff between original and remediated code."""
        orig_lines = original.splitlines(keepends=True)
        rem_lines = remediated.splitlines(keepends=True)
        diff = difflib.unified_diff(
            orig_lines,
            rem_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
        return "".join(diff)
