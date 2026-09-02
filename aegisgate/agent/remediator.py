"""Core autonomous self-healing AST rewriting engine for AegisGate."""

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Set

from aegisgate.config import AegisConfig, load_config
from aegisgate.core.ast_scanner import ASTCredentialScanner, ASTFinding
from aegisgate.core.classifier import CredentialClassifier, DetectionResult
from aegisgate.policy.integrity import SyntaxIntegrityChecker
from aegisgate.policy.redaction import IntegrityCorruptionError
from aegisgate.agent.planner import RemediationAction, RemediationPlan, RemediationPlanner


@dataclass
class RemediationResult:
    """Outcome of autonomous self-healing execution."""

    success: bool
    files_remediated: List[str]
    env_vars_extracted: Dict[str, str]
    gitignore_updated: bool
    diffs: Dict[str, str]
    error_message: Optional[str] = None


class AutonomousRemediator:
    """
    Self-healing remediation agent that extracts hardcoded secrets into .env,
    adds .env to .gitignore, and rewrites Python AST to dynamically load via os.getenv().
    """

    def __init__(self, config: Optional[AegisConfig] = None):
        self.config = config or load_config()
        self.planner = RemediationPlanner(self.config)
        self.classifier = CredentialClassifier(self.config)

    def plan_file(self, file_path: Path) -> Tuple[str, List[RemediationAction], Dict[str, str]]:
        """
        Analyzes a single Python file and produces planned actions and remediated source code.
        """
        source_code = file_path.read_text(encoding="utf-8", errors="replace")
        return self.plan_code(source_code, file_label=str(file_path))

    def plan_code(
        self, source_code: str, file_label: str = "source.py"
    ) -> Tuple[str, List[RemediationAction], Dict[str, str]]:
        """
        Rewrites Python source code to replace hardcoded secrets with os.getenv() lookups.
        Returns: (remediated_code, actions_list, env_entries)
        """
        ast_findings = ASTCredentialScanner.scan_source(
            source_code, entropy_threshold=self.config.entropy_threshold
        )
        text_findings = self.classifier.classify_text(source_code)

        # Merge findings to map secrets to variable/context names
        mapped_secrets: List[Tuple[str, str, str, int]] = []  # (token, context_name, rule_name, line_no)
        seen_tokens = set()

        # Prioritize AST context
        for af in ast_findings:
            if af.raw_value not in seen_tokens and not self.classifier.is_allowlisted(af.raw_value):
                mapped_secrets.append((af.raw_value, af.context_name, f"AST_{af.finding_type}", af.line_number))
                seen_tokens.add(af.raw_value)

        # Catch remaining regex/entropy findings
        for tf in text_findings:
            if tf.token not in seen_tokens and not self.classifier.is_allowlisted(tf.token):
                mapped_secrets.append((tf.token, tf.category, tf.rule_name, tf.line_number or 1))
                seen_tokens.add(tf.token)

        if not mapped_secrets:
            return source_code, [], {}

        env_entries: Dict[str, str] = {}
        existing_env_names: Set[str] = set()
        actions: List[RemediationAction] = []

        remediated = source_code

        # Replace each secret with os.getenv("VAR_NAME", "")
        for token, context_name, rule_name, line_no in mapped_secrets:
            env_var = self.planner.derive_env_var_name(context_name, rule_name, existing_env_names)
            env_entries[env_var] = token

            remediated, replacement = self._replace_token_with_getenv(remediated, token, env_var)

            actions.append(
                RemediationAction(
                    file_path=file_label,
                    variable_name=context_name,
                    env_var_name=env_var,
                    secret_value=token,
                    line_number=line_no,
                    original_snippet=token[:8] + "...",
                    remediated_snippet=replacement,
                    reason=f"Hardcoded {rule_name} extracted to os.getenv('{env_var}')",
                )
            )

        # Ensure 'import os' is present
        remediated = self._ensure_import_os(remediated)

        # Enforce Anti-Corruption Invariant on generated code
        is_valid, err = SyntaxIntegrityChecker.check_python(remediated)
        if not is_valid:
            raise IntegrityCorruptionError(
                f"Autonomous Remediation generated invalid Python AST: {err}"
            )

        return remediated, actions, env_entries

    def _replace_token_with_getenv(self, code: str, token: str, env_var: str) -> Tuple[str, str]:
        """
        Replaces token with os.getenv(env_var, '') while preserving surrounding string syntax.
        Handles:
        1. Exact quoted strings: "secret" -> os.getenv("VAR", "")
        2. os.getenv default: os.getenv("KEY", "secret") -> os.getenv("KEY", "")
        3. Embedded strings: "Bearer secret" -> "Bearer " + os.getenv("VAR", "")
        """
        # Case 1: Look for exact quotes
        for q in ('"', "'"):
            target = f"{q}{token}{q}"
            if target in code:
                replacement = f'os.getenv("{env_var}", "")'
                return code.replace(target, replacement, 1), replacement

        # Case 2: In os.getenv default argument
        pattern_default = re.compile(
            r'os\.(?:getenv|environ\.get)\(\s*(["\'])(.*?)\1\s*,\s*(["\'])'
            + re.escape(token)
            + r'.*?\3\s*\)'
        )
        m_def = pattern_default.search(code)
        if m_def:
            orig_key = m_def.group(2)
            replacement = f'os.getenv("{orig_key}", "")'
            return code[: m_def.start()] + replacement + code[m_def.end() :], replacement

        # Case 3: Embedded inside quotes (e.g. "Bearer ...")
        pattern_embedded = re.compile(
            r'(["\'])([^"\'\n]*?)' + re.escape(token) + r'([^"\'\n]*?)\1'
        )
        m_emb = pattern_embedded.search(code)
        if m_emb:
            q, prefix, suffix = m_emb.group(1), m_emb.group(2), m_emb.group(3)
            parts = []
            if prefix:
                parts.append(f"{q}{prefix}{q}")
            parts.append(f'os.getenv("{env_var}", "")')
            if suffix:
                parts.append(f"{q}{suffix}{q}")
            replacement = " + ".join(parts)
            return code[: m_emb.start()] + replacement + code[m_emb.end() :], replacement

        # Fallback: token replacement
        replacement = f'os.getenv("{env_var}", "")'
        return code.replace(token, replacement, 1), replacement

    def _ensure_import_os(self, code: str) -> str:
        """
        Injects 'import os' if not already imported in the module.
        Enforces Python Import Order Invariants:
        1. Preserves module docstrings at top of file.
        2. Places 'import os' strictly AFTER all 'from __future__ import ...' statements.
        """
        try:
            tree = ast.parse(code)
            has_os = False
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "os":
                            has_os = True
                            break
                elif isinstance(node, ast.ImportFrom):
                    if node.module == "os":
                        has_os = True
                        break

            if has_os:
                return code

            # Determine highest line number of any from __future__ import statements
            max_future_line = 0
            for stmt in tree.body:
                if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                    end_line = getattr(stmt, "end_lineno", stmt.lineno)
                    max_future_line = max(max_future_line, end_line)

            if max_future_line > 0:
                lines = code.splitlines(keepends=True)
                lines.insert(max_future_line, "\nimport os\n")
                return "".join(lines)
        except Exception:
            if "import os" in code:
                return code

        # Line-by-line fallback handling shebangs, docstrings, and __future__ imports
        lines = code.splitlines(keepends=True)
        insert_idx = 0

        # 1. Skip shebang
        if lines and lines[0].startswith("#!"):
            insert_idx = 1

        # 2. Skip module docstrings
        if len(lines) > insert_idx:
            first_line = lines[insert_idx].strip()
            if first_line.startswith('"""') or first_line.startswith("'''"):
                quote_type = first_line[:3]
                if first_line.count(quote_type) >= 2 and len(first_line) > 3:
                    insert_idx += 1
                else:
                    for idx in range(insert_idx + 1, len(lines)):
                        if quote_type in lines[idx]:
                            insert_idx = idx + 1
                            break

        # 3. Skip any from __future__ import statements
        while insert_idx < len(lines):
            line_str = lines[insert_idx].strip()
            if not line_str or line_str.startswith("#"):
                insert_idx += 1
            elif line_str.startswith("from __future__"):
                if "(" in line_str and ")" not in line_str:
                    while insert_idx < len(lines) and ")" not in lines[insert_idx]:
                        insert_idx += 1
                insert_idx += 1
            else:
                break

        lines.insert(insert_idx, "import os\n\n")
        return "".join(lines)

    def plan_workspace(self, target_dir: Path) -> RemediationPlan:
        """Constructs a full workspace remediation plan."""
        target_files = []
        all_actions = []
        all_env_entries = {}
        unified_diffs = {}

        for p in target_dir.rglob("*.py"):
            # Exclude virtual environments and hidden paths
            if any(part.startswith(".") for part in p.parts):
                continue
            if any(part in ("venv", ".venv", "site-packages") for part in p.parts):
                continue

            orig_code = p.read_text(encoding="utf-8", errors="replace")
            try:
                remediated_code, actions, env_entries = self.plan_code(orig_code, file_label=str(p))
                if actions:
                    target_files.append(str(p))
                    all_actions.extend(actions)
                    all_env_entries.update(env_entries)
                    diff = self.planner.generate_diff(str(p), orig_code, remediated_code)
                    unified_diffs[str(p)] = diff
            except Exception:
                pass

        needs_gitignore = self.planner.check_gitignore_status(target_dir)

        return RemediationPlan(
            target_files=target_files,
            actions=all_actions,
            env_entries=all_env_entries,
            gitignore_needs_update=needs_gitignore,
            unified_diffs=unified_diffs,
            total_secrets=len(all_actions),
        )

    def apply_plan(
        self,
        plan: RemediationPlan,
        repo_root: Path,
        env_file_name: str = ".env",
    ) -> RemediationResult:
        """Executes the remediation plan by modifying files, .env, and .gitignore."""
        if not plan.actions:
            return RemediationResult(
                success=True,
                files_remediated=[],
                env_vars_extracted={},
                gitignore_updated=False,
                diffs={},
            )

        files_remediated = []

        # 1. Update/Create .env file
        env_path = repo_root / env_file_name
        existing_env_keys = set()

        if env_path.exists():
            for line in env_path.read_text(encoding="utf-8").splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    k = line.split("=", 1)[0].strip()
                    existing_env_keys.add(k)

        new_env_lines = []
        if not env_path.exists():
            new_env_lines.append("# AegisGate Autonomous Environment Secret Store\n")

        for k, v in plan.env_entries.items():
            if k not in existing_env_keys:
                new_env_lines.append(f'{k}="{v}"\n')

        if new_env_lines:
            with open(env_path, "a", encoding="utf-8") as f:
                f.writelines(new_env_lines)

        # 2. Update .gitignore
        gitignore_updated = False
        gitignore_path = repo_root / ".gitignore"
        needs_gitignore = self.planner.check_gitignore_status(repo_root)

        if needs_gitignore:
            gi_block = "\n# AegisGate: Local environment secrets\n.env\n.env.local\n.env.*.local\n"
            with open(gitignore_path, "a", encoding="utf-8") as f:
                f.write(gi_block)
            gitignore_updated = True

        # 3. Rewrite Target Python Files
        for file_str in plan.target_files:
            file_path = Path(file_str)
            orig = file_path.read_text(encoding="utf-8", errors="replace")
            rem, _, _ = self.plan_code(orig, file_label=file_str)
            file_path.write_text(rem, encoding="utf-8")
            files_remediated.append(file_str)

        return RemediationResult(
            success=True,
            files_remediated=files_remediated,
            env_vars_extracted=plan.env_entries,
            gitignore_updated=gitignore_updated,
            diffs=plan.unified_diffs,
        )
