"""Compiler-level Python Abstract Syntax Tree (AST) credential scanner."""

import ast
import re
from dataclasses import dataclass
from typing import List, Optional, Set
from aegisgate.core.entropy import ShannonEntropyCalculator


@dataclass
class ASTFinding:
    """Represents a potential credential detected by AST static analysis."""

    line_number: int
    col_offset: int
    end_col_offset: Optional[int]
    context_name: str
    raw_value: str
    finding_type: str  # "ASSIGNMENT", "DICT_KEY", "CALL_ARG", "ENV_DEFAULT", "STRING_CONSTANT"
    snippet: str


class ASTCredentialScanner(ast.NodeVisitor):
    """
    Traverses Python Abstract Syntax Trees to detect hardcoded secrets,
    API keys, and credentials embedded in variable bindings, dictionary literals,
    function arguments, and environment variable defaults.
    """

    CREDENTIAL_KEYWORDS: Set[str] = {
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "authtoken",
        "secret_key",
        "secret",
        "private_key",
        "privatekey",
        "client_secret",
        "clientsecret",
        "password",
        "passwd",
        "pwd",
        "bearer",
        "bearer_token",
        "aws_secret_access_key",
        "aws_access_key_id",
        "github_token",
        "openai_api_key",
        "gemini_api_key",
        "encryption_key",
    }

    def __init__(self, source_code: str, entropy_threshold: float = 4.0):
        self.source_code = source_code
        self.lines = source_code.splitlines()
        self.entropy_threshold = entropy_threshold
        self.findings: List[ASTFinding] = []

    def _get_line_snippet(self, line_no: int) -> str:
        if 1 <= line_no <= len(self.lines):
            return self.lines[line_no - 1].strip()
        return ""

    def _is_suspicious_context(self, name: str) -> bool:
        norm = re.sub(r"[^a-zA-Z0-9]", "", name).lower()
        return any(kw in norm for kw in self.CREDENTIAL_KEYWORDS)

    def visit_Assign(self, node: ast.Assign):
        """Scans standard variable assignments (e.g., api_key = 'sk-...')."""
        target_names = []
        for target in node.targets:
            if isinstance(target, ast.Name):
                target_names.append(target.id)
            elif isinstance(target, ast.Attribute):
                target_names.append(target.attr)

        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val_str = node.value.value
            for name in target_names:
                if self._is_suspicious_context(name):
                    # Flag suspicious variable names assigning non-trivial strings
                    if len(val_str) >= 8:
                        self.findings.append(
                            ASTFinding(
                                line_number=node.lineno,
                                col_offset=node.col_offset,
                                end_col_offset=getattr(node, "end_col_offset", None),
                                context_name=name,
                                raw_value=val_str,
                                finding_type="ASSIGNMENT",
                                snippet=self._get_line_snippet(node.lineno),
                            )
                        )
                        break

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        """Scans typed variable assignments (e.g., api_key: str = 'sk-...')."""
        target_name = ""
        if isinstance(node.target, ast.Name):
            target_name = node.target.id
        elif isinstance(node.target, ast.Attribute):
            target_name = node.target.attr

        if (
            target_name
            and self._is_suspicious_context(target_name)
            and node.value
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            val_str = node.value.value
            if len(val_str) >= 8:
                self.findings.append(
                    ASTFinding(
                        line_number=node.lineno,
                        col_offset=node.col_offset,
                        end_col_offset=getattr(node, "end_col_offset", None),
                        context_name=target_name,
                        raw_value=val_str,
                        finding_type="ASSIGNMENT",
                        snippet=self._get_line_snippet(node.lineno),
                    )
                )

        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict):
        """Scans dictionary literals (e.g., {'api_key': 'sk-...', 'token': '...'})."""
        for key_node, val_node in zip(node.keys, node.values):
            if (
                key_node
                and isinstance(key_node, ast.Constant)
                and isinstance(key_node.value, str)
            ):
                key_str = key_node.value
                if (
                    self._is_suspicious_context(key_str)
                    and isinstance(val_node, ast.Constant)
                    and isinstance(val_node.value, str)
                ):
                    val_str = val_node.value
                    if len(val_str) >= 8:
                        self.findings.append(
                            ASTFinding(
                                line_number=val_node.lineno,
                                col_offset=val_node.col_offset,
                                end_col_offset=getattr(val_node, "end_col_offset", None),
                                context_name=key_str,
                                raw_value=val_str,
                                finding_type="DICT_KEY",
                                snippet=self._get_line_snippet(val_node.lineno),
                            )
                        )

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        """
        Scans function calls for sensitive keyword arguments
        (e.g., Client(api_key='...')) and os.getenv('KEY', 'default_secret').
        """
        # Check os.getenv('API_KEY', 'default_secret')
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        if func_name in ("getenv", "get") and len(node.args) >= 2:
            default_val = node.args[1]
            if isinstance(default_val, ast.Constant) and isinstance(default_val.value, str):
                first_arg = node.args[0]
                first_arg_val = first_arg.value if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str) else "ENV_KEY"
                if self._is_suspicious_context(first_arg_val) and len(default_val.value) >= 8:
                    self.findings.append(
                        ASTFinding(
                            line_number=default_val.lineno,
                            col_offset=default_val.col_offset,
                            end_col_offset=getattr(default_val, "end_col_offset", None),
                            context_name=f"{first_arg_val}_default",
                            raw_value=default_val.value,
                            finding_type="ENV_DEFAULT",
                            snippet=self._get_line_snippet(default_val.lineno),
                        )
                    )

        # Check kwargs like api_key='...'
        for kw in node.keywords:
            if kw.arg and self._is_suspicious_context(kw.arg):
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    val_str = kw.value.value
                    if len(val_str) >= 8:
                        self.findings.append(
                            ASTFinding(
                                line_number=kw.value.lineno,
                                col_offset=kw.value.col_offset,
                                end_col_offset=getattr(kw.value, "end_col_offset", None),
                                context_name=kw.arg,
                                raw_value=val_str,
                                finding_type="CALL_ARG",
                                snippet=self._get_line_snippet(kw.value.lineno),
                            )
                        )

        self.generic_visit(node)

    @classmethod
    def scan_source(cls, source_code: str, entropy_threshold: float = 4.0) -> List[ASTFinding]:
        """Parses Python source code and visits all AST nodes."""
        try:
            tree = ast.parse(source_code)
        except SyntaxError:
            # If the source code cannot be parsed as valid Python (e.g. non-python file or broken syntax),
            # return empty findings and let text/entropy classifier handle it
            return []

        scanner = cls(source_code, entropy_threshold=entropy_threshold)
        scanner.visit(tree)
        return scanner.findings
