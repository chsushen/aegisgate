"""Structural syntax integrity validators for JSON and Python source code."""

import ast
import json
from typing import Optional, Tuple


class SyntaxIntegrityChecker:
    """
    Validates structural syntax integrity post-redaction to prevent data corruption.
    Enforces the Anti-Corruption Invariant: If a redaction breaks JSON parsing or
    Python AST syntax, the payload must be immediately BLOCKED rather than corrupted.
    """

    @staticmethod
    def check_json(content: str) -> Tuple[bool, Optional[str]]:
        """Validates that the content is structurally valid JSON."""
        try:
            json.loads(content)
            return True, None
        except Exception as e:
            return False, f"JSON Syntax Error: {str(e)}"

    @staticmethod
    def check_python(content: str) -> Tuple[bool, Optional[str]]:
        """Validates that the content is structurally valid Python code."""
        try:
            compile(content, "<string>", "exec")
            return True, None
        except SyntaxError as e:
            return False, f"Python AST Syntax Error at line {e.lineno}, col {e.offset}: {e.msg}"
        except Exception as e:
            return False, f"Python Parsing Exception: {str(e)}"

    @classmethod
    def verify_integrity(cls, content: str, format_type: str = "auto") -> Tuple[bool, Optional[str]]:
        """
        Validates content against appropriate syntax parser based on declared or detected format.
        format_type: 'json', 'python', or 'auto'.
        """
        fmt = format_type.lower()
        stripped = content.strip()

        if fmt == "json":
            return cls.check_json(content)

        if fmt in ("python", "py"):
            return cls.check_python(content)

        if fmt == "auto":
            # Heuristic detection for JSON
            if (stripped.startswith("{") and stripped.endswith("}")) or (
                stripped.startswith("[") and stripped.endswith("]")
            ):
                return cls.check_json(content)

            # Heuristic detection for Python
            # If text contains pythonic constructs like def, import, class
            if any(
                stripped.startswith(prefix)
                for prefix in ("import ", "from ", "def ", "class ", "#!/")
            ) or ("def " in stripped and ":" in stripped):
                is_valid, err = cls.check_python(content)
                # Only enforce if it was intended to be python
                if not is_valid:
                    return False, err

        return True, None
