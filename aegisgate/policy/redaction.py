"""Deterministic one-way secret redaction engine with anti-corruption guarantees."""

import json
from dataclasses import dataclass
from typing import List, Optional, Tuple, Any
from aegisgate.config import AegisConfig, SentinelConfig
from aegisgate.core.classifier import CredentialClassifier, DetectionResult
from aegisgate.policy.integrity import SyntaxIntegrityChecker


class IntegrityCorruptionError(Exception):
    """Raised when deterministic redaction produces malformed syntax (JSON or Python AST)."""
    pass


@dataclass
class RedactionResult:
    """Outcome of redaction operation on payload or source code."""

    original_text: str
    redacted_text: str
    secrets_redacted: int
    findings: List[DetectionResult]
    integrity_passed: bool
    integrity_error: Optional[str] = None


class RedactionEngine:
    """
    Executes deterministic, one-way redaction of detected credentials.
    Enforces the Structural Integrity Invariant: If redaction corrupts
    JSON or Python syntax, an IntegrityCorruptionError is raised.
    """

    def __init__(self, config: Optional[SentinelConfig] = None):
        self.config = config or SentinelConfig()
        self.classifier = CredentialClassifier(self.config)

    def _get_mask(self, finding: DetectionResult) -> str:
        """Returns standard deterministic mask representation."""
        cat = finding.category.upper()
        return f"[REDACTED_{cat}]"

    def redact_text(
        self,
        text: str,
        format_type: str = "auto",
    ) -> RedactionResult:
        """
        Redacts all classified credentials from plain text, JSON, or Python code.
        Performs replacements from tail to head to maintain character offset stability.
        """
        if not text:
            return RedactionResult(
                original_text="",
                redacted_text="",
                secrets_redacted=0,
                findings=[],
                integrity_passed=True,
            )

        # Detect and classify
        if format_type.lower() in ("python", "py"):
            findings = self.classifier.classify_python(text)
        else:
            findings = self.classifier.classify_text(text)

        if not findings:
            return RedactionResult(
                original_text=text,
                redacted_text=text,
                secrets_redacted=0,
                findings=[],
                integrity_passed=True,
            )

        # If format is JSON, attempt structured traversal to ensure valid JSON escaping
        is_json, _ = SyntaxIntegrityChecker.check_json(text)
        if is_json:
            redacted_text = self._redact_json_payload(text, findings)
        else:
            redacted_text = self._redact_substrings(text, findings)

        # Invariant 2: Verify structural integrity post-redaction
        integrity_passed = True
        integrity_error = None

        if self.config.enforce_integrity:
            integrity_passed, integrity_error = SyntaxIntegrityChecker.verify_integrity(
                redacted_text, format_type=format_type
            )
            if not integrity_passed:
                raise IntegrityCorruptionError(
                    f"Anti-Corruption Triggered: Redaction corrupted payload syntax. {integrity_error}"
                )

        return RedactionResult(
            original_text=text,
            redacted_text=redacted_text,
            secrets_redacted=len(findings),
            findings=findings,
            integrity_passed=integrity_passed,
            integrity_error=integrity_error,
        )

    def _resolve_non_overlapping_findings(self, findings: List[DetectionResult]) -> List[DetectionResult]:
        """Ensures no two findings have overlapping replacement spans."""
        if not findings:
            return []
        # Sort by start_index ascending, then by length descending
        sorted_f = sorted(findings, key=lambda f: (f.start_index, -(f.end_index - f.start_index)))
        resolved: List[DetectionResult] = []
        last_end = -1
        for f in sorted_f:
            if f.start_index >= last_end:
                resolved.append(f)
                last_end = f.end_index
        return resolved

    def _redact_substrings(self, text: str, findings: List[DetectionResult]) -> str:
        """Replaces detected spans in reverse order so prior string indices remain valid."""
        clean_findings = self._resolve_non_overlapping_findings(findings)
        sorted_findings = sorted(clean_findings, key=lambda f: f.start_index, reverse=True)
        buf = list(text)

        for f in sorted_findings:
            start = f.start_index
            end = f.end_index
            mask = self._get_mask(f)
            buf[start:end] = list(mask)

        return "".join(buf)

    def _redact_json_payload(self, json_str: str, findings: List[DetectionResult]) -> str:
        """
        Applies redaction to JSON while strictly guaranteeing valid JSON escaping.
        Traverses parsed JSON data structure and masks detected secret tokens.
        """
        try:
            data = json.loads(json_str)
            token_map = {f.token: self._get_mask(f) for f in findings}

            def _recursive_mask(obj: Any) -> Any:
                if isinstance(obj, str):
                    val = obj
                    for tok, msk in token_map.items():
                        if tok in val:
                            val = val.replace(tok, msk)
                    return val
                elif isinstance(obj, dict):
                    return {k: _recursive_mask(v) for k, v in obj.items()}
                elif isinstance(obj, list):
                    return [_recursive_mask(item) for item in obj]
                return obj

            masked_data = _recursive_mask(data)
            return json.dumps(masked_data, indent=2)
        except Exception:
            # Fall back to text replacement if json parse fails
            return self._redact_substrings(json_str, findings)
