"""Multi-stage credential classifier and allowlist matcher."""

import re
from dataclasses import dataclass, field
from typing import List, Optional, Pattern
from aegisgate.config import AegisConfig, SentinelConfig
from aegisgate.core.entropy import ShannonEntropyCalculator
from aegisgate.core.ast_scanner import ASTCredentialScanner


@dataclass
class DetectionResult:
    """Represents a classified credential or secret detected in payload/source."""

    token: str
    rule_name: str
    category: str
    confidence: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    start_index: int
    end_index: int
    line_number: Optional[int] = None
    entropy: float = 0.0
    context: str = ""


class CredentialClassifier:
    """
    Multi-stage credential detection engine combining high-precision regex signatures,
    Shannon entropy analysis, compiler AST context, and allowlist validation.
    """

    KNOWN_SIGNATURES: List[dict] = [
        {
            "name": "AWS_ACCESS_KEY",
            "category": "AWS_KEY",
            "pattern": re.compile(r"\b(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b"),
            "confidence": "CRITICAL",
        },
        {
            "name": "GITHUB_PAT",
            "category": "TOKEN",
            "pattern": re.compile(
                r"\b(?:ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|ghr_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"
            ),
            "confidence": "CRITICAL",
        },
        {
            "name": "OPENAI_API_KEY",
            "category": "API_KEY",
            "pattern": re.compile(r"\bsk-(?:proj-|admin-)?[A-Za-z0-9-_]{32,}\b"),
            "confidence": "CRITICAL",
        },
        {
            "name": "ANTHROPIC_API_KEY",
            "category": "API_KEY",
            "pattern": re.compile(r"\bsk-ant-[A-Za-z0-9-_]{32,}\b"),
            "confidence": "CRITICAL",
        },
        {
            "name": "GOOGLE_API_KEY",
            "category": "API_KEY",
            "pattern": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
            "confidence": "CRITICAL",
        },
        {
            "name": "SLACK_TOKEN",
            "category": "TOKEN",
            "pattern": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
            "confidence": "CRITICAL",
        },
        {
            "name": "JWT_TOKEN",
            "category": "TOKEN",
            "pattern": re.compile(
                r"\beyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+\b"
            ),
            "confidence": "CRITICAL",
        },
        {
            "name": "PRIVATE_KEY",
            "category": "PRIVATE_KEY",
            "pattern": re.compile(
                r"-----BEGIN (?:RSA |OPENSSH |DSA |EC |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |OPENSSH |DSA |EC |PGP |ENCRYPTED )?PRIVATE KEY-----"
            ),
            "confidence": "CRITICAL",
        },
        {
            "name": "BEARER_AUTH",
            "category": "BEARER_TOKEN",
            "pattern": re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/]{16,}=*)\b"),
            "confidence": "HIGH",
        },
    ]

    UUID_REGEX = re.compile(
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
    )

    def __init__(self, config: Optional[SentinelConfig] = None):
        self.config = config or SentinelConfig()
        self.compiled_allowlist: List[Pattern] = [
            re.compile(p) for p in self.config.allowlist_patterns
        ]

    def is_allowlisted(self, token: str) -> bool:
        """Evaluates whether a candidate token matches any allowlist filter."""
        token_clean = token.strip().strip("'\"`")
        if self.UUID_REGEX.fullmatch(token_clean):
            return True

        for pattern in self.compiled_allowlist:
            if pattern.search(token_clean):
                return True
        return False

    def classify_text(self, text: str) -> List[DetectionResult]:
        """
        Scans generic text or JSON payloads through regex signatures and sliding Shannon entropy.
        """
        results: List[DetectionResult] = []
        spans_covered: Set[int] = set()

        # Stage 1: Known High-Precision Signatures
        for sig in self.KNOWN_SIGNATURES:
            for match in sig["pattern"].finditer(text):
                # If regex has a capture group (e.g. Bearer token), extract that
                token = match.group(1) if match.groups() else match.group(0)
                start = match.start(1) if match.groups() else match.start()
                end = match.end(1) if match.groups() else match.end()

                if self.is_allowlisted(token):
                    continue

                ent = ShannonEntropyCalculator.calculate_entropy(token)
                results.append(
                    DetectionResult(
                        token=token,
                        rule_name=sig["name"],
                        category=sig["category"],
                        confidence=sig["confidence"],
                        start_index=start,
                        end_index=end,
                        entropy=round(ent, 3),
                        context=text[max(0, start - 20) : min(len(text), end + 20)],
                    )
                )
                for pos in range(start, end):
                    spans_covered.add(pos)

        # Stage 2: Custom User Rules
        for rule in self.config.custom_rules:
            try:
                custom_pat = re.compile(rule.pattern)
                for match in custom_pat.finditer(text):
                    token = match.group(0)
                    start, end = match.start(), match.end()
                    if start in spans_covered or self.is_allowlisted(token):
                        continue

                    ent = ShannonEntropyCalculator.calculate_entropy(token)
                    results.append(
                        DetectionResult(
                            token=token,
                            rule_name=rule.name,
                            category="CUSTOM_SECRET",
                            confidence=rule.severity,
                            start_index=start,
                            end_index=end,
                            entropy=round(ent, 3),
                            context=text[max(0, start - 20) : min(len(text), end + 20)],
                        )
                    )
                    for pos in range(start, end):
                        spans_covered.add(pos)
            except Exception:
                pass

        # Stage 3: Sliding Shannon Entropy Window for Unstructured High-Entropy Secrets
        # Delimited by whitespace, quotes, parentheses, brackets, or commas
        tokens = re.finditer(r'[^\s"\'`(){}\[\],;<>]{16,}', text)
        for t_match in tokens:
            t_raw = t_match.group(0)
            t_str = t_raw.rstrip(".,;:!?)")
            t_start = t_match.start()
            t_end = t_start + len(t_str)

            if len(t_str) < self.config.min_token_length:
                continue

            # Skip if already identified in Stage 1 or 2
            if any(pos in spans_covered for pos in range(t_start, t_end)):
                continue

            if self.is_allowlisted(t_str):
                continue

            if ShannonEntropyCalculator.is_high_entropy(
                t_str,
                threshold=self.config.entropy_threshold,
                min_length=self.config.min_token_length,
            ):
                ent = ShannonEntropyCalculator.calculate_entropy(t_str)
                results.append(
                    DetectionResult(
                        token=t_str,
                        rule_name="HIGH_SHANNON_ENTROPY",
                        category="HIGH_ENTROPY_SECRET",
                        confidence="MEDIUM",
                        start_index=t_start,
                        end_index=t_end,
                        entropy=round(ent, 3),
                        context=text[max(0, t_start - 20) : min(len(text), t_end + 20)],
                    )
                )
                for pos in range(t_start, t_end):
                    spans_covered.add(pos)

        # Sort results in ascending order of start_index
        results.sort(key=lambda r: r.start_index)
        return results

    def classify_python(self, code: str) -> List[DetectionResult]:
        """
        Scans Python source code using AST static analysis first, then complements
        with text-level regex and entropy analysis.
        """
        ast_findings = ASTCredentialScanner.scan_source(
            code, entropy_threshold=self.config.entropy_threshold
        )
        results = self.classify_text(code)

        # Enhance or add AST-specific findings
        covered_tokens = {r.token for r in results}

        for finding in ast_findings:
            if finding.raw_value in covered_tokens or self.is_allowlisted(finding.raw_value):
                continue

            ent = ShannonEntropyCalculator.calculate_entropy(finding.raw_value)
            # Find offset in source code
            token = finding.raw_value
            start = code.find(token)
            end = start + len(token) if start != -1 else len(code)

            conf = "HIGH" if ent >= 3.5 else "LOW"
            if ent >= self.config.entropy_threshold:
                conf = "CRITICAL"

            results.append(
                DetectionResult(
                    token=token,
                    rule_name=f"AST_{finding.finding_type}",
                    category="API_KEY" if "key" in finding.context_name.lower() else "SECRET",
                    confidence=conf,
                    start_index=max(0, start),
                    end_index=max(0, end),
                    line_number=finding.line_number,
                    entropy=round(ent, 3),
                    context=finding.snippet,
                )
            )

        results.sort(key=lambda r: r.start_index)
        return results
