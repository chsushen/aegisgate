"""Configuration parser and schema for AegisGate."""

from pathlib import Path
from typing import Any, List, Optional
import yaml
from pydantic import BaseModel, Field


class CustomRule(BaseModel):
    name: str
    pattern: str
    mask: str = "[REDACTED_CUSTOM_SECRET]"
    severity: str = "HIGH"


class AegisConfig(BaseModel):
    """Configuration model for AegisGate AST & Entropy Proxy/Firewall."""

    entropy_threshold: float = Field(
        default=4.2,
        ge=2.0,
        le=8.0,
        description="Minimum Shannon entropy (bits/char) to flag candidate secrets.",
    )
    min_token_length: int = Field(
        default=16,
        ge=8,
        le=128,
        description="Minimum string length required for Shannon entropy evaluation.",
    )
    mode: str = Field(
        default="mask",
        description="Security action: 'mask' (deterministic redaction) or 'block' (reject request/commit).",
    )
    allowlist_patterns: List[str] = Field(
        default_factory=lambda: [
            r"^AIzaSy_MOCK_.*$",
            r"^sk-mock-.*$",
            r"^placeholder.*$",
            r"^example.*$",
            r"^localhost.*$",
            r"^0\.0\.0\.0$",
            r"^127\.0\.0\.1$",
            r"^\[REDACTED_.*\]$",
            r"^MOCK_TEST_KEY.*$",
            r"^FAKE_API_KEY.*$",
        ],
        description="Regex patterns for tokens that should never be flagged.",
    )
    allowlist_paths: List[str] = Field(
        default_factory=lambda: [
            "tests/*",
            "test_*",
            "*.lock",
            "package-lock.json",
        ],
        description="File path glob patterns exempt from strict pre-commit blocking.",
    )
    custom_rules: List[CustomRule] = Field(
        default_factory=list,
        description="User-defined regex scanning rules.",
    )
    enforce_integrity: bool = Field(
        default=True,
        description="Strictly ensure syntax integrity (JSON/Python AST) post-redaction.",
    )
    proxy_upstream_url: str = Field(
        default="https://api.openai.com",
        description="Target upstream base URL for OpenAI-compatible completions.",
    )
    proxy_host: str = Field(
        default="127.0.0.1",
        description="Host interface for AegisGate proxy server.",
    )
    proxy_port: int = Field(
        default=8080,
        description="Port for AegisGate proxy server.",
    )


# Backward compatibility alias
SentinelConfig = AegisConfig


def load_config(config_path: Optional[str | Path] = None) -> AegisConfig:
    """
    Loads AegisConfig from a YAML file if present, falling back to default values.
    Searches config_path, .aegisgate.yml, .aegisgate.yaml, .sentinelgate.yml.
    """
    candidates = []
    if config_path:
        candidates.append(Path(config_path))
    candidates.extend([
        Path(".aegisgate.yml"),
        Path(".aegisgate.yaml"),
        Path(".sentinelgate.yml"),
        Path(".sentinelgate.yaml"),
        Path.home() / ".aegisgate.yml",
    ])

    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            try:
                with open(candidate, "r", encoding="utf-8") as f:
                    raw_data = yaml.safe_load(f) or {}
                return AegisConfig(**raw_data)
            except Exception as e:
                # Fall back to default config if file is malformed
                print(f"[AegisGate Warning] Failed to parse config from {candidate}: {e}. Using defaults.")
                return AegisConfig()

    return AegisConfig()
