"""AegisGate (v0.1.0): Local-first, zero-leak AST and Shannon entropy security proxy & Git pre-commit firewall."""

__version__ = "0.1.0"

from aegisgate.config import AegisConfig, load_config
from aegisgate.core.entropy import ShannonEntropyCalculator
from aegisgate.core.ast_scanner import ASTCredentialScanner
from aegisgate.core.classifier import CredentialClassifier, DetectionResult
from aegisgate.policy.integrity import SyntaxIntegrityChecker
from aegisgate.policy.redaction import RedactionEngine, IntegrityCorruptionError

# Backward compatibility alias
SentinelConfig = AegisConfig

__all__ = [
    "__version__",
    "AegisConfig",
    "SentinelConfig",
    "load_config",
    "ShannonEntropyCalculator",
    "ASTCredentialScanner",
    "CredentialClassifier",
    "DetectionResult",
    "SyntaxIntegrityChecker",
    "RedactionEngine",
    "IntegrityCorruptionError",
]
