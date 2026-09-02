"""Demonstration payload containing benign Python functions alongside sensitive credential mockups."""

import os
import hashlib


# 1. Benign Code & Allowlisted Identifiers
def calculate_sha256(data: str) -> str:
    """Standard hash function generating deterministic hexadecimal output."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


# Allowlisted placeholder (should NOT be flagged)
SAFE_MOCK_KEY = "AIzaSy" + "_MOCK_TEST_KEY_REDACTED_FOR_SCANNER"
LOCALHOST_BINDING = "http://localhost:8080/api/v1"


# 2. Hardcoded Critical Credentials (SHOULD BE DETECTED & MASKED/BLOCKED)
OPENAI_API_KEY = "sk-proj-aB8dK29fL01mN34pQ67rS89tU12vW34xY56zA1"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_111122223333444455556666777788889999"

# Bearer Token in standard header format
AUTHORIZATION_HEADER = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

# High-Entropy Secret Key Assignment
DATABASE_CLIENT_SECRET = "u7&xK9!mQ2$vL8@zP4^wR7*tY1#bN5+q"


# 3. Sensitive Keyword Dict Literals & Client Initialization
def initialize_llm_client():
    config = {
        "service": "production-inference",
        "api_key": "sk-proj-customSecretTokenThatHasVeryHighEntropy998877",
        "timeout": 30,
    }
    return config


# 4. Fallback Default in os.getenv
def get_encryption_key():
    return os.getenv("APP_ENCRYPTION_KEY", "fallbackHardcodedSecretKey987654321!")
