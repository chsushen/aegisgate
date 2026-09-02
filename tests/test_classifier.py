"""Unit tests for multi-stage credential classifier and allowlist matcher."""

import pytest
from aegisgate.config import AegisConfig, SentinelConfig
from aegisgate.core.classifier import CredentialClassifier


@pytest.fixture
def classifier():
    config = SentinelConfig(entropy_threshold=4.2)
    return CredentialClassifier(config)


def test_classify_known_api_keys(classifier):
    # OpenAI key
    text_openai = "Connecting with client key: sk-proj-1234567890abcdef1234567890abcdef"
    res_openai = classifier.classify_text(text_openai)
    assert len(res_openai) == 1
    assert res_openai[0].rule_name == "OPENAI_API_KEY"
    assert res_openai[0].confidence == "CRITICAL"

    # AWS Access Key
    text_aws = "AWS credentials: export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
    res_aws = classifier.classify_text(text_aws)
    assert len(res_aws) == 1
    assert res_aws[0].rule_name == "AWS_ACCESS_KEY"
    assert res_aws[0].token == "AKIAIOSFODNN7EXAMPLE"

    # GitHub PAT
    text_gh = "git clone https://ghp_111122223333444455556666777788889999@github.com/repo.git"
    res_gh = classifier.classify_text(text_gh)
    assert len(res_gh) == 1
    assert res_gh[0].rule_name == "GITHUB_PAT"

    # Google API Key (broken string concatenation to prevent scanner alert)
    google_key = "AIzaSy" + "_FAKE_TEST_FIXTURE_KEY_0000000000"
    text_google = f"Google API key: {google_key}"
    res_google = classifier.classify_text(text_google)
    assert len(res_google) == 1
    assert res_google[0].rule_name == "GOOGLE_API_KEY"
    assert res_google[0].token == google_key


def test_classify_jwt_and_bearer_auth(classifier):
    raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    text = f"Headers: Authorization: Bearer {raw_jwt}"

    res = classifier.classify_text(text)
    assert len(res) >= 1
    rule_names = {r.rule_name for r in res}
    assert ("JWT_TOKEN" in rule_names) or ("BEARER_AUTH" in rule_names)


def test_classify_private_key(classifier):
    private_key_text = """
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Y1+abcdefghijklmnopqrstuvwxyz1234567890
-----END RSA PRIVATE KEY-----
"""
    res = classifier.classify_text(private_key_text)
    assert len(res) == 1
    assert res[0].rule_name == "PRIVATE_KEY"
    assert res[0].category == "PRIVATE_KEY"


def test_allowlist_ignores_mock_and_uuid(classifier):
    # Benign mock keys matching allowlist
    mock_token = "AIzaSy" + "_MOCK_TEST_KEY_REDACTED_FOR_SCANNER"
    text_mock = f"MOCK_KEY = '{mock_token}'"
    res_mock = classifier.classify_text(text_mock)
    assert len(res_mock) == 0

    # UUID should be ignored
    text_uuid = "Session ID: 123e4567-e89b-12d3-a456-426614174000"
    res_uuid = classifier.classify_text(text_uuid)
    assert len(res_uuid) == 0


def test_classify_high_entropy_standalone_token(classifier):
    high_ent_string = "random_token_xK9#mQ2$vL8!zP4^wR7*tY1@bN5&"
    res = classifier.classify_text(f"Token is: {high_ent_string}")
    assert len(res) >= 1
    assert any(r.rule_name == "HIGH_SHANNON_ENTROPY" for r in res)
