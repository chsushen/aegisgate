"""Unit tests for Shannon entropy calculation, sliding window, and charset heuristics."""

import math
import pytest
from aegisgate.core.entropy import ShannonEntropyCalculator


def test_shannon_entropy_mathematical_baselines():
    calc = ShannonEntropyCalculator

    # Empty and single-character strings must yield 0.0 entropy
    assert calc.calculate_entropy("") == 0.0
    assert calc.calculate_entropy("a") == 0.0
    assert calc.calculate_entropy("aaaaaaaaaaaaaaaa") == 0.0

    # Uniform 4-character alphabet: H = - 4 * (1/4 * log2(1/4)) = log2(4) = 2.0
    uniform_4 = "abcd"
    assert math.isclose(calc.calculate_entropy(uniform_4), 2.0, rel_tol=1e-5)

    # Uniform 16-character alphabet: H = log2(16) = 4.0
    uniform_16 = "0123456789abcdef"
    assert math.isclose(calc.calculate_entropy(uniform_16), 4.0, rel_tol=1e-5)


def test_is_high_entropy_cryptographic_vs_natural():
    calc = ShannonEntropyCalculator

    # High-entropy random cryptographic token
    crypto_token = "u7&xK9!mQ2$vL8@zP4^wR7*tY1#bN5+q"
    assert calc.calculate_entropy(crypto_token) > 4.5
    assert calc.is_high_entropy(crypto_token, threshold=4.2, min_length=16) is True

    # Natural English text has low entropy (< 3.8)
    natural_phrase = "this is a very normal english sentence"
    assert calc.is_high_entropy(natural_phrase, threshold=4.2, min_length=16) is False

    # Monolithic or repetitive strings must fail minimum diversity
    repetitive_token = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
    assert calc.is_high_entropy(repetitive_token, threshold=4.2, min_length=16) is False


def test_hex_hash_allowlist_heuristics():
    calc = ShannonEntropyCalculator

    # 40-char Git SHA-1 commit hash
    git_sha = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    assert calc.get_charset_type(git_sha) == "hex"
    # When allow_hex_hashes=True, standard 40-char git SHAs are treated as benign
    assert calc.is_high_entropy(git_sha, allow_hex_hashes=True) is False

    # 64-char SHA-256 hash
    sha256_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert calc.is_high_entropy(sha256_hash, allow_hex_hashes=True) is False


def test_sliding_window_detects_embedded_secret():
    calc = ShannonEntropyCalculator

    surrounding_text = (
        "def connect_db(): return connect(secret='xK9#mQ2$vL8!zP4^wR7*tY1@bN5&', timeout=10)"
    )
    windows = calc.find_high_entropy_windows(
        surrounding_text, window_size=20, step=3, threshold=4.0, min_length=16
    )

    assert len(windows) >= 1
    # Check that the secret substring is inside detected window
    matched_substrings = [w[2] for w in windows]
    assert any("xK9#mQ2$" in s for s in matched_substrings)
