"""Shannon entropy engine with sliding token windows and charset heuristics."""

import math
from collections import Counter
from typing import List, Tuple, Optional


class ShannonEntropyCalculator:
    """
    Computes Shannon entropy and identifies high-entropy token candidates
    representing cryptographic keys, bearer tokens, or password strings.
    """

    HEX_CHARS = set("0123456789abcdefABCDEF")
    BASE64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")

    @staticmethod
    def calculate_entropy(text: str) -> float:
        """
        Calculates the Shannon entropy of a string in bits per character:
        H(X) = - sum(P(x) * log2(P(x)))
        """
        if not text or len(text) <= 1:
            return 0.0

        length = len(text)
        counts = Counter(text)
        entropy = 0.0

        for count in counts.values():
            p = count / length
            entropy -= p * math.log2(p)

        return entropy

    @classmethod
    def get_charset_type(cls, text: str) -> str:
        """Identifies the dominant character set of the token."""
        char_set = set(text)
        if char_set.issubset(cls.HEX_CHARS):
            return "hex"
        elif char_set.issubset(cls.BASE64_CHARS):
            return "base64"
        elif text.isalnum():
            return "alphanumeric"
        return "ascii_mixed"

    @classmethod
    def is_high_entropy(
        cls,
        token: str,
        threshold: float = 4.2,
        min_length: int = 16,
        allow_hex_hashes: bool = True,
    ) -> bool:
        """
        Determines whether a token represents a high-entropy secret.

        Heuristics applied:
        - Must satisfy minimum token length (default 16 chars).
        - Natural repetitive sequences or monolithic characters are rejected.
        - Pure hex strings (e.g. git commit SHAs, MD5, SHA256) have a theoretical
          entropy cap of log2(16) = 4.0. If allow_hex_hashes is True, standard 32, 40,
          or 64-character pure hex strings are treated as benign hashes unless explicitly flagged.
        """
        if len(token) < min_length:
            return False

        # Exclude whitespace or multiline strings
        if any(c.isspace() for c in token):
            return False

        # Check unique character diversity
        unique_chars = len(set(token))
        if unique_chars < 6:
            return False

        charset = cls.get_charset_type(token)
        entropy = cls.calculate_entropy(token)

        # Handle pure hexadecimal strings (git SHAs, MD5, SHA256)
        if charset == "hex":
            if allow_hex_hashes and len(token) in (32, 40, 64):
                return False
            # Pure hex strings cannot exceed 4.0 bits/char
            # A random hex key typically scores between 3.5 and 4.0
            return entropy >= min(threshold, 3.65)

        return entropy >= threshold

    @classmethod
    def find_high_entropy_windows(
        cls,
        text: str,
        window_size: int = 24,
        step: int = 4,
        threshold: float = 4.2,
        min_length: int = 16,
    ) -> List[Tuple[int, int, str, float]]:
        """
        Applies a sliding window over text to detect localized high-entropy regions.
        Returns a list of tuples: (start_index, end_index, substring, entropy_score).
        Adjacent/overlapping high-entropy spans are merged.
        """
        if len(text) < min_length:
            return []

        raw_windows: List[Tuple[int, int, str, float]] = []

        # If text is shorter than window_size but >= min_length, evaluate as a single window
        if len(text) <= window_size:
            ent = cls.calculate_entropy(text)
            if ent >= threshold:
                raw_windows.append((0, len(text), text, ent))
            return raw_windows

        for i in range(0, len(text) - window_size + 1, step):
            sub = text[i : i + window_size]
            # Ignore windows that contain whitespace
            if any(c.isspace() for c in sub):
                continue

            ent = cls.calculate_entropy(sub)
            if ent >= threshold:
                raw_windows.append((i, i + window_size, sub, ent))

        if not raw_windows:
            return []

        # Merge overlapping window spans
        merged: List[Tuple[int, int, str, float]] = []
        current_start, current_end, current_sub, max_ent = raw_windows[0]

        for next_start, next_end, next_sub, next_ent in raw_windows[1:]:
            if next_start <= current_end:
                # Overlap: extend span
                current_end = max(current_end, next_end)
                max_ent = max(max_ent, next_ent)
                current_sub = text[current_start:current_end]
            else:
                merged.append((current_start, current_end, current_sub, max_ent))
                current_start, current_end, current_sub, max_ent = (
                    next_start,
                    next_end,
                    next_sub,
                    next_ent,
                )

        merged.append((current_start, current_end, current_sub, max_ent))
        return merged
