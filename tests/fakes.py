"""Fake credentials for tests.

They match the real formats but can't work anywhere. They are built at runtime from split
prefixes so that secret scanners reading this repository have nothing to flag.
"""

import random
import string

ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits
ENTRA_ALPHABET = ALNUM + "~._-"


def _rand(n: int, alphabet: str, seed: int) -> str:
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(n))


def github_classic(seed: int = 1) -> str:
    return "gh" + "p_" + _rand(36, ALNUM, seed)


def github_fine_grained(seed: int = 2) -> str:
    return "github" + "_pat_" + "11" + _rand(20, UPPER_DIGITS, seed) + "_" + _rand(59, ALNUM, seed)


def github_oauth(seed: int = 3) -> str:
    return "gh" + "o_" + _rand(36, ALNUM, seed)


def github_installation(seed: int = 4) -> str:
    return "gh" + "s_" + _rand(36, ALNUM, seed)


def aws_key_id(seed: int = 5) -> str:
    return "AK" + "IA" + _rand(16, UPPER_DIGITS, seed)


def aws_session_key_id(seed: int = 6) -> str:
    return "AS" + "IA" + _rand(16, UPPER_DIGITS, seed)


def aws_secret(seed: int = 7) -> str:
    body = _rand(37, ALNUM + "/+", seed)
    return "Ab1" + body  # guarantees upper, lower and digit


def entra_secret(seed: int = 8) -> str:
    return _rand(3, ALNUM, seed) + "8" + "Q" + "~" + _rand(34, ENTRA_ALPHABET, seed)
