"""Secret intake: read a credential safely, classify it, and derive what Reflex may keep.

The raw value lives only inside a ``Secret`` for the length of a run. Everything Reflex
stores or prints comes from ``CredentialRef``, which never holds the value itself.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import IO

REDACTED = "[REDACTED]"

# Longest input Reflex will read. A credential is small; anything bigger is a mistake.
MAX_INPUT_BYTES = 64 * 1024


class CredentialKind(StrEnum):
    AWS_ACCESS_KEY = "aws_access_key"
    AWS_TEMPORARY_KEY = "aws_temporary_key"
    GITHUB_CLASSIC_PAT = "github_classic_pat"
    GITHUB_FINE_GRAINED_PAT = "github_fine_grained_pat"
    GITHUB_OAUTH_TOKEN = "github_oauth_token"
    GITHUB_APP_USER_TOKEN = "github_app_user_token"
    GITHUB_APP_INSTALLATION_TOKEN = "github_app_installation_token"
    GITHUB_REFRESH_TOKEN = "github_refresh_token"
    ENTRA_CLIENT_SECRET = "entra_client_secret"
    # v3.0: AI API keys. Identified and given a playbook; Reflex reads no usage logs for them.
    OPENAI_API_KEY = "openai_api_key"
    GOOGLE_API_KEY = "google_api_key"
    HUGGING_FACE_TOKEN = "hugging_face_token"
    # v5.0: package registry tokens, what a worm publishes with. Identified, given a playbook.
    NPM_TOKEN = "npm_token"
    PYPI_TOKEN = "pypi_token"
    UNKNOWN = "unknown"


# Kinds v0.1 can investigate. Others are classified and reported as out of scope.
IN_SCOPE = frozenset(
    {
        CredentialKind.AWS_ACCESS_KEY,
        CredentialKind.GITHUB_CLASSIC_PAT,
        CredentialKind.GITHUB_FINE_GRAINED_PAT,
        CredentialKind.ENTRA_CLIENT_SECRET,
    }
)

LABELS = {
    CredentialKind.AWS_ACCESS_KEY: "AWS access key",
    CredentialKind.AWS_TEMPORARY_KEY: "AWS temporary (session) key",
    CredentialKind.GITHUB_CLASSIC_PAT: "GitHub classic personal access token",
    CredentialKind.GITHUB_FINE_GRAINED_PAT: "GitHub fine-grained personal access token",
    CredentialKind.GITHUB_OAUTH_TOKEN: "GitHub OAuth token",
    CredentialKind.GITHUB_APP_USER_TOKEN: "GitHub App user token",
    CredentialKind.GITHUB_APP_INSTALLATION_TOKEN: "GitHub App installation token",
    CredentialKind.GITHUB_REFRESH_TOKEN: "GitHub refresh token",
    CredentialKind.ENTRA_CLIENT_SECRET: "Entra ID client secret",
    CredentialKind.OPENAI_API_KEY: "OpenAI API key",
    CredentialKind.GOOGLE_API_KEY: "Google API key (Gemini and other Google APIs)",
    CredentialKind.HUGGING_FACE_TOKEN: "Hugging Face access token",
    CredentialKind.NPM_TOKEN: "npm access token",
    CredentialKind.PYPI_TOKEN: "PyPI API token",
    CredentialKind.UNKNOWN: "unrecognized credential",
}

_AWS_KEY_ID = re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b")
# A 40-character AWS secret access key. Only used to refuse secrets on the command line.
_AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")
_GITHUB = (
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"), CredentialKind.GITHUB_FINE_GRAINED_PAT),
    (re.compile(r"\bghp_[A-Za-z0-9]{36,255}\b"), CredentialKind.GITHUB_CLASSIC_PAT),
    (re.compile(r"\bgho_[A-Za-z0-9]{36,255}\b"), CredentialKind.GITHUB_OAUTH_TOKEN),
    (re.compile(r"\bghu_[A-Za-z0-9]{36,255}\b"), CredentialKind.GITHUB_APP_USER_TOKEN),
    (re.compile(r"\bghs_[A-Za-z0-9._-]{36,255}"), CredentialKind.GITHUB_APP_INSTALLATION_TOKEN),
    (re.compile(r"\bghr_[A-Za-z0-9]{36,255}\b"), CredentialKind.GITHUB_REFRESH_TOKEN),
)
# Heuristic, not documented by Microsoft: secrets created since about 2021 carry "Q~" after a
# 3-character prefix and a digit, 40 characters in all (the gitleaks pattern). Microsoft's own
# definition is only "up to 40 characters" of letters, digits and -_.~
# TODO(verify): confirm against secrets from a lab tenant.
_E = r"[A-Za-z0-9_~.-]"
_ENTRA_SECRET = re.compile(rf"(?<!{_E}){_E}{{3}}\dQ~{_E}{{31,34}}(?!{_E})")


# v3.0 AI API keys, from the vendors' documented prefixes and public secret-scanning rules.
# TODO(verify): OpenAI's current key formats (project, service account and admin keys; the
# legacy "T3BlbkFJ" marker), Google API key length, and Hugging Face token length.
AI_KINDS = frozenset(
    {
        CredentialKind.OPENAI_API_KEY,
        CredentialKind.GOOGLE_API_KEY,
        CredentialKind.HUGGING_FACE_TOKEN,
    }
)
_AI = [
    (re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"), CredentialKind.OPENAI_API_KEY),
    (re.compile(r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"), CredentialKind.OPENAI_API_KEY),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"), CredentialKind.GOOGLE_API_KEY),
    (re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), CredentialKind.HUGGING_FACE_TOKEN),
]

# v5.0 registry tokens. PyPI documents its tokens as "pypi-" and a serialized macaroon, with the
# pattern pypi-[A-Za-z0-9-_]{85,} (warehouse token-scanning docs). npm's tokens start "npm_"
# (GitHub changelog, 2021-09-23). TODO(verify): npm's token length; 36 is the common rule.
REGISTRY_KINDS = frozenset({CredentialKind.NPM_TOKEN, CredentialKind.PYPI_TOKEN})
_REGISTRY = [
    (re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), CredentialKind.NPM_TOKEN),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{85,}"), CredentialKind.PYPI_TOKEN),
]
# Kinds Reflex identifies and writes a playbook for, without reading the vendor's logs.
PLAYBOOK_KINDS = AI_KINDS | REGISTRY_KINDS


class IntakeError(ValueError):
    """The input could not be read or classified. Messages never contain the input."""


class Secret:
    """Holds a raw credential. Its repr and str never show the value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"Secret({REDACTED})"

    def __str__(self) -> str:
        return REDACTED

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(("Secret", fingerprint(self._value)))

    def __reduce__(self) -> tuple[object, ...]:
        raise TypeError("Secret values can't be pickled")


@dataclass(frozen=True)
class CredentialRef:
    """What Reflex keeps about a credential. Never the value itself."""

    kind: CredentialKind
    fingerprint: str
    display: str
    key_id: str | None = None
    hint: str | None = None
    hashed_token: str | None = None
    app_id: str | None = None

    @property
    def label(self) -> str:
        return LABELS[self.kind]

    @property
    def in_scope(self) -> bool:
        return self.kind in IN_SCOPE


@dataclass(frozen=True)
class Intake:
    ref: CredentialRef
    secret: Secret | None  # None when only an identifier (an AWS key ID) was given


def fingerprint(value: str) -> str:
    """Stable, non-reversible ID for a credential: the first 16 hex digits of its SHA-256."""
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:16]


def github_hashed_token(token: str) -> str:
    """The value GitHub's audit log indexes as ``hashed_token``: base64(SHA-256(token)).

    Matches GitHub's documented ``openssl dgst -sha256 -binary | base64`` recipe.
    """
    return base64.b64encode(hashlib.sha256(token.encode()).digest()).decode()


def _display(value: str) -> str:
    if len(value) <= 12:
        return "…" + value[-2:]
    return f"{value[:4]}…{value[-4:]}"


def classify(text: str) -> tuple[CredentialKind, str]:
    """Find the credential in ``text``. Returns its kind and the matched value."""
    for pattern, kind in _GITHUB:
        if m := pattern.search(text):
            return kind, m.group(0)
    for pattern, kind in _AI + _REGISTRY:
        if m := pattern.search(text):
            return kind, m.group(0)
    if m := _AWS_KEY_ID.search(text):
        key_id = m.group(1)
        kind = (
            CredentialKind.AWS_ACCESS_KEY
            if key_id.startswith("AKIA")
            else CredentialKind.AWS_TEMPORARY_KEY
        )
        return kind, key_id
    if m := _ENTRA_SECRET.search(text):
        return CredentialKind.ENTRA_CLIENT_SECRET, m.group(0)
    return CredentialKind.UNKNOWN, text.strip()


def find_all(text: str) -> list[tuple[CredentialKind, str]]:
    """Every credential in ``text``, in order, each once (v6.0 loot). ``classify`` finds the
    first; this finds them all, with the same patterns. An AWS secret access key is not
    reported on its own: it is useless without its key ID, which is."""
    found: list[tuple[int, CredentialKind, str]] = []
    for pattern, kind in (*_GITHUB, *_AI, *_REGISTRY):
        found += [(m.start(), kind, m.group(0)) for m in pattern.finditer(text)]
    for m in _AWS_KEY_ID.finditer(text):
        key = m.group(1)
        kind = (
            CredentialKind.AWS_ACCESS_KEY
            if key.startswith("AKIA")
            else CredentialKind.AWS_TEMPORARY_KEY
        )
        found.append((m.start(), kind, key))
    found += [
        (m.start(), CredentialKind.ENTRA_CLIENT_SECRET, m.group(0))
        for m in _ENTRA_SECRET.finditer(text)
    ]
    seen: set[str] = set()
    out = []
    for _, kind, value in sorted(found, key=lambda f: f[0]):
        if value not in seen:
            seen.add(value)
            out.append((kind, value))
    return out


def build_ref(kind: CredentialKind, value: str, *, app_id: str | None = None) -> CredentialRef:
    if kind in (CredentialKind.AWS_ACCESS_KEY, CredentialKind.AWS_TEMPORARY_KEY):
        # The key ID is an identifier, not the secret, and it's what CloudTrail records.
        return CredentialRef(kind, fingerprint(value), _display(value), key_id=value)
    if kind is CredentialKind.ENTRA_CLIENT_SECRET:
        return CredentialRef(
            kind, fingerprint(value), _display(value), hint=value[:3], app_id=app_id
        )
    if kind.value.startswith("github_"):
        return CredentialRef(
            kind, fingerprint(value), _display(value), hashed_token=github_hashed_token(value)
        )
    return CredentialRef(kind, fingerprint(value), _display(value))


def read_credential(
    text: str, *, app_id: str | None = None, keep_aws_secret: bool = False
) -> Intake:
    """Classify a credential read from stdin or a file.

    ``keep_aws_secret`` is only for the prove-dead retest (``reflex heal verify --probe``): the
    AWS secret access key next to the key ID is kept, in memory only, to sign one call."""
    if not text.strip():
        raise IntakeError("No credential found in the input.")
    kind, value = classify(text)
    if kind is CredentialKind.UNKNOWN:
        raise IntakeError(
            "Couldn't recognise a supported credential in the input "
            "(AWS access key, Entra client secret or GitHub token)."
        )
    ref = build_ref(kind, value, app_id=app_id)
    # For AWS, Reflex only needs the key ID. A secret access key in the input is dropped,
    # unless a retest needs it.
    if ref.key_id:
        return Intake(ref, _aws_secret(text) if keep_aws_secret else None)
    return Intake(ref, Secret(value))


def _aws_secret(text: str) -> Secret | None:
    """The secret access key in an env file, a credentials file or a bare pair. Split on the
    separators those use first: ``=`` is also a base64 character."""
    for part in re.split(r"[\s=:,'\"]+", text):
        if _looks_like_aws_secret(part):
            return Secret(part)
    return None


def read_aws_key_id(key_id: str) -> Intake:
    key_id = key_id.strip()
    if not _AWS_KEY_ID.fullmatch(key_id):
        raise IntakeError("That isn't an AWS access key ID (AKIA… or ASIA…, 20 characters).")
    kind = (
        CredentialKind.AWS_ACCESS_KEY
        if key_id.startswith("AKIA")
        else CredentialKind.AWS_TEMPORARY_KEY
    )
    return Intake(build_ref(kind, key_id), None)


def read_limited(stream: IO[str]) -> str:
    data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        limit = MAX_INPUT_BYTES // 1024
        raise IntakeError(f"Input is larger than {limit} KiB; pass one credential.")
    return data


def read_file(path: Path) -> str:
    try:
        with path.open(encoding="utf-8") as fh:
            return read_limited(fh)
    except OSError as exc:
        raise IntakeError(f"Couldn't read {path}: {exc.strerror}") from None


def secret_in_argv(argv: Iterable[str]) -> bool:
    """True if any command-line argument looks like a secret value.

    AWS key IDs are allowed (``--aws-key-id`` needs one); secret values are not.
    """
    for arg in argv:
        for part in re.split(r"[=:\s]", arg):
            if not part:
                continue
            kind, _ = classify(part)
            if kind not in (
                CredentialKind.UNKNOWN,
                CredentialKind.AWS_ACCESS_KEY,
                CredentialKind.AWS_TEMPORARY_KEY,
            ):
                return True
            if _looks_like_aws_secret(part):
                return True
    return False


def _looks_like_aws_secret(part: str) -> bool:
    if not _AWS_SECRET.fullmatch(part):
        return False
    classes = (str.isupper, str.islower, str.isdigit)
    return all(any(test(c) for c in part) for test in classes)


def redact(text: str, secrets: Iterable[Secret]) -> str:
    for s in secrets:
        value = s.reveal()
        if value:
            text = text.replace(value, REDACTED)
    return text


class RedactingFilter(logging.Filter):
    """Replaces known secret values in log records before any handler formats them."""

    def __init__(self, secrets: Iterable[Secret]) -> None:
        super().__init__()
        self._secrets = list(secrets)

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        cleaned = redact(message, self._secrets)
        if cleaned != message:
            record.msg, record.args = cleaned, None
        if record.exc_info and record.exc_info[1] is not None:
            exc = record.exc_info[1]
            exc.args = tuple(
                redact(a, self._secrets) if isinstance(a, str) else a for a in exc.args
            )
        return True


@contextmanager
def redaction(secrets: Iterable[Secret]) -> Iterator[RedactingFilter]:
    """Install a redacting filter on every root handler for the duration of a run."""
    flt = RedactingFilter(secrets)
    root = logging.getLogger()
    handlers = list(root.handlers)
    root.addFilter(flt)
    for h in handlers:
        h.addFilter(flt)
    try:
        yield flt
    finally:
        root.removeFilter(flt)
        for h in handlers:
            h.removeFilter(flt)
