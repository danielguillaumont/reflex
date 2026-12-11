import base64
import hashlib
import io
import logging
import pickle
from collections.abc import Callable
from pathlib import Path

import pytest

from reflex_responder.intake import (
    MAX_INPUT_BYTES,
    REDACTED,
    CredentialKind,
    IntakeError,
    Secret,
    classify,
    github_hashed_token,
    read_aws_key_id,
    read_credential,
    read_file,
    read_limited,
    redact,
    redaction,
    secret_in_argv,
)
from tests import fakes

KINDS: list[tuple[Callable[[], str], CredentialKind]] = [
    (fakes.github_classic, CredentialKind.GITHUB_CLASSIC_PAT),
    (fakes.github_fine_grained, CredentialKind.GITHUB_FINE_GRAINED_PAT),
    (fakes.github_oauth, CredentialKind.GITHUB_OAUTH_TOKEN),
    (fakes.github_installation, CredentialKind.GITHUB_APP_INSTALLATION_TOKEN),
    (fakes.aws_key_id, CredentialKind.AWS_ACCESS_KEY),
    (fakes.aws_session_key_id, CredentialKind.AWS_TEMPORARY_KEY),
    (fakes.entra_secret, CredentialKind.ENTRA_CLIENT_SECRET),
]


@pytest.mark.parametrize(("make", "kind"), KINDS)
def test_classifies_each_format(make: Callable[[], str], kind: CredentialKind) -> None:
    value = make()
    assert classify(value) == (kind, value)


@pytest.mark.parametrize(("make", "kind"), KINDS)
def test_classifies_inside_surrounding_text(make: Callable[[], str], kind: CredentialKind) -> None:
    value = make()
    found_kind, found = classify(f"export TOKEN={value}\n# pasted from a ticket\n")
    assert (found_kind, found) == (kind, value)


@pytest.mark.parametrize(
    "text",
    [
        "hello world",
        "ghp_tooShort",
        "AKIA123",  # too short
        "akia" + "a" * 16,  # lower case is not a key ID
        "github_pat_",
        "abc8Q~short",
        "",
    ],
)
def test_rejects_non_credentials(text: str) -> None:
    assert classify(text)[0] is CredentialKind.UNKNOWN


def test_aws_input_keeps_only_the_key_id() -> None:
    key_id = fakes.aws_key_id()
    pasted = (
        f"[default]\naws_access_key_id = {key_id}\naws_secret_access_key = {fakes.aws_secret()}\n"
    )
    intake = read_credential(pasted)
    assert intake.secret is None
    assert intake.ref.key_id == key_id
    assert intake.ref.kind is CredentialKind.AWS_ACCESS_KEY


def test_github_ref_carries_hashed_token_not_value() -> None:
    token = fakes.github_fine_grained()
    intake = read_credential(token)
    assert intake.secret is not None
    assert intake.ref.hashed_token == github_hashed_token(token)
    assert token not in repr(intake.ref)
    assert intake.ref.display == f"{token[:4]}…{token[-4:]}"


def test_hashed_token_matches_githubs_recipe() -> None:
    # GitHub documents: echo -n TOKEN | openssl dgst -sha256 -binary | base64
    token = fakes.github_classic()
    expected = base64.b64encode(hashlib.sha256(token.encode()).digest()).decode()
    assert github_hashed_token(token) == expected


def test_entra_ref_carries_hint_and_app_id() -> None:
    secret = fakes.entra_secret()
    intake = read_credential(secret, app_id="00000000-0000-0000-0000-000000000001")
    assert intake.ref.hint == secret[:3]
    assert intake.ref.app_id == "00000000-0000-0000-0000-000000000001"


def test_out_of_scope_kinds_are_marked() -> None:
    assert not read_credential(fakes.github_oauth()).ref.in_scope
    assert read_credential(fakes.github_classic()).ref.in_scope


def test_unknown_input_raises_without_echoing_it() -> None:
    with pytest.raises(IntakeError) as err:
        read_credential("not-a-credential-but-private-text")
    assert "private-text" not in str(err.value)


def test_empty_input_raises() -> None:
    with pytest.raises(IntakeError):
        read_credential("   \n")


def test_read_aws_key_id_validates() -> None:
    assert read_aws_key_id(fakes.aws_key_id()).ref.kind is CredentialKind.AWS_ACCESS_KEY
    with pytest.raises(IntakeError):
        read_aws_key_id(fakes.github_classic())


def test_input_size_is_capped() -> None:
    with pytest.raises(IntakeError):
        read_limited(io.StringIO("x" * (MAX_INPUT_BYTES + 1)))


def test_read_file_error_does_not_leak_contents(tmp_path: Path) -> None:
    with pytest.raises(IntakeError):
        read_file(tmp_path / "missing.txt")


def test_secret_never_shows_its_value() -> None:
    value = fakes.github_classic()
    s = Secret(value)
    for text in (repr(s), str(s), f"{s}", f"{s!r}", repr([s]), repr({"k": s})):
        assert value not in text
    with pytest.raises(TypeError):
        pickle.dumps(s)


@pytest.mark.parametrize(
    "argv",
    [
        ["explain", fakes.github_classic()],
        ["explain", f"--token={fakes.github_fine_grained()}"],
        ["explain", fakes.entra_secret()],
        ["explain", f"{fakes.aws_key_id()}:{fakes.aws_secret()}"],
        ["explain", fakes.aws_secret()],
    ],
)
def test_secrets_in_argv_are_detected(argv: list[str]) -> None:
    assert secret_in_argv(argv)


@pytest.mark.parametrize(
    "argv",
    [
        ["explain", "--aws-key-id", fakes.aws_key_id()],
        ["replay", "fixtures/burst-aws"],
        ["explain", "--stdin", "--leaked-at", "2026-12-11T10:02:00Z"],
        ["explain", "--app-id", "00000000-0000-0000-0000-000000000001"],
    ],
)
def test_ordinary_argv_is_allowed(argv: list[str]) -> None:
    assert not secret_in_argv(argv)


def test_redact_replaces_every_occurrence() -> None:
    value = fakes.github_classic()
    assert redact(f"a {value} b {value}", [Secret(value)]) == f"a {REDACTED} b {REDACTED}"


def test_redaction_filter_cleans_log_records(caplog: pytest.LogCaptureFixture) -> None:
    value = fakes.github_classic()
    log = logging.getLogger("reflex_responder.test")
    with caplog.at_level(logging.INFO), redaction([Secret(value)]):
        log.info("probing with %s", value)
        try:
            raise RuntimeError(f"401 for {value}")
        except RuntimeError:
            log.exception("probe failed")
    assert value not in caplog.text
    assert REDACTED in caplog.text
