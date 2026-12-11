import json
from pathlib import Path

import pytest

from reflex_responder.sanitize import Sanitizer, UnsafeFixture, check_no_secrets, sanitize_folder
from tests import fakes


def test_accounts_and_ips_map_consistently() -> None:
    s = Sanitizer()
    text = json.dumps(
        {
            "Account": "123456789012",
            "arn": "arn:aws:iam::123456789012:user/a",
            "other": "arn:aws:iam::210987654321:role/b",
            "ip": "8.8.4.4",
            "again": "8.8.4.4",
            "v6": "2a00:1450:4009:81a::200e",
            "doc": "203.0.113.5",
            "ua": "aws-cli/2.30.1.4 Python/3.12.1",
            "time": "2026-12-11T10:09:00Z",
        }
    )
    s.learn_accounts([text])
    out = json.loads(s.apply(text))
    assert out["Account"] == "111111111111"
    assert out["arn"] == "arn:aws:iam::111111111111:user/a"
    assert out["other"] == "arn:aws:iam::222222222222:role/b"
    assert out["ip"] == out["again"] != "8.8.4.4"
    assert out["ip"].startswith("203.0.113.")
    assert out["v6"].startswith("2001:db8::")
    assert out["doc"] == "203.0.113.5"
    assert out["ua"] == "aws-cli/2.30.1.4 Python/3.12.1"
    assert out["time"] == "2026-12-11T10:09:00Z"


@pytest.mark.parametrize(
    "text",
    [
        '{"sessionToken": "fake-session-value"}',
        json.dumps({"CloudTrailEvent": json.dumps({"sessionToken": "fake-session-value"})}),
        json.dumps({"x": fakes.aws_secret()}),
    ],
)
def test_leftover_secrets_block_the_fixture(text: str) -> None:
    with pytest.raises(UnsafeFixture):
        check_no_secrets(text, "responses.json")


def test_redacted_and_digests_are_fine() -> None:
    check_no_secrets('{"sessionToken": "[REDACTED]", "sha": "' + "a" * 40 + '"}', "x")


def test_sanitize_folder(tmp_path: Path) -> None:
    (tmp_path / "meta.json").write_text('{"account": "123456789012"}', encoding="utf-8")
    (tmp_path / "ground_truth.jsonl").write_text('{"ip": "8.8.8.8"}\n', encoding="utf-8")
    sanitize_folder(tmp_path)
    assert "123456789012" not in (tmp_path / "meta.json").read_text(encoding="utf-8")
    assert "8.8.8.8" not in (tmp_path / "ground_truth.jsonl").read_text(encoding="utf-8")
