"""A5, interop (BUILD_PLAN 22.2, goal 5): Sigma rules and OCSF Detection Findings."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.sense.inputs import HoneyList
from reflex_responder.sense.interop import CANT, TITLES, sigma_rules, sigma_yaml
from tests.test_leakwatch import _attach
from tests.test_lineage import _audit

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
HONEY = SENSE / "inputs" / "honey.yaml"
LEVELS = {"informational", "low", "medium", "high", "critical"}
OCSF_REQUIRED = {
    "activity_id",
    "category_uid",
    "class_uid",
    "finding_info",
    "metadata",
    "severity_id",
    "time",
    "type_uid",
}


def _rules() -> dict[str, dict[str, Any]]:
    """As a Sigma tool would read them: from the YAML text."""
    raw = sigma_rules(HoneyList.load(HONEY))
    return {name: yaml.safe_load(sigma_yaml(rule)) for name, rule in raw.items()}


# -- A tiny Sigma matcher: enough for the rules Reflex writes ---------------------------------


def _field(record: dict[str, Any], path: str) -> Any:
    value: Any = record
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _item(record: dict[str, Any], key: str, want: Any) -> bool:
    path, _, modifier = key.partition("|")
    have = _field(record, path)
    wants = want if isinstance(want, list) else [want]
    if modifier == "exists":
        return (have is not None) == bool(want)
    if have is None:
        return False
    if modifier == "contains":
        return any(str(w).lower() in str(have).lower() for w in wants)
    assert modifier == "", modifier
    return any(str(w).lower() == str(have).lower() for w in wants)


def _matches(rule: dict[str, Any], record: dict[str, Any]) -> bool:
    detection = dict(rule["detection"])
    condition = detection.pop("condition")
    hits = {
        name: all(_item(record, k, v) for k, v in sel.items()) for name, sel in detection.items()
    }
    words = condition.split()
    assert all(w in hits or w == "and" for w in words), condition
    return all(hits[w] for w in words if w != "and")


# -- Sigma ----------------------------------------------------------------------------------


def test_every_rule_has_sigmas_required_keys() -> None:
    for name, rule in _rules().items():
        assert {"title", "logsource", "detection"} <= set(rule), name
        assert "condition" in rule["detection"], name
        assert uuid.UUID(rule["id"]).version == 5
        assert rule["level"] in LEVELS
        assert set(rule["logsource"]) <= {"product", "service", "category"}
        assert all(t.startswith("attack.") for t in rule["tags"])


def test_rule_ids_are_stable() -> None:
    assert _rules() == _rules()


def test_the_quarantine_rule() -> None:
    rule = _rules()["reflex_aws_compromised_key_quarantine.yml"]
    assert _matches(rule, _attach())
    assert not _matches(rule, _attach("arn:aws:iam::aws:policy/ReadOnlyAccess"))


def test_the_entra_rule() -> None:
    rule = _rules()["reflex_entra_app_credential_added_by_app.yml"]
    assert _matches(rule, _audit())
    assert not _matches(rule, _audit(result="failure"))
    assert not _matches(rule, _audit(initiatedBy={"user": {"userPrincipalName": "x"}}))


def test_the_github_rule() -> None:
    rule = _rules()["reflex_github_deploy_key_or_webhook_created.yml"]
    assert _matches(rule, {"action": "public_key.create"})
    assert _matches(rule, {"action": "hook.create"})
    assert not _matches(rule, {"action": "repo.download_zip"})


def test_the_decoy_rule_is_written_only_with_a_honey_list() -> None:
    rule = _rules()["reflex_aws_decoy_key_used.yml"]
    [key] = [k for k in HoneyList.load(HONEY).credentials if k.startswith("AKIA")][:1]
    assert _matches(rule, {"userIdentity": {"accessKeyId": key}})
    assert "reflex_aws_decoy_key_used.yml" not in sigma_rules(None)


def test_every_detector_is_a_rule_or_says_why_not() -> None:
    assert set(CANT) | {"RFX-S-001", "RFX-S-007"} == set(TITLES)
    assert all(CANT.values())


def test_cli_export_sigma(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["export", "sigma", "--out", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert len(list(tmp_path.glob("*.yml"))) == 3
    for detector in CANT:
        assert detector in result.output


# -- OCSF -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "logs",
    [
        "burst-aws.cloudtrail.json",
        "burst-entra.signins.json",
        "session-ci.cloudtrail.json",
        "llmjacking-aws.cloudtrail.json",
    ],
)
def test_ocsf_carries_every_alert(logs: str, tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["sense", str(SENSE / logs), "--format", "ocsf", "--out", str(out)]
    )
    assert result.exit_code == 5, result.output
    alerts = [json.loads(x) for x in (out / "alerts.jsonl").read_text("utf-8").splitlines()]
    findings = [json.loads(x) for x in (out / "alerts.ocsf.jsonl").read_text("utf-8").splitlines()]
    assert [f["finding_info"]["uid"] for f in findings] == [a["id"] for a in alerts]
    for f, a in zip(findings, alerts, strict=True):
        assert set(f) >= OCSF_REQUIRED
        assert (f["class_uid"], f["category_uid"], f["activity_id"]) == (2004, 2, 1)
        assert f["type_uid"] == f["class_uid"] * 100 + f["activity_id"]
        assert f["severity_id"] in {1, 2, 3, 4, 5}
        assert isinstance(f["time"], int)
        assert f["time"] > 10**12  # milliseconds
        assert {"product", "version"} <= set(f["metadata"])
        assert f["metadata"]["product"]["name"] == "Reflex"
        assert f["finding_info"]["types"] == a["detectors"]
        assert f["unmapped"]["credential"] == a["credential"]


def test_ocsf_is_off_by_default(tmp_path: Path) -> None:
    out = tmp_path / "out"
    CliRunner().invoke(app, ["sense", str(SENSE / "burst-aws.cloudtrail.json"), "--out", str(out)])
    assert not (out / "alerts.ocsf.jsonl").exists()


def test_an_unknown_format_is_refused(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["sense", str(SENSE / "burst-aws.cloudtrail.json"), "--format", "cef"]
    )
    assert result.exit_code == 2
