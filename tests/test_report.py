import json
import os
import re
from pathlib import Path

from reflex_responder.findings import evaluate
from reflex_responder.ledger import Ledger, verify
from reflex_responder.models import Case
from reflex_responder.report import render_html, render_markdown, verdict, write_case
from tests.builders import sample_case

SNAPSHOT = Path(__file__).parent / "snapshots" / "sample-case.md"


def _case() -> Case:
    case = sample_case()
    case.findings = evaluate(case)
    return case


def test_verdict_reads_like_the_plan() -> None:
    lines = verdict(_case())
    assert lines[0] == ("AKIA…MPLE belongs to IAM user legacy-ci-deployer in 111111111111. ACTIVE.")
    assert lines[1].startswith("Reach: 2 Tier-0 permission(s)")
    assert lines[2] == "After the leak (10:02 UTC): 13 call(s) from 1 new network(s), 1 created."


def test_markdown_matches_snapshot() -> None:
    rendered = render_markdown(_case())
    if os.environ.get("REFLEX_UPDATE_SNAPSHOTS") == "1":
        SNAPSHOT.parent.mkdir(exist_ok=True)
        SNAPSHOT.write_text(rendered, encoding="utf-8", newline="\n")
    assert rendered == SNAPSHOT.read_text(encoding="utf-8")


def test_html_is_self_contained() -> None:
    html = render_html(_case())
    assert not re.search(r"(src|href)\s*=\s*\"?https?:", html)
    assert "default-src 'none'" in html
    assert "Synthetic data" in html


def test_html_escapes_untrusted_log_values() -> None:
    case = _case()
    case.events[0].action = "<script>alert(1)</script>"
    case.events[0].user_agent = '"><img src=x onerror=alert(1)>'
    html = render_html(case)
    assert "<script>alert(1)" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;" in html


def test_markdown_escapes_table_breakers() -> None:
    case = _case()
    case.events[0].target = "a|b\nc"
    md = render_markdown(case)
    assert "a\\|b c" in md


def test_responder_events_stay_out_of_the_timeline() -> None:
    md = render_markdown(_case())
    assert "GetAccessKeyLastUsed" not in md
    assert "1 responder event(s)" in md


def test_write_case_folder(tmp_path: Path) -> None:
    case = _case()
    ledger = Ledger(tmp_path / "work" / "ledger.jsonl")
    ledger.append("GetAccessKeyInfo", service="sts")
    folder = write_case(case, tmp_path, ledger=ledger)
    assert sorted(p.name for p in folder.iterdir()) == [
        "case.json",
        "report.html",
        "report.md",
        "timeline.jsonl",
    ]
    loaded = Case.model_validate_json((folder / "case.json").read_text(encoding="utf-8"))
    assert loaded == case
    lines = (folder / "timeline.jsonl").read_text(encoding="utf-8").splitlines()
    times = [json.loads(line)["time"] for line in lines]
    assert times == sorted(times)
    assert ledger.head in (folder / "report.html").read_text(encoding="utf-8")
    assert verify(ledger.path).ok


def test_markdown_keeps_quotes_in_next_moves() -> None:
    case = sample_case()
    case.next_moves = ['aws iam put-role-policy --policy-document \'{"Effect":"Deny"}\'']
    md = render_markdown(case)
    assert '\'{"Effect":"Deny"}\'' in md
    assert "&#34;" not in md
