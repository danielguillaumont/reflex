"""The change that removes each agent risk (BUILD_PLAN 27.2 goal 4).

Printed for a person to apply: Reflex never edits a workflow or a config. Each snippet is the
smallest change that removes the risk, from the OWASP cheat sheet and the vendor guidance in
docs/landscape-v7.md.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reflex_responder.agents.inventory import UNTRUSTED
from reflex_responder.sanitize import check_no_secrets
from reflex_responder.text import md_text

HARDEN_FILE = "harden.md"
# Where each trigger's event names the author's standing.
# TODO(verify): the author_association field per event in GitHub's webhook payload docs.
ASSOCIATION = {
    "issue_comment": "github.event.comment.author_association",
    "pull_request_review_comment": "github.event.comment.author_association",
    "discussion_comment": "github.event.comment.author_association",
    "issues": "github.event.issue.author_association",
    "discussion": "github.event.discussion.author_association",
    "pull_request_review": "github.event.review.author_association",
    "pull_request_target": "github.event.pull_request.author_association",
}
TRUSTED = '["OWNER", "MEMBER", "COLLABORATOR"]'


def _job(agent: dict[str, Any]) -> str:
    return str(agent["id"]).rsplit("#", 1)[-1]


def _gate(agent: dict[str, Any]) -> str:
    fields = sorted({ASSOCIATION[t] for t in agent["triggers"] if t in ASSOCIATION})
    cond = " ||\n      ".join(f"contains(fromJSON('{TRUSTED}'), {f})" for f in fields)
    lines = [
        "jobs:",
        f"  {_job(agent)}:",
        "    # Only members and collaborators can start the agent.",
        f"    if: {cond}" if len(fields) == 1 else f"    if: >-\n      {cond}",
        "    permissions:",
        "      contents: read",
    ]
    if "pull_request_target" in agent["triggers"]:
        lines = [
            "# Better: run on pull_request, where a fork's run gets no secrets and a read token.",
            "on:",
            "  pull_request:",
            *lines,
        ]
    return "\n".join(lines)


def _env(agent: dict[str, Any]) -> str:
    return "\n".join(
        [
            "jobs:",
            f"  {_job(agent)}:",
            "    # Secrets in an environment with required reviewers wait for a person.",
            "    environment: agent",
            "# Then: Settings > Environments > agent > Required reviewers, and move the",
            "# secrets the agent needs from the repository into the environment.",
        ]
    )


def _oidc(agent: dict[str, Any]) -> str:
    # TODO(verify): the action's current major version in its README.
    return "\n".join(
        [
            "jobs:",
            f"  {_job(agent)}:",
            "    permissions:",
            "      id-token: write",
            "      contents: read",
            "    steps:",
            "      - uses: aws-actions/configure-aws-credentials@v4",
            "        with:",
            "          role-to-assume: arn:aws:iam::<account>:role/<this-agent>",
            "          aws-region: <region>",
            "# Then delete AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, and the key itself.",
        ]
    )


def _reference(agent: dict[str, Any]) -> str:
    if agent["source"] == "env":
        return "\n".join(
            [
                "# Keep no value in the file: load it when the agent starts, for example",
                '#   export NAME="$(aws secretsmanager get-secret-value --secret-id NAME \\',
                '#     --query SecretString --output text)"',
                "NAME=",
            ]
        )
    return "\n".join(
        [
            "{",
            '  "servers": {',
            '    "<server>": {',
            '      "env": { "NAME": "${input:name}" }',
            "    }",
            "  },",
            '  "inputs": [{ "id": "name", "type": "promptString", "password": true }]',
            "}",
        ]
    )


def _least(agent: dict[str, Any], risk: dict[str, str]) -> str:
    return "\n".join(
        [
            "{",
            '  "Effect": "Allow",',
            '  "Action": "secretsmanager:GetSecretValue",',
            '  "Resource": "arn:aws:secretsmanager:<region>:<account>:secret:<what-it-needs>*"',
            "}",
        ]
    )


def change(agent: dict[str, Any], risk: dict[str, str]) -> tuple[str, str, str]:
    """(what to do, snippet language, snippet) for one risk."""
    kind = risk["kind"]
    if kind == "injectable":
        trig = ", ".join(t for t in agent["triggers"] if t in UNTRUSTED)
        return (
            f"Gate the job on the author's standing: it runs on {trig}. Or put its secrets "
            "behind an environment with required reviewers.",
            "yaml",
            _gate(agent) + "\n\n# Or, instead:\n" + _env(agent),
        )
    if kind == "token":
        return ("Set the token's permissions; read is enough for an agent that comments.",
                "yaml", f"jobs:\n  {_job(agent)}:\n    permissions: read-all")  # fmt: skip
    if kind == "plaintext":
        return (
            "Replace each value with a reference, then rotate it: it was on disk where an "
            "infostealer could take it.",
            "json" if agent["source"] == "config" else "sh",
            _reference(agent),
        )
    if kind == "long-lived":
        return ("Use OIDC: a one-hour role instead of a key that lasts until someone rotates it.",
                "yaml", _oidc(agent))  # fmt: skip
    if kind == "reader":
        return (
            "Scope the credential to the secrets this agent needs, or give the agent its own.",
            "json",
            _least(agent, risk),
        )
    if kind == "shared":
        return (
            "Give each agent its own credential, so containing one doesn't stop the others and "
            "a leak names the agent.",
            "text",
            "One secret per agent: MODEL_API_KEY_REVIEW, MODEL_API_KEY_ASSIST, ...",
        )
    return ("No change is known for this risk.", "text", "")


def render(data: dict[str, Any]) -> str:
    agents = [a for a in data["agents"] if a["risks"]]
    lines = [
        "# Harden your agents",
        "",
        f"{len(agents)} agent(s) with a risk. Each change is printed, never applied: Reflex "
        "doesn't edit your files. `reflex agents check` passes once no agent is injectable or "
        "holds a credential in plain text.",
        "",
    ]
    for a in agents:
        lines += [f"## {md_text(a['where'])}", ""]
        for r in a["risks"]:
            what, lang, snippet = change(a, r)
            lines += [f"**{r['kind']}**: {md_text(r['text'])}", "", what, ""]
            if snippet:
                lines += [f"```{lang}", snippet, "```", ""]
    return "\n".join(lines)


def write(data: dict[str, Any], out: Path) -> Path:
    text = render(data)
    check_no_secrets(text, HARDEN_FILE)
    out.mkdir(parents=True, exist_ok=True)
    path = out / HARDEN_FILE
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


BLOCKING = ("injectable", "plaintext")


def failures(data: dict[str, Any]) -> list[tuple[str, str]]:
    """(agent, risk) for every risk ``reflex agents check`` fails on."""
    return [
        (str(a["where"]), str(r["kind"]))
        for a in data["agents"]
        for r in a["risks"]
        if r["kind"] in BLOCKING
    ]
