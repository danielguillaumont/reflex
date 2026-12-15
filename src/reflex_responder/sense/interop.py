"""Interop (v2.0, BUILD_PLAN 22.2 goal 5): Reflex's alerts in OCSF, and the detectors a
single-record rule can express as Sigma rules, so other tools can use them.

OCSF: the Detection Finding class, schema v1.10.0, checked 2026-12-14 at
https://schema.ocsf.io/classes/detection_finding. Required: ``activity_id``, ``category_uid``,
``class_uid``, ``finding_info`` (``uid`` required), ``metadata`` (``product`` and ``version``
required), ``severity_id``, ``time`` (milliseconds since the epoch) and ``type_uid``
(``class_uid * 100 + activity_id``). Reflex also fills the recommended ``message``,
``status_id`` and ``finding_info.title``, ``desc``, ``types``, ``created_time``,
``first_seen_time`` and ``last_seen_time``, and puts the rest of the alert in ``unmapped``.

Sigma: required keys ``title``, ``logsource`` and ``detection`` with a ``condition``
(https://sigmahq.io/docs/basics/rules.html). Field names follow how each log names them.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import yaml

from reflex_responder import __version__
from reflex_responder.models import Severity
from reflex_responder.sense.alerts import Alert
from reflex_responder.sense.inputs import HoneyList

OCSF_VERSION = "1.10.0"
DETECTION_FINDING = 2004
FINDINGS = 2
CREATE = 1
NEW = 1
SEVERITY_ID = {
    Severity.INFO: 1,
    Severity.WARNING: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}
TITLES = {
    "RFX-S-001": "Decoy credential used",
    "RFX-S-002": "Leaked credential used",
    "RFX-S-003": "Machine-speed burst from a new place",
    "RFX-S-004": "Session used from elsewhere",
    "RFX-S-005": "AI model use by a credential that never used it",
    "RFX-S-006": "App signed in from a new network",
    "RFX-S-007": "Credential reported exposed",
    "RFX-S-008": "Recon sweep",
}


def _ms(t: datetime) -> int:
    return int(t.timestamp() * 1000)


def ocsf(alert: Alert, *, now: datetime) -> dict[str, Any]:
    """One alert as an OCSF Detection Finding."""
    titles = [TITLES.get(d, d) for d in alert.detectors]
    return {
        "activity_id": CREATE,
        "category_uid": FINDINGS,
        "class_uid": DETECTION_FINDING,
        "type_uid": DETECTION_FINDING * 100 + CREATE,
        "severity_id": SEVERITY_ID[alert.severity],
        "severity": alert.severity.value,
        "status_id": NEW,
        "time": _ms(alert.first_signal),
        "message": alert.reasons[0] if alert.reasons else "; ".join(titles),
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": "Reflex", "vendor_name": "Reflex", "version": __version__},
            "original_time": alert.first_event.isoformat(),
        },
        "finding_info": {
            "uid": alert.id,
            "title": "; ".join(titles),
            "desc": " ".join(alert.reasons),
            "types": alert.detectors,
            "created_time": _ms(now),
            "first_seen_time": _ms(alert.first_event),
            "last_seen_time": _ms(alert.last_signal),
        },
        "unmapped": {
            "credential": alert.credential,
            "principal": alert.principal,
            "log_source": alert.source,
            "networks": alert.networks,
            "evidence": alert.evidence,
            "next": alert.next,
        },
    }


# -- Sigma ------------------------------------------------------------------------------------

NAMESPACE = uuid.UUID("4f9c6a3e-2b1d-4c7e-9a5f-0d8e7b6c5a41")  # Reflex's rule IDs, stable
REFERENCE = "https://github.com/danielguillaumont/reflex/blob/main/docs/detectors.md"
CANT = {
    "RFX-S-002": "needs the leak report's time: a use only counts after the leak",
    "RFX-S-003": "needs a rate (5 calls, each within 5 s) and the credential's known networks",
    "RFX-S-004": "joins a session's calls with the STS call that issued it",
    "RFX-S-005": "needs the credential's history: only a first Bedrock use counts",
    "RFX-S-006": "needs the app's earlier sign-ins and networks",
    "RFX-S-008": "needs the credential's history and counts distinct actions over a day",
}


def _rule(name: str, body: dict[str, Any]) -> dict[str, Any]:
    head = {
        "title": body.pop("title"),
        "id": str(uuid.uuid5(NAMESPACE, name)),
        "status": "experimental",
        "description": body.pop("description"),
        "references": [REFERENCE],
        "date": "2026-12-14",
        "tags": body.pop("tags", []),
    }
    return {**head, **body}


def sigma_rules(honey: HoneyList | None = None) -> dict[str, dict[str, Any]]:
    """File name to Sigma rule, for each signal a single log record shows."""
    rules = {
        "reflex_aws_compromised_key_quarantine.yml": _rule(
            "RFX-S-007/quarantine",
            {
                "title": "AWS Quarantined an Exposed Access Key",
                "description": (
                    "AWS attached its AWSCompromisedKeyQuarantine policy to an IAM user: AWS "
                    "found one of the user's access keys exposed. Reflex RFX-S-007."
                ),
                "tags": ["attack.credential-access", "attack.t1552"],
                "logsource": {"product": "aws", "service": "cloudtrail"},
                "detection": {
                    "selection": {
                        "eventSource": "iam.amazonaws.com",
                        "eventName": "AttachUserPolicy",
                        "requestParameters.policyArn|contains": "AWSCompromisedKeyQuarantine",
                    },
                    "condition": "selection",
                },
                "falsepositives": ["None known: AWS attaches it only to exposed keys' users"],
                "level": "critical",
            },
        ),
        "reflex_entra_app_credential_added_by_app.yml": _rule(
            "RFX-A1/entra-credential-added",
            {
                "title": "Entra App Added a Credential to an Application",
                "description": (
                    "An application, not a person, added a secret or certificate to an app "
                    "registration. A stolen app secret adding a second one survives rotation of "
                    "the first. Reflex lineage (v2.0). TODO(verify): field names in exported "
                    "Entra audit logs."
                ),
                "tags": ["attack.persistence", "attack.t1098.001"],
                "logsource": {"product": "azure", "service": "auditlogs"},
                "detection": {
                    "selection": {
                        "activityDisplayName|contains": "Certificates and secrets management",
                        "result": "success",
                    },
                    "initiated_by_app": {"initiatedBy.app.appId|exists": True},
                    "condition": "selection and initiated_by_app",
                },
                "falsepositives": ["Automation that rotates its own secrets"],
                "level": "high",
            },
        ),
        "reflex_github_deploy_key_or_webhook_created.yml": _rule(
            "RFX-A1/github-foothold",
            {
                "title": "GitHub Deploy Key or Webhook Created",
                "description": (
                    "A deploy key or webhook was added to a repository: both outlive a revoked "
                    "token. Reflex lineage (v2.0)."
                ),
                "tags": ["attack.persistence", "attack.t1098"],
                "logsource": {"product": "github", "service": "audit"},
                "detection": {
                    "selection": {"action": ["public_key.create", "hook.create"]},
                    "condition": "selection",
                },
                "falsepositives": ["Repository setup by its owners"],
                "level": "medium",
            },
        ),
    }
    decoys = sorted(c for c in (honey.credentials if honey else set()) if c.startswith("AKIA"))
    if decoys:
        rules["reflex_aws_decoy_key_used.yml"] = _rule(
            "RFX-S-001/aws",
            {
                "title": "AWS Decoy Access Key Used",
                "description": "A decoy key that nothing should use made a call. Reflex RFX-S-001.",
                "tags": ["attack.credential-access", "attack.t1552"],
                "logsource": {"product": "aws", "service": "cloudtrail"},
                "detection": {
                    "selection": {"userIdentity.accessKeyId": decoys},
                    "condition": "selection",
                },
                "falsepositives": ["None: decoys are never used"],
                "level": "critical",
            },
        )
    return rules


def sigma_yaml(rule: dict[str, Any]) -> str:
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=False, width=100)
