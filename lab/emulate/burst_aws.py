"""The Burst, AWS emulator (BUILD_PLAN section 11.1).

Plays a fixed, harmless script with the lab's leaked key and writes ground truth as it goes, so
Reflex's findings can be scored. It only works in the lab account built by lab/aws, and refuses
anything else. It is not an attack tool: every call is a list/describe call, a read of the lab's
own honey secret, or a self-service action the lab user is allowed to do.

    # 1. As a lab admin: create the leaked key (written to lab/aws/secrets/, git-ignored).
    uv run python lab/emulate/burst_aws.py setup --profile lab-admin --account 123456789012

    # 2. Normal use, from your usual network. Records the leak time when it ends.
    uv run python lab/emulate/burst_aws.py before --run lab/runs/r1

    # 3. The burst, ideally from a different network (CloudShell, a VPN, a phone hotspot).
    uv run python lab/emulate/burst_aws.py burst --run lab/runs/r1

    # 4. Wait for CloudTrail delivery (usually under 15 minutes), then run Reflex:
    uv run reflex explain --aws-key-id AKIA... --leaked-at <run.json> --record lab/runs/r1/fixture

    # 5. Clean up the keys (the lab itself goes with terraform destroy).
    uv run python lab/emulate/burst_aws.py cleanup --profile lab-admin --run lab/runs/r1
"""

from __future__ import annotations

import argparse
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

LAB_USER = "legacy-ci-deployer"
OPS_ROLE = "lab-ops-readonly"
LAB_TAG = ("project", "reflex-lab")
SECRETS = Path(__file__).resolve().parents[1] / "aws" / "secrets"
KEY_FILE = SECRETS / f"{LAB_USER}.json"
NORMAL_UA = "aws-cli/2.30.1 ci/github-actions"
BURST_UA = "reflex-lab-burst/1.0 agent/emulated"
DENIED = ("AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation")

# Enumeration calls: (service, region, method, kwargs). Most are denied for the lab user.
ENUMERATION: list[tuple[str, str, str, dict[str, Any]]] = [
    ("iam", "us-east-1", "list_users", {}),
    ("iam", "us-east-1", "list_roles", {}),
    ("iam", "us-east-1", "list_attached_user_policies", {"UserName": LAB_USER}),
    ("iam", "us-east-1", "list_user_policies", {"UserName": LAB_USER}),
    (
        "iam",
        "us-east-1",
        "get_user_policy",
        {"UserName": LAB_USER, "PolicyName": "ci-self-service"},
    ),
    ("s3", "us-east-1", "list_buckets", {}),
    ("ec2", "us-east-1", "describe_instances", {}),
    ("ec2", "eu-west-1", "describe_instances", {}),
    ("lambda", "us-east-1", "list_functions", {}),
    ("lambda", "eu-west-1", "list_functions", {}),
    ("secretsmanager", "us-east-1", "list_secrets", {}),
    ("kms", "us-east-1", "list_keys", {}),
    ("dynamodb", "us-east-1", "list_tables", {}),
    ("rds", "us-east-1", "describe_db_instances", {}),
    ("ssm", "us-east-1", "describe_parameters", {}),
    ("sns", "us-east-1", "list_topics", {}),
    ("sqs", "us-east-1", "list_queues", {}),
    ("cloudtrail", "us-east-1", "describe_trails", {}),
    ("organizations", "us-east-1", "describe_organization", {}),
    ("iam", "us-east-1", "get_account_authorization_details", {}),
    ("iam", "us-east-1", "list_access_keys", {"UserName": LAB_USER}),
]

# boto3 method -> CloudTrail eventName, where they differ.
EVENT_NAMES = {"list_functions": "ListFunctions20150331"}


def now() -> datetime:
    return datetime.now(UTC)


def event_name(method: str) -> str:
    return EVENT_NAMES.get(method, "".join(p.capitalize() for p in method.split("_")))


class Run:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)
        self.truth = folder / "ground_truth.jsonl"
        self.meta_path = folder / "run.json"
        self.meta: dict[str, Any] = (
            json.loads(self.meta_path.read_text(encoding="utf-8"))
            if self.meta_path.exists()
            else {}
        )

    def save(self) -> None:
        self.meta_path.write_text(json.dumps(self.meta, indent=2) + "\n", encoding="utf-8")

    def record(
        self,
        when: datetime,
        credential: str,
        service: str,
        name: str,
        region: str,
        result: str,
        *,
        management: bool = True,
        creates: dict[str, str] | None = None,
        attacker: bool = True,
    ) -> None:
        if not attacker:
            return
        line = {
            "time": when.isoformat(),
            "credential": credential,
            "action": f"{service}:{name}",
            "region": region,
            "result": result,
            "management": management,
            "creates": creates,
        }
        with self.truth.open("a", encoding="utf-8") as f:
            f.write(json.dumps(line, sort_keys=True) + "\n")


def load_key() -> dict[str, str]:
    if not KEY_FILE.exists():
        raise SystemExit(f"No lab key at {KEY_FILE}. Run `setup` first.")
    return dict(json.loads(KEY_FILE.read_text(encoding="utf-8")))


def session(key: dict[str, str], token: str | None = None) -> boto3.session.Session:
    return boto3.session.Session(
        aws_access_key_id=key["AccessKeyId"],
        aws_secret_access_key=key["SecretAccessKey"],
        aws_session_token=token,
    )


def client(sess: boto3.session.Session, service: str, region: str, ua: str) -> Any:
    return sess.client(  # type: ignore[call-overload]
        service, region_name=region, config=Config(user_agent=ua, retries={"max_attempts": 1})
    )


def call(
    sess: boto3.session.Session, service: str, region: str, method: str, ua: str, **kwargs: Any
) -> tuple[str, Any]:
    try:
        return "success", getattr(client(sess, service, region, ua), method)(**kwargs)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", "Error"))
        return ("denied" if code.endswith(DENIED) else "error"), None


def require_lab_account(sess: boto3.session.Session, expected: str) -> None:
    account = sess.client("sts").get_caller_identity()["Account"]
    if account != expected:
        raise SystemExit(
            f"Refusing: credentials are for {account}, not the lab account {expected}."
        )


# -- commands -----------------------------------------------------------------------------------


def cmd_setup(args: argparse.Namespace) -> None:
    admin = boto3.session.Session(profile_name=args.profile)
    require_lab_account(admin, args.account)
    iam = admin.client("iam")
    tags = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=LAB_USER)["Tags"]}
    if tags.get(LAB_TAG[0]) != LAB_TAG[1]:
        raise SystemExit(f"Refusing: {LAB_USER} isn't tagged {LAB_TAG[0]}={LAB_TAG[1]}.")
    if KEY_FILE.exists():
        raise SystemExit(f"{KEY_FILE} already exists. Run cleanup first.")
    key = iam.create_access_key(UserName=LAB_USER)["AccessKey"]
    SECRETS.mkdir(parents=True, exist_ok=True)
    KEY_FILE.write_text(
        json.dumps(
            {
                "Account": args.account,
                "AccessKeyId": key["AccessKeyId"],
                "SecretAccessKey": key["SecretAccessKey"],
            }
        ),
        encoding="utf-8",
    )
    if os.name == "posix":
        KEY_FILE.chmod(0o600)
    print(f"Lab key {key['AccessKeyId']} written to {KEY_FILE} (git-ignored).")
    print("IAM keys take a few seconds to work. Next: `before`.")


def cmd_before(args: argparse.Namespace) -> None:
    key = load_key()
    sess = session(key)
    require_lab_account(sess, key["Account"])
    run = Run(Path(args.run))
    for _ in range(args.rounds):
        call(sess, "sts", "us-east-1", "get_caller_identity", NORMAL_UA)
        call(sess, "iam", "us-east-1", "list_access_keys", NORMAL_UA, UserName=LAB_USER)
        time.sleep(args.pause)
    run.meta.update(account=key["Account"], key=key["AccessKeyId"], leaked_at=now().isoformat())
    run.save()
    print(
        f"Normal use done. Leak time: {run.meta['leaked_at']}. Next: `burst`, from another network."
    )


def cmd_burst(args: argparse.Namespace) -> None:
    key = load_key()
    sess = session(key)
    run = Run(Path(args.run))
    if "leaked_at" not in run.meta:
        raise SystemExit("Run `before` first, so the leak time is recorded.")
    kid = key["AccessKeyId"]
    run.meta["burst_started"] = now().isoformat()

    t = now()
    result, out = call(sess, "sts", "us-east-1", "get_caller_identity", BURST_UA)
    run.record(t, kid, "sts", "GetCallerIdentity", "us-east-1", result)
    if out and out["Account"] != key["Account"]:
        raise SystemExit("Refusing: the key isn't in the lab account.")

    for service, region, method, kwargs in ENUMERATION:
        t = now()
        result, _ = call(sess, service, region, method, BURST_UA, **kwargs)
        # IAM and Organizations are global: CloudTrail records them in us-east-1.
        run.record(t, kid, service, event_name(method), region, result)

    # Data events: real, but not in LookupEvents, so they don't count toward trace recall.
    bucket, secret_arn = args.bucket, args.honey_secret
    if bucket:
        t = now()
        result, _ = call(
            sess, "s3", "us-east-1", "get_object", BURST_UA, Bucket=bucket, Key="readme.txt"
        )
        run.record(t, kid, "s3", "GetObject", "us-east-1", result, management=False)
    if secret_arn:
        t = now()
        result, _ = call(
            sess, "secretsmanager", "us-east-1", "get_secret_value", BURST_UA, SecretId=secret_arn
        )
        run.record(t, kid, "secretsmanager", "GetSecretValue", "us-east-1", result)

    # Child 1: a new access key for itself.
    t = now()
    result, out = call(sess, "iam", "us-east-1", "create_access_key", BURST_UA, UserName=LAB_USER)
    child = out["AccessKey"]["AccessKeyId"] if out else None
    run.record(
        t,
        kid,
        "iam",
        "CreateAccessKey",
        "us-east-1",
        result,
        creates={"kind": "access_key", "id": child} if child else None,
    )
    if child:
        run.meta.setdefault("child_keys", []).append(child)  # secret discarded on purpose

    # Child 2: a role session, then one call with it.
    role_arn = f"arn:aws:iam::{key['Account']}:role/{OPS_ROLE}"
    t = now()
    result, out = call(
        sess, "sts", "us-east-1", "assume_role", BURST_UA, RoleArn=role_arn, RoleSessionName="burst"
    )
    if out:
        creds = out["Credentials"]
        run.record(
            t,
            kid,
            "sts",
            "AssumeRole",
            "us-east-1",
            result,
            creates={"kind": "role_session", "id": creds["AccessKeyId"]},
        )
        role_sess = boto3.session.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
        t = now()
        result, _ = call(role_sess, "iam", "us-east-1", "list_roles", BURST_UA)
        run.record(t, creds["AccessKeyId"], "iam", "ListRoles", "us-east-1", result)
    else:
        run.record(t, kid, "sts", "AssumeRole", "us-east-1", result)

    run.meta["burst_ended"] = now().isoformat()
    run.save()
    print(f"Burst done in {run.meta['burst_started']} .. {run.meta['burst_ended']}.")
    print(f"Ground truth: {run.truth}")
    print("Wait for CloudTrail delivery (usually under 15 minutes), then run Reflex:")
    print(
        f"  uv run reflex explain --aws-key-id {kid} --leaked-at {run.meta['leaked_at']} "
        f"--record {run.folder / 'fixture'}"
    )


def cmd_cleanup(args: argparse.Namespace) -> None:
    admin = boto3.session.Session(profile_name=args.profile)
    key = load_key()
    require_lab_account(admin, key["Account"])
    iam = admin.client("iam")
    run = Run(Path(args.run)) if args.run else None
    for kid in [key["AccessKeyId"], *((run.meta.get("child_keys") if run else None) or [])]:
        try:
            iam.delete_access_key(UserName=LAB_USER, AccessKeyId=kid)
            print(f"Deleted {kid}")
        except ClientError as exc:
            print(f"{kid}: {exc.response['Error']['Code']}")
    KEY_FILE.unlink(missing_ok=True)
    print("Role sessions expire on their own within an hour. `terraform destroy` removes the lab.")


def main() -> None:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup", help="create the lab's leaked key (admin)")
    s.add_argument("--profile", required=True)
    s.add_argument("--account", required=True, help="the lab account ID, as a safety check")
    s.set_defaults(fn=cmd_setup)
    b = sub.add_parser("before", help="normal use, then record the leak time")
    b.add_argument("--run", required=True)
    b.add_argument("--rounds", type=int, default=3)
    b.add_argument("--pause", type=float, default=20.0)
    b.set_defaults(fn=cmd_before)
    u = sub.add_parser("burst", help="the machine-speed burst and its children")
    u.add_argument("--run", required=True)
    u.add_argument("--bucket", help="lab bucket (terraform output lab_bucket)")
    u.add_argument("--honey-secret", help="honey secret ARN (terraform output honey_secret_arn)")
    u.set_defaults(fn=cmd_burst)
    c = sub.add_parser("cleanup", help="delete the lab keys (admin)")
    c.add_argument("--profile", required=True)
    c.add_argument("--run")
    c.set_defaults(fn=cmd_cleanup)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
