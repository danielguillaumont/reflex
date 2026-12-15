"""The world the attacker and Reflex share: credentials, and the containment that switches them
off. Containment arrives through React's real executors, calling the in-memory clients in
``react/simulated.py``. Changes take effect after a propagation delay (BUILD_PLAN 21.4)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from reflex_responder.corpus.records import Logs
from reflex_responder.react.aws import DENY_ALL_NAME, revoked_before
from reflex_responder.shrink import Usage

ACCOUNT = "111111111111"
TENANT = "00000000-0000-4000-8000-0000000000a0"
# Reflex's own calls carry its user agent, so Sense sets them aside (BUILD_PLAN section 3).
REFLEX_IP = "198.51.100.250"
CONTAIN_SESSION = "reflex-race"
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _at(history: list[tuple[datetime, Any]], t: datetime, default: Any) -> Any:
    """The value in force at ``t``: the last change that had taken effect by then."""
    value = default
    for when, v in history:
        if when <= t:
            value = v
    return value


@dataclass
class Session:
    """A role session (an ASIA key) the attacker got from AssumeRole."""

    role: str
    issued_at: datetime
    expires_at: datetime


@dataclass
class World:
    """Everything is keyed by the credential ID as Sense sees it: an access key ID, an Entra
    secret's key ID, or a GitHub token's hash."""

    logs: Logs
    propagation: timedelta = timedelta(seconds=30)
    user_agent: str = "reflex/1.0.0 case/race"
    now: datetime = EPOCH
    key_user: dict[str, str] = field(default_factory=dict)
    key_created: dict[str, datetime] = field(default_factory=dict)
    key_status: dict[str, list[tuple[datetime, str]]] = field(default_factory=dict)
    user_policies: dict[tuple[str, str], list[tuple[datetime, Any]]] = field(default_factory=dict)
    role_policies: dict[tuple[str, str], list[tuple[datetime, Any]]] = field(default_factory=dict)
    sessions: dict[str, Session] = field(default_factory=dict)
    secret_app: dict[str, str] = field(default_factory=dict)
    secret_removed: dict[str, datetime] = field(default_factory=dict)
    sp_enabled: dict[str, list[tuple[datetime, bool]]] = field(default_factory=dict)
    token_revoked: dict[str, datetime] = field(default_factory=dict)
    tokens: set[str] = field(default_factory=set)
    deploy_keys: set[str] = field(default_factory=set)
    calls: list[str] = field(default_factory=list)
    # v2.0 Shrink: an IAM user limited to what it used before the leak (BUILD_PLAN 22.2).
    shrunk: dict[str, Usage] = field(default_factory=dict)
    # v3.0: when the trail was stopped (nothing is logged after), and footholds left behind.
    trail_stopped: datetime | None = None
    footholds: dict[str, datetime] = field(default_factory=dict)

    # -- what exists ----------------------------------------------------------------------

    def add_key(self, key: str, user: str, at: datetime) -> None:
        self.key_user[key] = user
        self.key_created[key] = at
        self.key_status[key] = [(at, "Active")]

    def add_session(self, key: str, role: str, at: datetime, hours: int = 1) -> None:
        self.sessions[key] = Session(role, at, at + timedelta(hours=hours))

    def add_secret(self, key_id: str, app_id: str) -> None:
        self.secret_app[key_id] = app_id
        self.sp_enabled.setdefault(app_id, [(EPOCH, True)])

    def add_token(self, hashed: str) -> None:
        self.tokens.add(hashed)

    def add_deploy_key(self, fingerprint: str) -> None:
        """A deploy key the attacker added. No v0.4 action removes one, so it works for good."""
        self.deploy_keys.add(fingerprint)

    def credentials(self) -> list[str]:
        return [
            *self.key_user,
            *self.sessions,
            *self.secret_app,
            *sorted(self.tokens),
            *sorted(self.deploy_keys),
        ]

    # -- does it work? ----------------------------------------------------------------------

    def shrink_denies(self, credential: str, op: str, region: str | None) -> bool:
        """Would the user's shrunk policy deny this call? Keys only: sessions are the role's."""
        user = self.key_user.get(credential)
        usage = self.shrunk.get(user) if user else None
        return usage is not None and not usage.allows(op, region)

    def works(
        self, credential: str, t: datetime, *, op: str | None = None, region: str | None = None
    ) -> bool:
        """Would a call with ``credential`` at ``t`` be allowed (as far as containment goes)?

        ``sts:GetCallerIdentity`` is answered even under an explicit deny: "If an administrator
        attaches a policy to your identity that explicitly denies access to the
        sts:GetCallerIdentity action, you can still perform this operation" (STS API
        reference). It still needs an active key."""
        if credential in self.key_user:
            if t < self.key_created[credential]:
                return False
            if _at(self.key_status[credential], t, "Active") != "Active":
                return False
            if op == "sts:GetCallerIdentity":
                return True
            user = self.key_user[credential]
            if _at(self.user_policies.get((user, DENY_ALL_NAME), []), t, None) is not None:
                return False
            return op is None or not self.shrink_denies(credential, op, region)
        if credential in self.sessions:
            # TODO(verify): whether switching off the key that made a session ends the session.
            # The race assumes it doesn't; only the role's revoke policy does (BUILD_PLAN 21.4).
            s = self.sessions[credential]
            if not s.issued_at <= t < s.expires_at:
                return False
            if op == "sts:GetCallerIdentity":
                return True
            for (role, _), history in self.role_policies.items():
                cutoff = revoked_before(_at(history, t, None)) if role == s.role else None
                if cutoff is not None and s.issued_at < cutoff:
                    return False
            return True
        if credential in self.secret_app:
            removed = self.secret_removed.get(credential)
            if removed is not None and removed <= t:
                return False
            return bool(_at(self.sp_enabled[self.secret_app[credential]], t, True))
        if credential in self.tokens:
            revoked = self.token_revoked.get(credential)
            return revoked is None or t < revoked
        return credential in self.deploy_keys

    def changes(self, credential: str) -> list[datetime]:
        """Every moment at which ``credential`` may have started or stopped working."""
        out: list[datetime] = []
        if credential in self.key_user:
            out.append(self.key_created[credential])
            out += [w for w, _ in self.key_status[credential]]
            user = self.key_user[credential]
            out += [w for w, _ in self.user_policies.get((user, DENY_ALL_NAME), [])]
        if credential in self.sessions:
            s = self.sessions[credential]
            out += [s.issued_at, s.expires_at]
            out += [w for (r, _), h in self.role_policies.items() if r == s.role for w, _ in h]
        if credential in self.secret_app:
            out += [w for w, _ in self.sp_enabled[self.secret_app[credential]]]
            if credential in self.secret_removed:
                out.append(self.secret_removed[credential])
        if credential in self.token_revoked:
            out.append(self.token_revoked[credential])
        return sorted(set(out))

    def dark_since(self, credential: str, end: datetime) -> datetime | None:
        """When ``credential`` stopped working for good, or None if it still works at ``end``."""
        if self.works(credential, end):
            return None
        since = None
        for when in reversed([w for w in self.changes(credential) if w <= end]):
            if self.works(credential, when):
                break
            since = when
        return since

    # -- what a human does with a printed command (Tier 2, or no Reflex at all) -------------

    def remove_secret(self, key_id: str, at: datetime) -> None:
        self.secret_removed.setdefault(key_id, at + self.propagation)

    def revoke_token(self, hashed: str, at: datetime) -> None:
        self.token_revoked.setdefault(hashed, at + self.propagation)

    # -- the logged trace of Reflex's own containment calls --------------------------------

    def log_reflex(self, source: str, op: str, request: dict[str, Any]) -> None:
        identity = {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/ReflexContain/{CONTAIN_SESSION}",
            "accessKeyId": "ASIA" + "REFLEXR0EXAMPLE0",  # fake, labelled; split for scanners
            "accountId": ACCOUNT,
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "arn": f"arn:aws:iam::{ACCOUNT}:role/ReflexContain",
                }
            },
        }
        self.logs.aws(self.now, identity, source, op, REFLEX_IP, self.user_agent, request=request)
