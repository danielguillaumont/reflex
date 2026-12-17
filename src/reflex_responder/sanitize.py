"""Sanitize a recorded fixture before it's committed (BUILD_PLAN section 11.4).

Account IDs become 111111111111, 222222222222, ... and IP addresses become documentation
addresses (203.0.113.0/24, then 198.51.100.0/24; IPv6 2001:db8::/32). The same input always
maps to the same output, so "same network" and "new network" survive. Names are kept.

Afterwards the fixture is checked for anything that still looks like a secret; if something
does, sanitizing fails and nothing should be committed.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

FILES = ("meta.json", "responses.json", "ground_truth.jsonl")
_ARN_ACCOUNT = re.compile(r"arn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):")
_ACCOUNT_FIELD = re.compile(
    r'"(?:Account|accountId|recipientAccountId|account|AccountId|OwnerId)"\s*:\s*"(\d{12})"'
)
_IPV4 = re.compile(r"(?<![\w./])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])")
_DOC_NETS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]
# Anything still matching these after sanitizing blocks the fixture.
_LEFTOVER_SECRETS = [
    re.compile(
        r'\\?"(?:sessionToken|SessionToken|SecretAccessKey|secretAccessKey)\\?"\s*:\s*'
        r'\\?"(?!\[REDACTED\])[^"\\]+'
    ),
    re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b|\bpypi-[A-Za-z0-9_-]{85,}"),  # v5.0 registry tokens
]


class UnsafeFixture(ValueError):
    pass


@dataclass
class Sanitizer:
    accounts: dict[str, str] = field(default_factory=dict)
    ips: dict[str, str] = field(default_factory=dict)

    def learn_accounts(self, texts: Iterable[str]) -> None:
        for text in texts:
            for rx in (_ARN_ACCOUNT, _ACCOUNT_FIELD):
                for acct in rx.findall(text):
                    if acct not in self.accounts and not _is_fake_account(acct):
                        n = len(self.accounts) + 1
                        self.accounts[acct] = str(n % 10 or 1) * 12

    def apply(self, text: str) -> str:
        for real, fake in self.accounts.items():
            text = text.replace(real, fake)
        text = _IPV4.sub(lambda m: self._ip(m.group(0)), text)
        return _IPV6.sub(lambda m: self._ip(m.group(0)), text)

    def _ip(self, raw: str) -> str:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if any(addr in net for net in _DOC_NETS):
            return raw
        if raw not in self.ips:
            n = len(self.ips) + 1
            if addr.version == 6:
                self.ips[raw] = f"2001:db8::{n:x}"
            else:
                net = "203.0.113" if n <= 254 else "198.51.100"
                self.ips[raw] = f"{net}.{(n - 1) % 254 + 1}"
        return self.ips[raw]


def _is_fake_account(acct: str) -> bool:
    return len(set(acct)) == 1


def check_no_secrets(text: str, where: str) -> None:
    for rx in _LEFTOVER_SECRETS:
        m = rx.search(text)
        if m and not _harmless(m.group(0)):
            raise UnsafeFixture(f"{where} still contains something that looks like a secret.")


def _harmless(value: str) -> bool:
    # Hex digests, hashes and base64 hashed tokens are fine; real AWS secrets mix cases.
    return bool(re.fullmatch(r"[0-9a-f]{40}", value)) or "[REDACTED]" in value


def sanitize_folder(folder: Path) -> Sanitizer:
    paths = [folder / name for name in FILES if (folder / name).exists()]
    texts = {p: p.read_text(encoding="utf-8") for p in paths}
    s = Sanitizer()
    s.learn_accounts(texts.values())
    for p, text in texts.items():
        clean = s.apply(text)
        check_no_secrets(clean, p.name)
        p.write_text(clean, encoding="utf-8")
    return s
