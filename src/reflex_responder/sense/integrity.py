"""Check exported CloudTrail logs against their digest files (v3.0, BUILD_PLAN 23.2).

CloudTrail writes a digest file every hour. It lists each log file delivered in that hour with
its SHA-256, and the hash of the digest before it, so the digests form a chain. An attacker who
can write to the log bucket can delete or edit log files; the digests show it.

What this checks, offline and with no cloud call:
- each log file a digest lists is in the export, and its hash matches (missing: a gap;
  different: altered);
- each digest's ``previousDigestHashValue`` matches the digest before it in the export (a
  missing previous digest is a gap, a different one is a broken chain);
- log files in the export that no digest lists (unverified).

What it doesn't: the digests' RSA signatures. The signature is in the digest object's S3
metadata, not in the file, and checking it needs AWS's public key for the period.
TODO(verify): whether ``hashValue`` covers the uncompressed log file (taken as so here, per the
CloudTrail log file integrity docs) and the digest file's field names.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DIGEST_DIR = "CloudTrail-Digest"


@dataclass
class Integrity:
    log_files: int = 0
    digests: int = 0
    verified: list[str] = field(default_factory=list)
    altered: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    unlisted: list[str] = field(default_factory=list)
    chain_broken: list[str] = field(default_factory=list)
    chain_gaps: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (
            self.altered or self.missing or self.unlisted or self.chain_broken or self.chain_gaps
        )

    def lines(self) -> list[str]:
        out = [
            f"{self.digests} digest file(s), {self.log_files} log file(s): "
            f"{len(self.verified)} verified."
        ]
        groups = [
            ("ALTERED (hash differs from its digest: edited after delivery)", self.altered),
            ("MISSING (listed in a digest, not in the export: a gap)", self.missing),
            ("BROKEN CHAIN (a digest doesn't match the one before it)", self.chain_broken),
            ("CHAIN GAP (the digest before it isn't in the export)", self.chain_gaps),
            ("UNVERIFIED (no digest lists it)", self.unlisted),
        ]
        for title, items in groups:
            if items:
                out.append(f"{title}: {len(items)}")
                out += [f"  {x}" for x in items]
        return out


def _raw(path: Path) -> bytes:
    data = path.read_bytes()
    return gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data


def _key(path: Path, root: Path) -> str:
    """The S3 key a local file stands for: its path from the ``AWSLogs`` folder on, or from the
    export's root when there is none."""
    parts = path.relative_to(root).parts
    if "AWSLogs" in parts:
        parts = parts[parts.index("AWSLogs") :]
    return "/".join(parts)


def _suffix_match(key: str, local: dict[str, Path]) -> Path | None:
    if key in local:
        return local[key]
    hits = [p for k, p in local.items() if key.endswith("/" + k) or k.endswith("/" + key)]
    return hits[0] if len(hits) == 1 else None


def verify(root: Path) -> Integrity:
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.name.endswith((".json", ".gz")))
    digests = {_key(p, root): p for p in files if DIGEST_DIR in p.parts}
    logs = {_key(p, root): p for p in files if DIGEST_DIR not in p.parts}
    result = Integrity(log_files=len(logs), digests=len(digests))
    listed: set[Path] = set()
    parsed: list[tuple[str, dict[str, Any], str]] = []
    for key, path in digests.items():
        raw = _raw(path)
        parsed.append((key, json.loads(raw), hashlib.sha256(raw).hexdigest()))
    by_object = {d.get("digestS3Object", key): (key, h) for key, d, h in parsed}
    by_local = {digests[key]: (key, h) for key, _, h in parsed}
    for key, d, _ in sorted(parsed, key=lambda x: str(x[1].get("digestEndTime", ""))):
        for f in d.get("logFiles") or []:
            obj = str(f.get("s3Object", ""))
            local = _suffix_match(obj, logs)
            if local is None:
                result.missing.append(obj)
                continue
            listed.add(local)
            actual = hashlib.sha256(_raw(local)).hexdigest()
            (result.verified if actual == f.get("hashValue") else result.altered).append(obj)
        prev = d.get("previousDigestS3Object")
        if prev:
            found = by_object.get(prev)
            if found is None:
                local = _suffix_match(str(prev), digests)
                found = by_local.get(local) if local is not None else None
            if found is None:
                result.chain_gaps.append(f"{key} (before it: {prev})")
            elif found[1] != d.get("previousDigestHashValue"):
                result.chain_broken.append(f"{key} (before it: {prev})")
    result.unlisted = sorted(k for k, p in logs.items() if p not in listed)
    return result
