"""How long a log record takes to reach Reflex (BUILD_PLAN 21.4).

CloudTrail's figure is AWS's own: "CloudTrail typically delivers logs within an average of about
5 minutes of an API call. This time is not guaranteed." (CloudTrail User Guide, How CloudTrail
works, read 2026-12-14). Entra's and GitHub's are assumptions, set to the same by default and
swept by the benchmark."""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from datetime import timedelta

SIGMA = 0.5  # the spread of the lognormal: most records near the mean, a long slow tail


@dataclass(frozen=True)
class Delay:
    """A lognormal delay with the given mean, clipped to [low, high], in whole seconds."""

    mean: timedelta
    low: timedelta
    high: timedelta
    source: str

    def draw(self, rng: random.Random) -> timedelta:
        mean = self.mean.total_seconds()
        if mean <= 0:
            return timedelta(0)
        mu = math.log(mean) - SIGMA**2 / 2
        seconds = rng.lognormvariate(mu, SIGMA)
        lo, hi = self.low.total_seconds(), self.high.total_seconds()
        return timedelta(seconds=round(min(max(seconds, lo), hi)))

    def describe(self) -> str:
        return f"mean {fmt(self.mean)}, clipped to {fmt(self.low)}-{fmt(self.high)} ({self.source})"


def scaled(mean: timedelta, source: str) -> Delay:
    """A delay with the default clip: a fifth of the mean to three times it."""
    return Delay(mean, mean / 5, mean * 3, source)


CLOUDTRAIL = scaled(timedelta(minutes=5), "AWS: average about 5 minutes, not guaranteed")
# TODO(verify): Microsoft's sign-in log latency figure (the latency reference page has moved).
ENTRA = scaled(timedelta(minutes=5), "assumption: no figure found")
# TODO(verify): GitHub documents no latency for the audit log API or streaming.
GITHUB = scaled(timedelta(minutes=5), "assumption: no figure found")


def fmt(d: timedelta) -> str:
    s = int(d.total_seconds())
    if s and s % 3600 == 0:
        return f"{s // 3600}h"
    if s and s % 60 == 0:
        return f"{s // 60}m"
    return f"{s}s"
