"""Text that came from logs, made inert before it goes into a page (v3.0).

A user agent, an app's display name or a webhook title is chosen by whoever made the call, and
that may be the attacker. It reaches pages people read and copy commands from, and pages AI
agents read. ``md_text`` keeps it on one line, strips control and direction-changing
characters, defangs URLs and neutralises Markdown links, images, HTML and table cells.
"""

from __future__ import annotations

import re

LIMIT = 160
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
_SCHEME = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,15})://")
_WWW = re.compile(r"(?i)\bwww\.")
# Brackets make links and images, < > make HTML, ` makes code, | ends a table cell. Without
# a [ nothing else in Markdown can link, so ( ) _ * stay as they are and Reflex's own text reads.
_MARKUP = re.compile(r"([\\\[\]<>`|])")


def one_line(value: object, limit: int = LIMIT) -> str:
    """No control characters, one line, at most ``limit`` characters."""
    text = _CONTROL.sub(" ", "" if value is None else str(value))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def defanged(value: object, limit: int = LIMIT) -> str:
    """``one_line``, and a URL in it no longer works as one (v3.0: for JSON read by tools)."""
    return _WWW.sub("www[.]", _SCHEME.sub(r"\1[:]//", one_line(value, limit)))


def md_text(value: object, limit: int = LIMIT) -> str:
    """``value`` as plain text inside Markdown: no link, image, HTML, heading, code span or
    table cell can come out of it, and a URL in it no longer works as one."""
    return _MARKUP.sub(r"\\\1", defanged(value, limit))


def md_own(value: object, limit: int = LIMIT) -> str:
    """Reflex's own text, whose parts from logs were defanged when it was written, inside
    Markdown: one line and no markup, but its own ``file://`` arguments keep working."""
    return _MARKUP.sub(r"\\\1", one_line(value, limit))
