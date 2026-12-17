"""v4.0 D1: the brand (docs/brand.md). Colours carry meaning and stay readable; the brand files
are inert images."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOKENS = ROOT / "src" / "reflex_responder" / "console" / "static" / "tokens.css"
BRAND = ROOT / "docs" / "brand.md"
SVGS = sorted((ROOT / "docs" / "brand").glob("*.svg"))


def _tokens() -> dict[str, str]:
    text = TOKENS.read_text("utf-8")
    return {k: v.upper() for k, v in re.findall(r"--([a-z]+):\s*(#[0-9A-Fa-f]{6});", text)}


def _luminance(hex_colour: str) -> float:
    def channel(c: int) -> float:
        s = c / 255
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4

    r, g, b = (int(hex_colour[i : i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_the_tokens_are_the_documented_palette() -> None:
    documented = {
        k: v.upper()
        for k, v in re.findall(
            r"\| `--([a-z]+)` \| `(#[0-9A-Fa-f]{6})` \|", BRAND.read_text("utf-8")
        )
    }
    assert documented == _tokens()
    assert set(documented) == {"char", "soot", "seam", "bone", "ash", "heat", "ice", "amber"}


@pytest.mark.parametrize("text", ["bone", "ash", "heat", "ice", "amber"])
@pytest.mark.parametrize("ground", ["char", "soot"])
def test_text_colours_meet_wcag_aa(text: str, ground: str) -> None:
    t = _tokens()
    assert contrast(t[text], t[ground]) >= 4.5


def test_heat_and_ice_differ_in_lightness() -> None:
    # Red-green colour blindness keeps lightness: the attacker and Reflex must not look alike.
    t = _tokens()
    assert contrast(t["heat"], t["ice"]) >= 1.5


@pytest.mark.parametrize("path", SVGS, ids=lambda p: p.name)
def test_brand_files_are_inert_images(path: Path) -> None:
    text = path.read_text("utf-8")
    assert "<script" not in text.lower()
    assert not re.search(r"\son[a-z]+\s*=", text)
    assert "href" not in text
    assert "http://www.w3.org/2000/svg" in text
    assert not re.search(r"https?://(?!www\.w3\.org/2000/svg)", text)


def test_the_readme_shows_the_brand() -> None:
    assert "docs/brand/banner.svg" in (ROOT / "README.md").read_text("utf-8")
