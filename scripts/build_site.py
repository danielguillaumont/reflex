"""Build the showroom (BUILD_PLAN 24.2) from the published results.

    uv run python scripts/build_site.py --out _site

Simulated races only; the Pages workflow runs this and deploys `_site`.
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from reflex_responder.console.site import build  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "_site")
    args = parser.parse_args()
    pages = build(
        args.out,
        ROOT / "docs" / "results-v3.0.json",
        ROOT / "docs" / "results-v5.0.json",
        ROOT / "docs" / "results-v6.0.json",
        ROOT / "docs" / "results-v7.0.json",
        ROOT / "docs" / "results-v8.0.json",
        first_path=ROOT / "docs" / "results-v1.0.json",
        trust_path=ROOT / "docs" / "results-v9.0.json",
    )
    print(f"Wrote {len(pages)} pages to {args.out}")


if __name__ == "__main__":
    main()
