"""Regenerate the committed synthetic fixtures from their builders in tests/.

    uv run python scripts/make_fixtures.py

CI checks the committed copies match (tests/test_fixtures.py), so edit the builders, not the
JSON.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests import aws_burst, entra_burst, github_burst, sense_logs  # noqa: E402

FIXTURES = {
    "burst-aws": aws_burst.write,
    "burst-entra": entra_burst.write,
    "burst-github": github_burst.write,
    "sense": sense_logs.write,
}


def main() -> None:
    for name, write in FIXTURES.items():
        folder = write(ROOT / "fixtures" / name)
        print(f"wrote {folder.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
