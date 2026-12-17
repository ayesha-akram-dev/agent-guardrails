"""Shared helpers for the benchmarks."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def rule(title: str) -> None:
    print()
    print(title)
    print("-" * len(title))


def row(label: str, *cells: object) -> None:
    print(f"  {label:<38}" + "".join(f"  {str(c):>14}" for c in cells))
