"""Programmatic heuristic checks for phishing indicators.

Each check module exposes a `run(parsed_email) -> list[CheckFinding]`
function. Findings are pure data: they carry a severity weight but no
opinion about the final verdict, which is decided later by scoring.py.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckFinding:
    """A single indicator discovered by a check, with its severity weight."""

    category: str
    name: str
    description: str
    severity: float  # contribution to the 0-100 risk score

    def __post_init__(self) -> None:
        if not 0 <= self.severity <= 100:
            raise ValueError(f"severity must be within [0, 100], got {self.severity}")
