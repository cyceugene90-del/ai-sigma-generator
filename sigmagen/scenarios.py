"""Load attack scenarios.

Each scenario file holds:
  description          what the LLM is asked to detect (the only part the model sees)
  accepted_techniques  ATT&CK technique IDs that count as a correct mapping
  events.match         hidden events the rule must detect
  events.nomatch       hidden benign look-alikes the rule must ignore
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

SCENARIO_DIR = Path(__file__).resolve().parent.parent / "scenarios"


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    product: str
    description: str
    accepted_techniques: tuple[str, ...]
    match_events: tuple[dict, ...]
    nomatch_events: tuple[dict, ...]


def load_scenarios(directory: Path = SCENARIO_DIR, only: list[str] | None = None) -> list[Scenario]:
    scenarios = []
    for path in sorted(directory.glob("*.yml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if only and raw["id"] not in only:
            continue
        scenarios.append(
            Scenario(
                id=raw["id"],
                title=raw["title"],
                product=raw["product"],
                description=" ".join(raw["description"].split()),
                accepted_techniques=tuple(t.upper() for t in raw["accepted_techniques"]),
                match_events=tuple(raw["events"]["match"]),
                nomatch_events=tuple(raw["events"]["nomatch"]),
            )
        )
    if only:
        missing = set(only) - {s.id for s in scenarios}
        if missing:
            raise ValueError(f"unknown scenario id(s): {', '.join(sorted(missing))}")
    return scenarios
