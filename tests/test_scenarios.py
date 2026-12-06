"""Scenario files must be well-formed, and the reference rules must pass them.

If a reference rule fails its own scenario, the scenario's hidden events are wrong,
and every model would be scored unfairly.
"""

import re

import pytest

from sigmagen.providers import ModelConfig, complete
from sigmagen.scenarios import load_scenarios
from sigmagen.scoring import score_rule

SCENARIOS = load_scenarios()


def test_scenarios_exist():
    assert len(SCENARIOS) >= 10
    assert len({s.id for s in SCENARIOS}) == len(SCENARIOS)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
def test_scenario_is_well_formed(scenario):
    assert scenario.product in ("windows", "linux")
    assert len(scenario.description) > 40
    assert scenario.match_events and scenario.nomatch_events
    for tech in scenario.accepted_techniques:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", tech)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
def test_reference_rule_passes_its_scenario(scenario):
    reply = complete(ModelConfig(name="ref", provider="mock", model="perfect"), "", "", scenario.id)
    score, _ = score_rule(reply.text, scenario)
    assert score.valid_sigma, score.error
    assert score.technique_match == "exact"
    assert not score.unknown_fields
    assert score.fully_correct, f"{score.match_hit}/{score.match_total} hit, {score.false_positives} FP"
