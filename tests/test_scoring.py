"""The scorer must recognise good rules and each common kind of LLM mistake."""

from sigmagen.providers import _mutate
from sigmagen.scenarios import load_scenarios
from sigmagen.scoring import extract_rule, score_rule

SCEN = {s.id: s for s in load_scenarios()}
CERTUTIL = SCEN["win_certutil_download"]
GOOD = """title: Certutil download
id: 3f1c2a4e-8b7d-4c6e-9f0a-1b2c3d4e5f60
status: experimental
description: test
author: test
date: 2026-12-06
tags:
  - attack.command-and-control
  - attack.t1105
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains:
      - 'urlcache'
      - 'verifyctl'
  url:
    CommandLine|contains: 'http'
  condition: selection and url
falsepositives:
  - none
level: high
"""


def test_extract_plain_fenced_and_thinking():
    assert extract_rule(GOOD).startswith("title:")
    assert extract_rule("Here you go:\n```yaml\n" + GOOD + "```\nThanks").startswith("title:")
    assert extract_rule("<think>hmm ```yaml\nnope: 1\n```</think>\n" + GOOD).startswith("title:")
    assert extract_rule("Rule below\n\n" + GOOD).startswith("title:")
    assert extract_rule("   ") is None


def test_good_rule_is_fully_correct():
    score, _ = score_rule(GOOD, CERTUTIL)
    assert score.valid_sigma and score.fully_correct
    assert score.technique_match == "exact"
    assert score.recall == 1.0


def test_markdown_wrapped_rule_still_passes():
    score, _ = score_rule(_mutate(GOOD, 0), CERTUTIL)
    assert score.fully_correct


def test_wrong_field_names_flagged_and_miss():
    score, _ = score_rule(_mutate(GOOD, 1), CERTUTIL)
    assert "ProcessCommandLine" in score.unknown_fields
    assert not score.fully_correct


def test_missing_condition_is_invalid_sigma():
    score, _ = score_rule(_mutate(GOOD, 2), CERTUTIL)
    assert score.valid_yaml and not score.valid_sigma
    assert score.error.startswith("invalid Sigma")


def test_wrong_technique_tag():
    score, _ = score_rule(_mutate(GOOD, 3), CERTUTIL)
    assert score.technique_match == "none"


def test_parent_technique_counts_as_parent():
    score, _ = score_rule(GOOD.replace("attack.t1105", "attack.t1105.001"), CERTUTIL)
    assert score.technique_match == "parent"


def test_broken_yaml():
    score, _ = score_rule(_mutate(GOOD, 5), CERTUTIL)
    assert not score.valid_yaml and score.error.startswith("invalid YAML")


def test_overly_broad_rule_has_false_positives():
    # alerts on any certutil run, a classic over-broad LLM rule
    broad = GOOD.replace("condition: selection and url", "condition: broad").replace(
        "  url:", "  broad:\n    Image|endswith: 'certutil.exe'\n  url:"
    )
    score, _ = score_rule(broad, CERTUTIL)
    assert score.valid_sigma and score.false_positives > 0


def test_unsupported_modifier_is_reported_not_failed():
    rule = GOOD.replace("CommandLine|contains: 'http'", "CommandLine|base64offset|contains: 'http'")
    score, _ = score_rule(rule, CERTUTIL)
    assert score.valid_sigma and score.harness_unsupported
    assert score.recall is None


def test_metadata_only_failure_still_scores_detection_logic():
    bad_id = GOOD.replace("id: 3f1c2a4e-8b7d-4c6e-9f0a-1b2c3d4e5f60", "id: certutil-download-001")
    score, _ = score_rule(bad_id, CERTUTIL)
    assert not score.valid_sigma and "SigmaIdentifierError" in score.error
    assert score.evaluated and score.detection_correct
    assert not score.fully_correct
    assert score.recall == 1.0


def test_invalid_level_and_status_are_metadata_only():
    for old, new in [("level: high", "level: severe"), ("status: experimental", "status: production")]:
        score, _ = score_rule(GOOD.replace(old, new), CERTUTIL)
        assert not score.valid_sigma and score.detection_correct and not score.fully_correct


def test_missing_condition_is_not_evaluated():
    score, _ = score_rule(_mutate(GOOD, 2), CERTUTIL)
    assert not score.evaluated and score.eval_error.startswith("no detection")
    assert score.recall is None


def test_duplicate_keys_are_flagged():
    """Real Qwen2.5-Coder output: the second key silently replaces the first."""
    rule = GOOD.replace("""  url:
    CommandLine|contains: 'http'""", """  url:
    CommandLine|contains: 'http://'
    CommandLine|contains: 'https://'""")
    score, _ = score_rule(rule, CERTUTIL)
    assert score.duplicate_keys == "CommandLine|contains"
    assert score.match_hit == 1 and not score.detection_correct  # misses the http:// event


def test_guided_prompt_has_no_concrete_technique_example():
    """Small models copy example values from prompts (seen in the 2026-12-06 run)."""
    import re

    from sigmagen.prompts import build_prompt
    from sigmagen.scenarios import load_scenarios

    for scenario in load_scenarios():
        prompt = build_prompt(scenario, "guided")
        assert not re.search(r"attack\.t\d{4}", prompt), "prompt leaks a concrete ATT&CK technique ID"
