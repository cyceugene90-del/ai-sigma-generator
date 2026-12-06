"""Hostile or broken model output must never hang, crash or blow up the benchmark.

Every rule the scorer reads comes from an LLM, so it is untrusted input. Each case here
was found by stress-testing and must finish quickly with a clear error.
"""

import csv
import time

import pytest
import yaml

from sigmagen.cli import csv_safe, main
from sigmagen.scenarios import load_scenarios
from sigmagen.scoring import MAX_REPLY_CHARS, score_rule

SCEN = {s.id: s for s in load_scenarios()}["win_encoded_powershell"]
SLOW = 5.0  # seconds; every case should take well under this


def timed(reply, scenario=SCEN):
    start = time.monotonic()
    score, _ = score_rule(reply, scenario)
    elapsed = time.monotonic() - start
    assert elapsed < SLOW, f"took {elapsed:.1f}s"
    return score


def test_catastrophic_regex_is_cut_off():
    rule = "detection:\n  s:\n    CommandLine|re: '(x+x+)+y'\n  condition: s\n"
    scenario = SCEN.__class__(**{**SCEN.__dict__, "match_events": ({"CommandLine": "x" * 5000},)})
    score = timed(rule, scenario)
    assert not score.evaluated and "regex took longer" in score.eval_error


def test_yaml_alias_bomb_is_rejected():
    lines = ["title: bomb", "a: &a [x,x,x,x,x,x,x,x,x,x]"]
    prev = "a"
    for n in "bcdefgh":
        lines.append(f"{n}: &{n} [" + ",".join([f"*{prev}"] * 10) + "]")
        prev = n
    lines.append(f"detection: {{s: {{CommandLine: *{prev}}}, condition: s}}")
    score = timed("\n".join(lines))
    assert not score.valid_yaml and "aliases are not allowed" in score.error


def test_oversized_reply_is_rejected():
    score = timed("title: x\n" + "# pad\n" * (MAX_REPLY_CHARS // 5) + "detection: {s: {Image: x}, condition: s}\n")
    assert score.error.startswith("reply too large")


def test_deep_nesting_does_not_crash():
    score = timed("detection:\n  s: " + "[" * 5000 + "]" * 5000 + "\n  condition: s\n")
    assert not score.valid_yaml


@pytest.mark.parametrize("detection", [
    "[1, 2, 3]",
    "{s: {Image: x}, condition: 5}",
    "{s: {Image: x}, condition: 's and ( or not'}",
    "{s: {Image: {a: b}}, condition: s}",
    "{s: {1: x}, condition: s}",
    "{s: {Image: [[a], [b]]}, condition: s}",
    "{s: {CommandLine|re: '([a-'}, condition: s}",
    "{s: {Image: x}, condition: '" + "not " * 3000 + "s'}",
    "{s: {Image: x}, condition: '" + "(" * 2000 + "s" + ")" * 2000 + "'}",
])
def test_malformed_detection_is_reported_not_raised(detection):
    score = timed(f"title: x\ndetection: {detection}\n")
    assert score.valid_yaml and not score.detection_correct


def test_binary_garbage():
    score = timed("\x00\x01\x02\xff title: \x1b[31m")
    assert not score.valid_yaml


def test_csv_formula_injection_is_neutralised():
    row = {"model": "m", "unknown_fields": "=HYPERLINK(\"http://evil\")", "error": "+cmd", "scenario": "-x"}
    safe = csv_safe(row)
    assert safe["unknown_fields"].startswith("'=") and safe["error"].startswith("'+")
    assert safe["scenario"] == "'-x"


def test_run_survives_hostile_field_names(tmp_path, monkeypatch):
    """A rule whose field name is a spreadsheet formula ends up quoted in results.csv."""
    from sigmagen import providers

    evil = ("title: t\nlogsource: {category: process_creation, product: windows}\n"
            "detection: {s: {'=1+1': x}, condition: s}\n")
    monkeypatch.setattr(providers, "_mock", lambda cfg, system, prompt, sid: providers.Completion(evil, 0.0))
    cfg = tmp_path / "c.yaml"
    cfg.write_text(yaml.safe_dump({"runs": 1, "models": [{"name": "m", "provider": "mock", "model": "x"}]}))
    assert main(["run", "--config", str(cfg), "--results-dir", str(tmp_path / "out"),
                 "--scenarios", "win_certutil_download"]) == 0
    row = next(csv.DictReader(next((tmp_path / "out").iterdir()).joinpath("results.csv").open()))
    assert row["unknown_fields"].startswith("'=")
