"""Unit tests for the evaluator itself, so a bug in the harness can't hide a bad rule."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sigmagen.sigma_eval import SigmaEvalError, matches  # noqa: E402


def rule(detection: dict) -> dict:
    return {"detection": detection}


def test_exact_match_is_case_insensitive():
    r = rule({"sel": {"User": "Admin"}, "condition": "sel"})
    assert matches(r, {"User": "ADMIN"})
    assert not matches(r, {"User": "administrator"})


def test_cased_modifier():
    r = rule({"sel": {"User|cased": "Admin"}, "condition": "sel"})
    assert matches(r, {"User": "Admin"})
    assert not matches(r, {"User": "admin"})


def test_contains_startswith_endswith():
    r = rule({
        "a": {"F|contains": "mid"},
        "b": {"F|startswith": "pre"},
        "c": {"F|endswith": "end"},
        "condition": "a and b and c",
    })
    assert matches(r, {"F": "pre-mid-end"})
    assert not matches(r, {"F": "mid-pre-end"})


def test_value_list_is_or_unless_all():
    any_rule = rule({"s": {"F|contains": ["x", "y"]}, "condition": "s"})
    all_rule = rule({"s": {"F|contains|all": ["x", "y"]}, "condition": "s"})
    assert matches(any_rule, {"F": "x"})
    assert not matches(all_rule, {"F": "x"})
    assert matches(all_rule, {"F": "y then x"})


def test_list_of_maps_is_or():
    r = rule({"s": [{"A": "1"}, {"B": "2"}], "condition": "s"})
    assert matches(r, {"B": "2"})
    assert not matches(r, {"A": "2"})


def test_wildcards_and_escapes():
    r = rule({"s": {"F": "a*c?e"}, "condition": "s"})
    assert matches(r, {"F": "abbbcde"})
    literal = rule({"s": {"F": r"a\*b"}, "condition": "s"})
    assert matches(literal, {"F": "a*b"})
    assert not matches(literal, {"F": "axxb"})


def test_regex_modifier():
    r = rule({"s": {"F|re": r"^\d{3}$"}, "condition": "s"})
    assert matches(r, {"F": "123"})
    assert not matches(r, {"F": "1234"})


def test_missing_field_and_null():
    r = rule({"s": {"F": None}, "condition": "s"})
    assert matches(r, {})
    assert not matches(r, {"F": "x"})
    assert not matches(rule({"s": {"F": "x"}, "condition": "s"}), {})


def test_exists_modifier():
    r = rule({"s": {"F|exists": True}, "condition": "s"})
    assert matches(r, {"F": ""})
    assert not matches(r, {})


def test_condition_precedence_and_parentheses():
    d = {"a": {"A": "1"}, "b": {"B": "1"}, "c": {"C": "1"}}
    # "not" binds tighter than "and", which binds tighter than "or"
    assert matches(rule({**d, "condition": "a or b and c"}), {"A": "1"})
    assert not matches(rule({**d, "condition": "(a or b) and c"}), {"A": "1"})
    assert matches(rule({**d, "condition": "a and not b"}), {"A": "1"})
    assert not matches(rule({**d, "condition": "not a or b"}), {"A": "1"})


def test_of_quantifiers():
    d = {"sel_a": {"A": "1"}, "sel_b": {"B": "1"}, "filter": {"C": "1"}}
    assert matches(rule({**d, "condition": "1 of sel_*"}), {"B": "1"})
    assert not matches(rule({**d, "condition": "all of sel_*"}), {"B": "1"})
    assert matches(rule({**d, "condition": "all of sel_* and not filter"}), {"A": "1", "B": "1"})
    assert not matches(rule({**d, "condition": "all of them"}), {"A": "1", "B": "1"})


def test_unknown_identifier_and_modifier_raise():
    with pytest.raises(SigmaEvalError):
        matches(rule({"s": {"A": "1"}, "condition": "nope"}), {})
    with pytest.raises(SigmaEvalError):
        matches(rule({"s": {"A|base64": "1"}, "condition": "s"}), {})


def test_windash_modifier():
    r = rule({"s": {"F|windash|contains": " -enc "}, "condition": "s"})
    assert matches(r, {"F": "powershell /enc abc"})
    assert matches(r, {"F": "powershell –enc abc"})  # en dash
    assert not matches(r, {"F": "powershell -nop"})
