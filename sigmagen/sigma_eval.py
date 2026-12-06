"""A small Sigma rule evaluator for unit-testing detections against sample events.

It covers the subset of the Sigma specification that this repo uses:

* field modifiers: contains, startswith, endswith, all, re, cased, exists, windash
* Sigma wildcards (* and ?) and backslash escaping in plain values
* lists of values (OR, or AND with |all) and lists of maps (OR)
* conditions with and / or / not, parentheses, "1 of x*", "all of x*",
  "1 of them" and "all of them"

Matching is case-insensitive unless the |cased modifier is used, as the Sigma
specification requires. Events are flat dicts such as {"Image": "...", "CommandLine": "..."}.

This is a test harness, not a SIEM backend. For production queries, convert the rules
with pySigma (see scripts/convert.py).
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

import regex
import yaml

# Rules may come from an LLM, so a |re pattern is untrusted input. The `regex` engine is
# far less prone to catastrophic backtracking than `re`, and the timeout bounds it anyway.
REGEX_TIMEOUT_S = 0.5

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cased", "exists", "windash"}
WINDASH_CHARS = ["-", "/", "\u2013", "\u2014", "\u2015"]


class SigmaEvalError(ValueError):
    """Raised when a rule uses a feature this evaluator does not support."""


class MalformedRuleError(ValueError):
    """Raised when a rule's detection section is structurally broken."""


# --------------------------------------------------------------------------- values


def _sigma_value_to_regex(value: str, mode: str) -> str:
    """Turn a Sigma string (with * ? wildcards and \\ escapes) into a regex."""
    out: list[str] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    body = "".join(out)
    if mode == "contains":
        return f".*{body}.*"
    if mode == "startswith":
        return f"{body}.*"
    if mode == "endswith":
        return f".*{body}"
    return body


def _match_value(field_value: Any, expected: Any, modifiers: list[str]) -> bool:
    if isinstance(expected, (dict, list)):
        raise MalformedRuleError("field values must be scalars (string, number, bool or null)")
    if "exists" in modifiers:
        return (field_value is not None) == bool(expected)
    if expected is None:
        return field_value is None
    if field_value is None:
        return False

    actual = str(field_value)
    flags = re.DOTALL
    if "cased" not in modifiers:
        flags |= re.IGNORECASE

    if "re" in modifiers:
        # Sigma regexes are case-sensitive unless the rule says otherwise.
        try:
            return regex.search(str(expected), actual, regex.DOTALL | regex.V0, timeout=REGEX_TIMEOUT_S) is not None
        except TimeoutError as exc:
            raise MalformedRuleError(f"regex took longer than {REGEX_TIMEOUT_S}s (catastrophic backtracking)") from exc
        except regex.error as exc:
            raise MalformedRuleError(f"invalid regex: {exc}") from exc

    mode = "exact"
    for m in ("contains", "startswith", "endswith"):
        if m in modifiers:
            mode = m
    if isinstance(expected, (int, float, bool)):
        expected = str(expected).lower() if isinstance(expected, bool) else str(expected)
    pattern = _sigma_value_to_regex(str(expected), mode)
    return re.fullmatch(pattern, actual, flags) is not None


def _match_field(event: dict, key: str, expected: Any) -> bool:
    if not isinstance(key, str):
        raise MalformedRuleError(f"field name {key!r} is not a string")
    name, *modifiers = key.split("|")
    unknown = set(modifiers) - SUPPORTED_MODIFIERS
    if unknown:
        raise SigmaEvalError(f"unsupported modifier(s) {sorted(unknown)} on field {name!r}")

    field_value = event.get(name)
    values = expected if isinstance(expected, list) else [expected]
    if "windash" in modifiers:
        # each value matches if any of its dash variants (-, /, en dash, ...) matches
        def one(v):
            if not isinstance(v, str) or "-" not in v:
                return _match_value(field_value, v, modifiers)
            return any(_match_value(field_value, v.replace("-", d), modifiers) for d in WINDASH_CHARS)
        results = (one(v) for v in values)
    else:
        results = (_match_value(field_value, v, modifiers) for v in values)
    return all(results) if "all" in modifiers else any(results)


def _match_search(event: dict, search: Any) -> bool:
    """A search identifier is a map (AND of fields) or a list of maps (OR)."""
    if isinstance(search, dict):
        return all(_match_field(event, k, v) for k, v in search.items())
    if isinstance(search, list) and all(isinstance(item, dict) for item in search):
        return any(_match_search(event, item) for item in search)
    raise SigmaEvalError("keyword (field-less) searches are not supported by this evaluator")


# ------------------------------------------------------------------------ condition

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    condition = condition.strip()
    while pos < len(condition):
        m = _TOKEN_RE.match(condition, pos)
        if not m:
            raise SigmaEvalError(f"cannot parse condition near: {condition[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _ConditionParser:
    """Recursive descent: or-expr > and-expr > not-expr > atom."""

    def __init__(self, tokens: list[str], results: dict[str, bool]):
        self.tokens = tokens
        self.pos = 0
        self.results = results

    def _peek(self) -> str | None:
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        value = self._or()
        if self.pos != len(self.tokens):
            raise SigmaEvalError(f"unexpected token {self.tokens[self.pos]!r} in condition")
        return value

    def _or(self) -> bool:
        value = self._and()
        while self._peek() == "or":
            self._take()
            rhs = self._and()
            value = value or rhs
        return value

    def _and(self) -> bool:
        value = self._not()
        while self._peek() == "and":
            self._take()
            rhs = self._not()
            value = value and rhs
        return value

    def _not(self) -> bool:
        if self._peek() == "not":
            self._take()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        tok = self._peek()
        if tok is None:
            raise SigmaEvalError("condition ended unexpectedly")
        if tok == "(":
            self._take()
            value = self._or()
            if self._peek() != ")":
                raise SigmaEvalError("missing closing parenthesis in condition")
            self._take()
            return value
        if tok in ("1", "all", "any") and self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1].lower() == "of":
            quantifier = self._take().lower()
            self._take()  # "of"
            target = self._take()
            names = self._resolve(target)
            values = [self.results[n] for n in names]
            return all(values) if quantifier == "all" else any(values)
        name = self._take()
        if name not in self.results:
            raise SigmaEvalError(f"condition refers to unknown search identifier {name!r}")
        return self.results[name]

    def _resolve(self, target: str) -> list[str]:
        if target.lower() == "them":
            names = [n for n in self.results if not n.startswith("_")]
        else:
            names = [n for n in self.results if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise SigmaEvalError(f"'{target}' does not match any search identifier")
        return names


# ---------------------------------------------------------------------------- rules


def load_rule(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def matches(rule: dict, event: dict) -> bool:
    """Return True if the event triggers the rule."""
    if not isinstance(rule.get("detection"), dict):
        raise MalformedRuleError("detection must be a mapping")
    detection = dict(rule["detection"])
    condition = detection.pop("condition", None)
    conditions = condition if isinstance(condition, list) else [condition]
    if not conditions or not all(isinstance(c, str) and c.strip() for c in conditions):
        raise MalformedRuleError("condition must be a non-empty string")
    results = {name: _match_search(event, search) for name, search in detection.items()}
    return any(_ConditionParser(_tokenize(c), results).parse() for c in conditions)
