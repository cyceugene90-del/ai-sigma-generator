"""Score one generated rule against one scenario.

Checks, in order (later checks are skipped when an earlier one makes them impossible):
  1. extract   - a YAML rule could be pulled out of the model's reply
  2. yaml      - it parses as a YAML mapping
  3. sigma     - pySigma accepts it AND can convert it to a Splunk query
  4. fields    - every field it uses exists in the scenario's log schema
  5. technique - its ATT&CK tags include an accepted technique (exact or parent)
  6. detection - recall on hidden attack events, false positives on hidden benign events

Steps 3 and 6 are scored independently. pySigma rejects a whole rule over metadata
alone (an id that is not a UUID, an unknown status or level), so the detection logic is
still run against the events when strict validation fails. That separates "the rule
would not load into a Sigma toolchain" from "the detection idea is wrong".

  detection_correct - the detection logic catches every attack event, no false positives
  fully_correct     - detection_correct AND strictly valid Sigma (ready to deploy)
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

import yaml
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection

from .scenarios import Scenario
from .sigma_eval import MalformedRuleError, SigmaEvalError, matches

# Limits for untrusted model output. Real Sigma rules are a few KB, never use YAML
# anchors/aliases, and are only a few levels deep.
MAX_REPLY_CHARS = 64_000
MAX_DEPTH = 12


class _NoAliasLoader(yaml.SafeLoader):
    """SafeLoader that refuses anchors/aliases, so a 'billion laughs' YAML bomb can't expand.

    It also records duplicate mapping keys. YAML silently keeps only the last value, so a
    rule that repeats `CommandLine|contains:` loses one of its conditions without any error.
    """

    def __init__(self, stream):
        super().__init__(stream)
        self.duplicate_keys: list[str] = []

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = getattr(key_node, "value", None)
            if isinstance(key, str):
                if key in seen and key not in self.duplicate_keys:
                    self.duplicate_keys.append(key)
                seen.add(key)
        return super().construct_mapping(node, deep=deep)

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.composer.ComposerError(
                None, None, "YAML aliases are not allowed in a Sigma rule", self.peek_event().start_mark
            )
        return super().compose_node(parent, index)


def _depth(node, level: int = 0) -> int:
    if level > MAX_DEPTH:
        return level
    if isinstance(node, dict):
        return max((_depth(v, level + 1) for v in node.values()), default=level)
    if isinstance(node, list):
        return max((_depth(v, level + 1) for v in node), default=level)
    return level

ALLOWED_FIELDS = {
    "windows": {"Image", "OriginalFileName", "CommandLine", "ParentImage", "ParentCommandLine", "User", "CurrentDirectory"},
    "linux": {"Image", "CommandLine", "ParentImage", "User", "CurrentDirectory"},
}
FENCE = re.compile(r"```(?:ya?ml|sigma)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
THINK = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
TECH_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


@dataclass
class Score:
    extracted: bool = False
    valid_yaml: bool = False
    valid_sigma: bool = False
    unknown_fields: str = ""
    duplicate_keys: str = ""
    technique_match: str = "none"  # exact | parent | none
    match_total: int = 0
    match_hit: int = 0
    nomatch_total: int = 0
    false_positives: int = 0
    harness_unsupported: bool = False
    evaluated: bool = False
    detection_correct: bool = False
    fully_correct: bool = False
    error: str = ""
    eval_error: str = ""

    @property
    def recall(self) -> float | None:
        if not self.evaluated or not self.match_total:
            return None
        return self.match_hit / self.match_total

    def to_row(self) -> dict:
        row = asdict(self)
        row["recall"] = "" if self.recall is None else round(self.recall, 3)
        return row


def extract_rule(text: str) -> str | None:
    """Pull the YAML rule out of a model reply (handles Markdown fences and <think> blocks)."""
    if not text or not text.strip():
        return None
    text = THINK.sub("", text)
    fenced = FENCE.findall(text)
    if fenced:
        for block in fenced:
            if "detection" in block:
                return block.strip() + "\n"
        return fenced[0].strip() + "\n"
    # No fences: start at the first top-level "title:" (or "detection:") line.
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(r"^(title|detection)\s*:", line):
            return "\n".join(lines[i:]).strip() + "\n"
    return text.strip() + "\n"


def _fields_used(detection: dict) -> set[str]:
    fields: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                fields.add(str(key).split("|")[0])
                walk_values(value)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict):
                    walk(item)

    def walk_values(value):
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    walk(item)

    for name, search in detection.items():
        if name != "condition":
            walk(search)
    return fields


def _technique_match(tags: list, accepted: tuple[str, ...]) -> str:
    found = [m.group(1).upper() for t in tags if isinstance(t, str) and (m := TECH_TAG.match(t.strip()))]
    if any(t in accepted for t in found):
        return "exact"
    parents = {a.split(".")[0] for a in accepted}
    if any(t.split(".")[0] in parents for t in found):
        return "parent"
    return "none"


def score_rule(reply: str, scenario: Scenario) -> tuple[Score, str | None]:
    score = Score(match_total=len(scenario.match_events), nomatch_total=len(scenario.nomatch_events))
    rule_text = extract_rule(reply)
    if rule_text is None:
        score.error = "empty reply"
        return score, None
    if len(rule_text) > MAX_REPLY_CHARS:
        score.error = f"reply too large ({len(rule_text):,} characters)"
        return score, rule_text[:2000]
    score.extracted = True

    try:
        # _NoAliasLoader extends yaml.SafeLoader (no Python object construction) and also refuses aliases.
        loader = _NoAliasLoader(rule_text)  # nosemgrep
        try:
            docs = []
            while loader.check_data():
                doc = loader.get_data()
                if doc is not None:
                    docs.append(doc)
        finally:
            loader.dispose()
        score.duplicate_keys = ",".join(loader.duplicate_keys)
    except yaml.YAMLError as exc:
        score.error = f"invalid YAML: {str(exc).splitlines()[0][:160]}"
        return score, rule_text
    except (RecursionError, MemoryError, ValueError, TypeError) as exc:
        score.error = f"invalid YAML: {type(exc).__name__}"
        return score, rule_text
    if not docs or not isinstance(docs[0], dict):
        score.error = "reply is not a YAML mapping"
        return score, rule_text
    rule = docs[0]
    if _depth(rule) > MAX_DEPTH:
        score.error = f"invalid YAML: nested deeper than {MAX_DEPTH} levels"
        return score, rule_text
    score.valid_yaml = True

    score.technique_match = _technique_match(rule.get("tags") or [], scenario.accepted_techniques)

    detection = rule.get("detection")
    if isinstance(detection, dict):
        unknown = sorted(_fields_used(detection) - ALLOWED_FIELDS[scenario.product])
        score.unknown_fields = ",".join(unknown)

    try:
        first_doc = yaml.safe_dump(rule, sort_keys=False)
        collection = SigmaCollection.from_yaml(first_doc)
        SplunkBackend().convert(collection)
        score.valid_sigma = True
    except Exception as exc:  # pySigma raises many exception types
        msg = str(exc).splitlines()[0][:160] if str(exc) else ""
        score.error = f"invalid Sigma: {type(exc).__name__}: {msg}"

    # Run the detection logic against the hidden events, even if strict validation failed.
    if not isinstance(detection, dict) or "condition" not in detection:
        score.eval_error = "no detection section with a condition"
        return score, rule_text
    try:
        score.match_hit = sum(matches(rule, e) for e in scenario.match_events)
        score.false_positives = sum(matches(rule, e) for e in scenario.nomatch_events)
        score.evaluated = True
    except MalformedRuleError as exc:
        score.eval_error = f"malformed detection: {exc}"
        return score, rule_text
    except SigmaEvalError as exc:
        score.harness_unsupported = score.valid_sigma
        score.eval_error = f"not evaluated: {exc}"
        return score, rule_text
    except Exception as exc:  # malformed detection the evaluator can't walk (incl. RecursionError)
        score.eval_error = f"malformed detection: {type(exc).__name__}: {str(exc)[:120]}"
        return score, rule_text

    score.detection_correct = score.match_hit == score.match_total and score.false_positives == 0
    score.fully_correct = score.detection_correct and score.valid_sigma
    return score, rule_text
