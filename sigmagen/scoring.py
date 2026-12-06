"""Score one generated rule against one scenario.

Checks, in order (later checks are skipped when an earlier one makes them impossible):
  1. extract   - a YAML rule could be pulled out of the model's reply
  2. yaml      - it parses as a YAML mapping
  3. sigma     - pySigma accepts it AND can convert it to a Splunk query
  4. fields    - every field it uses exists in the scenario's log schema
  5. technique - its ATT&CK tags include an accepted technique (exact or parent)
  6. detection - recall on hidden attack events, false positives on hidden benign events

A rule is "fully correct" when it is valid Sigma, catches every attack event and
raises no false positives.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

import yaml
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection

from .scenarios import Scenario
from .sigma_eval import SigmaEvalError, matches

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
    technique_match: str = "none"  # exact | parent | none
    match_total: int = 0
    match_hit: int = 0
    nomatch_total: int = 0
    false_positives: int = 0
    harness_unsupported: bool = False
    fully_correct: bool = False
    error: str = ""

    @property
    def recall(self) -> float | None:
        if self.harness_unsupported or not self.valid_sigma or not self.match_total:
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
    score.extracted = True

    try:
        docs = [d for d in yaml.safe_load_all(rule_text) if d is not None]
    except yaml.YAMLError as exc:
        score.error = f"invalid YAML: {str(exc).splitlines()[0]}"
        return score, rule_text
    if not docs or not isinstance(docs[0], dict):
        score.error = "reply is not a YAML mapping"
        return score, rule_text
    rule = docs[0]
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
        score.error = f"invalid Sigma: {type(exc).__name__}: {str(exc).splitlines()[0][:160] if str(exc) else ''}"
        return score, rule_text

    try:
        score.match_hit = sum(matches(rule, e) for e in scenario.match_events)
        score.false_positives = sum(matches(rule, e) for e in scenario.nomatch_events)
    except SigmaEvalError as exc:
        score.harness_unsupported = True
        score.error = f"not evaluated (harness): {exc}"
        return score, rule_text

    score.fully_correct = score.match_hit == score.match_total and score.false_positives == 0
    return score, rule_text
