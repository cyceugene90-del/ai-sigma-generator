"""Prompt styles. Compare them with --prompt to see how much guidance changes rule quality.

basic   - the attack description and nothing else (how most people would ask)
guided  - adds the log schema, output format and Sigma conventions the rule must follow
"""

from __future__ import annotations

from .scenarios import Scenario

SYSTEM_PROMPT = (
    "You are a detection engineer. You write Sigma detection rules. "
    "Reply with exactly one Sigma rule in YAML and nothing else."
)

FIELD_SCHEMAS = {
    "windows": (
        "Windows process creation events (Sysmon Event ID 1). Available fields: "
        "Image (full path of the new process), OriginalFileName (name from the PE header), "
        "CommandLine, ParentImage, ParentCommandLine, User, CurrentDirectory."
    ),
    "linux": (
        "Linux process creation events (auditd / Sysmon for Linux). Available fields: "
        "Image (full path of the new process), CommandLine, ParentImage, User, CurrentDirectory."
    ),
}

GUIDED_RULES = """Requirements:
- Output a single Sigma rule in YAML. No Markdown fences and no explanation.
- logsource must be: category: process_creation, product: {product}
- Use only the field names listed above.
- Include: title, id (a random UUID v4), status: experimental, description, author, date (YYYY-MM-DD),
  tags (the MITRE ATT&CK tactic and technique that fit this attack, written as attack.<tactic-name>
  and attack.t<technique-number>), logsource, detection (with a condition), falsepositives and level.
- Matching is case-insensitive. Use modifiers such as |contains, |endswith, |startswith, |all, |re.
- Be specific enough to avoid obvious false positives on normal administrative use."""

PROMPT_STYLES = ("basic", "guided")


def build_prompt(scenario: Scenario, style: str) -> str:
    if style == "basic":
        return f"Write a Sigma rule for this detection:\n\n{scenario.description}"
    if style == "guided":
        return (
            f"Write a Sigma rule for this detection:\n\n{scenario.description}\n\n"
            f"Log source: {FIELD_SCHEMAS[scenario.product]}\n\n"
            + GUIDED_RULES.format(product=scenario.product)
        )
    raise ValueError(f"unknown prompt style {style!r}; choose from {PROMPT_STYLES}")
