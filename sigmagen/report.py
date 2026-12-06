"""Turn results.csv into a Markdown report."""

from __future__ import annotations

import csv
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path


def _pct(n: int, d: int) -> str:
    return "–" if d == 0 else f"{100 * n / d:.0f}%"


def _truthy(v: str) -> bool:
    return str(v).lower() == "true"


def _error_category(row: dict) -> str:
    if row["status"] != "ok":
        return "API / provider error"
    err = row["error"]
    if err.startswith("empty reply"):
        return "Empty reply"
    if err.startswith("invalid YAML") or err.startswith("reply is not"):
        return "Invalid YAML"
    if err.startswith("invalid Sigma"):
        return "Invalid Sigma"
    if err.startswith("not evaluated"):
        return "Uses features the harness can't evaluate"
    if row["unknown_fields"]:
        return "Uses fields not in the log source"
    if int(row["match_hit"] or 0) < int(row["match_total"] or 0):
        return "Misses attack events"
    if int(row["false_positives"] or 0) > 0:
        return "False positives"
    return ""


def build_report(run_dir: Path) -> str:
    rows = list(csv.DictReader((run_dir / "results.csv").open(encoding="utf-8")))
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    by_model: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_model[r["model"]].append(r)

    out = [
        "# AI Sigma Generator: results",
        "",
        f"- **Run:** `{run_dir.name}`  ",
        f"- **Prompt style:** `{meta['prompt']}` · **Runs per scenario:** {meta['runs']} · "
        f"**Scenarios:** {len(meta['scenarios'])} · **Temperature:** {meta.get('temperature')}",
        "- **Models:** " + ", ".join(f"`{m['name']}` ({m['provider']}{': ' + m['model'] if m.get('model') else ''})" for m in meta["models"]),
        "",
    ]
    if any(m["provider"] == "mock" for m in meta["models"]):
        out += [
            "> ⚠️ `mock-*` models are canned offline responses used to test the pipeline. "
            "They are **not** real LLM results.",
            "",
        ]

    out += [
        "## Summary",
        "",
        "| Model | Valid YAML | Valid Sigma | Correct ATT&CK | Avg recall | Rules with FPs | **Fully correct** | Median latency | Tokens out | Est. cost |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for model, rs in by_model.items():
        n = len(rs)
        valid = [r for r in rs if _truthy(r["valid_sigma"])]
        recalls = [float(r["recall"]) for r in rs if r["recall"] not in ("", None)]
        latencies = [float(r["latency_s"]) for r in rs if r["latency_s"]]
        tokens = sum(int(r["output_tokens"]) for r in rs if r["output_tokens"])
        costs = [float(r["cost_usd"]) for r in rs if r["cost_usd"]]
        out.append(
            f"| `{model}` "
            f"| {_pct(sum(_truthy(r['valid_yaml']) for r in rs), n)} "
            f"| {_pct(len(valid), n)} "
            f"| {_pct(sum(r['technique_match'] == 'exact' for r in rs), n)} "
            f"| {'–' if not recalls else f'{100 * statistics.mean(recalls):.0f}%'} "
            f"| {_pct(sum(int(r['false_positives'] or 0) > 0 for r in valid), len(valid))} "
            f"| **{_pct(sum(_truthy(r['fully_correct']) for r in rs), n)}** "
            f"| {'–' if not latencies else f'{statistics.median(latencies):.1f}s'} "
            f"| {tokens:,} "
            f"| {'–' if not costs else f'${sum(costs):.4f}'} |"
        )
    out += [
        "",
        "*Fully correct* = valid Sigma that detects every hidden attack event with no false positives on "
        "the hidden benign events. *Correct ATT&CK* counts exact technique matches only. "
        "*Rules with FPs* is a share of valid rules.",
        "",
        "## Results by scenario",
        "",
        "✅ fully correct in every run · 🟡 correct in some runs · ❌ never correct",
        "",
    ]
    scenarios = meta["scenarios"]
    models = list(by_model)
    out.append("| Scenario | " + " | ".join(f"`{m}`" for m in models) + " |")
    out.append("|---|" + "---|" * len(models))
    for sid in scenarios:
        cells = []
        for m in models:
            rs = [r for r in by_model[m] if r["scenario"] == sid]
            ok = sum(_truthy(r["fully_correct"]) for r in rs)
            icon = "✅" if rs and ok == len(rs) else ("🟡" if ok else "❌")
            cells.append(f"{icon} {ok}/{len(rs)}")
        out.append(f"| {sid} | " + " | ".join(cells) + " |")

    out += ["", "## Why rules failed", "", "| Model | Failure | Count |", "|---|---|---|"]
    any_fail = False
    for m in models:
        counts = Counter(c for r in by_model[m] if (c := _error_category(r)))
        for cat, cnt in counts.most_common():
            any_fail = True
            out.append(f"| `{m}` | {cat} | {cnt} |")
    if not any_fail:
        out.append("| – | No failures | – |")

    out += [
        "",
        "Every generated rule is saved under `responses/` in this run folder, so you can read the "
        "model's exact output for any row in `results.csv`.",
        "",
    ]
    return "\n".join(out)
