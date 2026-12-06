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
    """Why a rule is not fully correct (empty string if it is)."""
    if row["status"] != "ok":
        return "API / provider error"
    err, eval_err = row["error"], row.get("eval_error", "")
    if err.startswith("empty reply"):
        return "Empty reply"
    if err.startswith("invalid YAML") or err.startswith("reply is not"):
        return "Invalid YAML"
    if not _truthy(row.get("evaluated", "")):
        if eval_err.startswith("no detection"):
            return "No detection section or condition"
        if eval_err.startswith("not evaluated"):
            return "Uses features the harness can't evaluate"
        return "Malformed detection logic"
    if not _truthy(row.get("detection_correct", "")):
        if row.get("duplicate_keys"):
            return "Duplicate YAML keys (a condition was silently dropped)"
        if row["unknown_fields"]:
            return "Wrong field names (not in the log source)"
        if int(row["match_hit"] or 0) < int(row["match_total"] or 0):
            return "Misses attack events"
        return "False positives on benign events"
    if not _truthy(row["valid_sigma"]):
        return "Detection works, but fails strict Sigma validation"
    return ""


def _sigma_error_type(row: dict) -> str:
    err = row["error"]
    if not err.startswith("invalid Sigma"):
        return ""
    return err.split(":")[1].strip() if ":" in err else err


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
        "| Model | Valid YAML | Strictly valid Sigma | Correct ATT&CK | Avg recall | Rules with FPs | **Detection logic correct** | **Fully correct** | Median latency | Tokens out | Est. cost |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for model, rs in by_model.items():
        n = len(rs)
        valid = [r for r in rs if _truthy(r["valid_sigma"])]
        evaluated = [r for r in rs if _truthy(r.get("evaluated", r["valid_sigma"]))]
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
            f"| {_pct(sum(int(r['false_positives'] or 0) > 0 for r in evaluated), len(evaluated))} "
            f"| **{_pct(sum(_truthy(r.get('detection_correct', r['fully_correct'])) for r in rs), n)}** "
            f"| **{_pct(sum(_truthy(r['fully_correct']) for r in rs), n)}** "
            f"| {'–' if not latencies else f'{statistics.median(latencies):.1f}s'} "
            f"| {tokens:,} "
            f"| {'–' if not costs else f'${sum(costs):.4f}'} |"
        )
    out += [
        "",
        "*Detection logic correct* = the rule's detection logic catches every hidden attack event with no "
        "false positives on the hidden benign events. *Fully correct* = that, **and** the rule passes strict "
        "pySigma validation, so it would load into a Sigma toolchain as-is. *Correct ATT&CK* counts exact "
        "technique matches only. *Avg recall* and *Rules with FPs* cover rules whose logic could be evaluated.",
        "",
        "## Detection logic by scenario",
        "",
        "✅ logic correct in every run · 🟡 correct in some runs · ❌ never correct",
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
            ok = sum(_truthy(r.get("detection_correct", r["fully_correct"])) for r in rs)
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

    sigma_errs = {m: Counter(t for r in by_model[m] if (t := _sigma_error_type(r))) for m in models}
    if any(sigma_errs.values()):
        out += ["", "## Why strict Sigma validation failed", "", "| Model | pySigma error | Count |", "|---|---|---|"]
        for m in models:
            for typ, cnt in sigma_errs[m].most_common():
                out.append(f"| `{m}` | {typ} | {cnt} |")

    out += [
        "",
        "Every generated rule is saved under `responses/` in this run folder, so you can read the "
        "model's exact output for any row in `results.csv`.",
        "",
    ]
    return "\n".join(out)
