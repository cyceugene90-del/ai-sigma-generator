"""Command line entry point.

  python -m sigmagen run [--config config.yaml] [--prompt guided] [--runs 3] [--scenarios a,b] [--models x,y]
  python -m sigmagen report results/<run-folder>
  python -m sigmagen merge <out-folder> <run-folder> <run-folder> ...
  python -m sigmagen rescore results/<run-folder>
  python -m sigmagen scenarios
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .prompts import PROMPT_STYLES, SYSTEM_PROMPT, build_prompt
from .providers import ModelConfig, ProviderError, complete
from .report import build_report
from .scenarios import load_scenarios
from .scoring import Score, score_rule

ROOT = Path(__file__).resolve().parent.parent
CSV_FIELDS = [
    "model", "scenario", "run", "status", "latency_s", "input_tokens", "output_tokens", "cost_usd",
    "extracted", "valid_yaml", "valid_sigma", "unknown_fields", "duplicate_keys", "technique_match", "match_total",
    "match_hit", "recall", "nomatch_total", "false_positives", "harness_unsupported", "evaluated",
    "detection_correct", "fully_correct", "error", "eval_error",
]


FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(row: dict) -> dict:
    """Stop model-generated text from running as a formula when results.csv is opened in Excel/Sheets."""
    out = {}
    for key in CSV_FIELDS:
        value = row.get(key, "")
        if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
            value = "'" + value
        out[key] = value
    return out


def load_dotenv(path: Path) -> None:
    """Minimal .env loader so API keys can live outside the shell history."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def safe_name(name: str) -> str:
    """Make a model name safe for folder names on every OS (e.g. 'gemma3:4b' -> 'gemma3-4b')."""
    return re.sub(r'[<>:"/\\|?*\s]+', "-", name).strip("-.") or "model"


def _one(cfg: ModelConfig, scenario, run: int, prompt_style: str, out_dir: Path) -> dict:
    prompt = build_prompt(scenario, prompt_style)
    row = {"model": cfg.name, "scenario": scenario.id, "run": run}
    try:
        completion = complete(cfg, SYSTEM_PROMPT, prompt, scenario.id)
    except ProviderError as exc:
        return {**row, **Score(error=str(exc)).to_row(), "status": "api_error"}

    try:
        score, _ = score_rule(completion.text, scenario)
    except Exception as exc:  # a scoring bug must not abort the whole benchmark
        score = Score(error=f"scoring error: {type(exc).__name__}: {str(exc)[:120]}")
    resp_dir = out_dir / "responses" / safe_name(cfg.name)
    resp_dir.mkdir(parents=True, exist_ok=True)
    (resp_dir / f"{scenario.id}_run{run}.txt").write_text(completion.text, encoding="utf-8")
    cost = cfg.cost(completion)
    return {
        **row,
        **score.to_row(),
        "status": "ok",
        "latency_s": round(completion.latency_s, 2),
        "input_tokens": completion.input_tokens if completion.input_tokens is not None else "",
        "output_tokens": completion.output_tokens if completion.output_tokens is not None else "",
        "cost_usd": "" if cost is None else round(cost, 6),
    }


def cmd_run(args) -> int:
    load_dotenv(ROOT / ".env")
    config = yaml.safe_load(Path(args.config).read_text(encoding="utf-8"))
    defaults = {k: v for k, v in config.items() if k not in ("models",)}
    models = [ModelConfig.from_dict(m, defaults) for m in config["models"]]
    if args.models:
        wanted = args.models.split(",")
        models = [m for m in models if m.name in wanted]
        if not models:
            print(f"No models named {wanted} in {args.config}")
            return 1
    prompt_style = args.prompt or config.get("prompt", "guided")
    runs = args.runs or config.get("runs", 1)
    scenarios = load_scenarios(only=args.scenarios.split(",") if args.scenarios else None)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_dir = Path(args.results_dir) / f"{stamp}_{prompt_style}"
    suffix = 1
    while out_dir.exists():  # two runs started in the same second
        suffix += 1
        out_dir = Path(args.results_dir) / f"{stamp}_{prompt_style}_{suffix}"
    out_dir.mkdir(parents=True)
    (out_dir / "run.json").write_text(
        json.dumps(
            {
                "started_utc": stamp,
                "prompt": prompt_style,
                "runs": runs,
                "temperature": config.get("temperature"),
                "scenarios": [s.id for s in scenarios],
                "models": [{"name": m.name, "provider": m.provider, "model": m.model} for m in models],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    jobs = [(m, s, r) for m in models for s in scenarios for r in range(1, runs + 1)]
    print(f"Running {len(jobs)} generations ({len(models)} models × {len(scenarios)} scenarios × {runs} runs)…")
    rows: list[dict] = []
    workers = max(1, int(config.get("concurrency", 4)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_one, m, s, r, prompt_style, out_dir) for m, s, r in jobs]
        for i, fut in enumerate(futures, 1):
            row = fut.result()
            rows.append(row)
            mark = "✓" if row.get("fully_correct") else ("!" if row["status"] != "ok" else "✗")
            print(f"  [{i:>3}/{len(jobs)}] {mark} {row['model']:<24} {row['scenario']:<32} run {row['run']}", flush=True)

    with (out_dir / "results.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow(csv_safe(row))

    report = build_report(out_dir)
    (out_dir / "report.md").write_text(report, encoding="utf-8")
    print(f"\nResults: {out_dir / 'report.md'}")
    return 0


def cmd_report(args) -> int:
    run_dir = Path(args.run_dir)
    report = build_report(run_dir)
    (run_dir / "report.md").write_text(report, encoding="utf-8")
    print(report)
    return 0


def cmd_merge(args) -> int:
    """Combine several run folders (e.g. one per model from a CI matrix) into one report."""
    sources = [Path(p) for p in args.run_dirs]
    metas = [json.loads((p / "run.json").read_text(encoding="utf-8")) for p in sources]
    prompts = {m["prompt"] for m in metas}
    if len(prompts) != 1:
        print(f"Refusing to merge runs with different prompt styles: {sorted(prompts)}")
        return 1
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    merged_meta = {
        "started_utc": min(m["started_utc"] for m in metas),
        "prompt": prompts.pop(),
        "runs": max(m["runs"] for m in metas),
        "temperature": metas[0].get("temperature"),
        "scenarios": metas[0]["scenarios"],
        "models": [model for m in metas for model in m["models"]],
    }
    (out / "run.json").write_text(json.dumps(merged_meta, indent=2), encoding="utf-8")

    with (out / "results.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for src in sources:
            with (src / "results.csv").open(encoding="utf-8") as inp:
                for row in csv.DictReader(inp):
                    writer.writerow(csv_safe(row))
            responses = src / "responses"
            if responses.exists():
                for f in responses.rglob("*"):
                    if f.is_file():
                        dest = out / "responses" / f.relative_to(responses)
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(f.read_bytes())

    (out / "report.md").write_text(build_report(out), encoding="utf-8")
    print(f"Merged {len(sources)} runs into {out / 'report.md'}")
    return 0


def cmd_rescore(args) -> int:
    """Score the saved replies in a run folder again (after a scoring change) without calling any model."""
    run_dir = Path(args.run_dir)
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    scenarios = {s.id: s for s in load_scenarios(only=meta["scenarios"])}
    with (run_dir / "results.csv").open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    rescored = 0
    for row in rows:
        if row["status"] != "ok":
            continue
        reply_path = run_dir / "responses" / safe_name(row["model"]) / f"{row['scenario']}_run{row['run']}.txt"
        if not reply_path.exists():
            continue
        try:
            score, _ = score_rule(reply_path.read_text(encoding="utf-8"), scenarios[row["scenario"]])
        except Exception as exc:
            score = Score(error=f"scoring error: {type(exc).__name__}: {str(exc)[:120]}")
        row.update(score.to_row())
        rescored += 1
    with (run_dir / "results.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow(csv_safe(row))
    (run_dir / "report.md").write_text(build_report(run_dir), encoding="utf-8")
    print(f"Rescored {rescored} replies in {run_dir}")
    return 0


def cmd_scenarios(_args) -> int:
    for s in load_scenarios():
        print(f"{s.id:<32} {s.product:<8} {','.join(s.accepted_techniques):<20} "
              f"{len(s.match_events)} attack / {len(s.nomatch_events)} benign events")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sigmagen", description="Benchmark LLMs at writing Sigma rules.")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="generate and score rules")
    run.add_argument("--config", default=str(ROOT / "config.yaml"))
    run.add_argument("--prompt", choices=PROMPT_STYLES)
    run.add_argument("--runs", type=int, help="repetitions per model and scenario")
    run.add_argument("--scenarios", help="comma-separated scenario ids (default: all)")
    run.add_argument("--models", help="comma-separated model names from the config (default: all)")
    run.add_argument("--results-dir", default=str(ROOT / "results"), help="where to write the run folder")
    run.set_defaults(func=cmd_run)

    rep = sub.add_parser("report", help="rebuild report.md for a results folder")
    rep.add_argument("run_dir")
    rep.set_defaults(func=cmd_report)

    mg = sub.add_parser("merge", help="merge run folders that used the same prompt style")
    mg.add_argument("out", help="folder to write the merged run to")
    mg.add_argument("run_dirs", nargs="+")
    mg.set_defaults(func=cmd_merge)

    rs = sub.add_parser("rescore", help="score saved replies again without calling models")
    rs.add_argument("run_dir")
    rs.set_defaults(func=cmd_rescore)

    sc = sub.add_parser("scenarios", help="list scenarios")
    sc.set_defaults(func=cmd_scenarios)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
