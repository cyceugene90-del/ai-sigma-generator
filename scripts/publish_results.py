"""Merge per-model benchmark runs (CI artifacts) into dated, re-scored result folders.

Usage: python scripts/publish_results.py <parts-dir> [--results-dir results] [--label ollama] [--date YYYY-MM-DD]

<parts-dir> holds one sub-folder per model, each containing run folders named
<timestamp>_<prompt> plus optional model-info.json / ollama-version.json from Ollama.
Writes results/<date>_<label>_<prompt>/ for each prompt style and results/<date>_<label>_models.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sigmagen.cli import main as sigmagen  # noqa: E402
from sigmagen.prompts import PROMPT_STYLES  # noqa: E402


def publish(parts: Path, results: Path, label: str, date: str) -> list[Path]:
    written: list[Path] = []
    for prompt in PROMPT_STYLES:
        runs = sorted(p for p in parts.glob(f"*/*_{prompt}") if (p / "results.csv").exists())
        if not runs:
            continue
        out = results / f"{date}_{label}_{prompt}"
        if sigmagen(["merge", str(out), *map(str, runs)]) != 0:
            raise SystemExit(f"merge failed for {prompt}")
        if sigmagen(["rescore", str(out)]) != 0:  # always apply the current scoring rules
            raise SystemExit(f"rescore failed for {prompt}")
        written.append(out)

    models: dict = {}
    versions: dict = {}
    for f in parts.glob("*/model-info.json"):
        for m in json.loads(f.read_text(encoding="utf-8")).get("models", []):
            models[m["name"]] = {k: m.get(k) for k in ("digest", "size", "details")}
    for f in parts.glob("*/ollama-version.json"):
        versions[f.parent.name] = json.loads(f.read_text(encoding="utf-8"))
    if models or versions:
        info = results / f"{date}_{label}_models.json"
        info.write_text(json.dumps({"models": models, "ollama": versions}, indent=2), encoding="utf-8")
        written.append(info)
    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("parts")
    ap.add_argument("--results-dir", default="results")
    ap.add_argument("--label", default="ollama")
    ap.add_argument("--date", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    args = ap.parse_args(argv)
    written = publish(Path(args.parts), Path(args.results_dir), args.label, args.date)
    if not written:
        print("No run folders found.")
        return 1
    for p in written:
        print(f"wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
