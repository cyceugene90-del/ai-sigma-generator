"""The CI publish step: merge per-model artifact folders and re-score them."""

import csv
import importlib.util
import json
from pathlib import Path

import yaml

from sigmagen.cli import main

spec = importlib.util.spec_from_file_location(
    "publish_results", Path(__file__).resolve().parent.parent / "scripts" / "publish_results.py")
publish_results = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish_results)


def test_publish_merges_and_rescores(tmp_path):
    parts = tmp_path / "parts"
    for name, flavour in [("run-a-1b", "perfect"), ("run-b-1b", "flawed")]:
        cfg = tmp_path / f"{name}.yaml"
        cfg.write_text(yaml.safe_dump({"runs": 1, "models": [
            {"name": name[4:].replace("-1b", ":1b"), "provider": "mock", "model": flavour}]}))
        for prompt in ("basic", "guided"):
            assert main(["run", "--config", str(cfg), "--prompt", prompt,
                         "--results-dir", str(parts / name)]) == 0
        (parts / name / "model-info.json").write_text(json.dumps(
            {"models": [{"name": name[4:], "digest": "sha256:x", "size": 1, "details": {}}]}))

    assert publish_results.main([str(parts), "--results-dir", str(tmp_path / "results"),
                                 "--date", "2026-01-02"]) == 0
    for prompt in ("basic", "guided"):
        out = tmp_path / "results" / f"2026-01-02_ollama_{prompt}"
        rows = list(csv.DictReader((out / "results.csv").open()))
        assert len(rows) == 24 and {r["model"] for r in rows} == {"a:1b", "b:1b"}
        assert all(r["detection_correct"] in ("True", "False") for r in rows)  # rescored with new columns
        assert "Detection logic correct" in (out / "report.md").read_text()
    assert (tmp_path / "results" / "2026-01-02_ollama_models.json").exists()


def test_publish_with_nothing_to_merge(tmp_path):
    (tmp_path / "parts").mkdir()
    assert publish_results.main([str(tmp_path / "parts"), "--results-dir", str(tmp_path / "r")]) == 1
