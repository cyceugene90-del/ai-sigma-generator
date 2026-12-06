"""End-to-end: run the offline mock experiment and check the outputs."""

import csv

import yaml

from sigmagen.cli import main


def test_full_mock_run(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump({
        "prompt": "basic", "runs": 2, "concurrency": 2,
        "models": [
            {"name": "mock-perfect", "provider": "mock", "model": "perfect"},
            {"name": "mock-flawed", "provider": "mock", "model": "flawed"},
        ],
    }))
    assert main(["run", "--config", str(config), "--results-dir", str(tmp_path / "out")]) == 0

    run_dir = next((tmp_path / "out").iterdir())
    rows = list(csv.DictReader((run_dir / "results.csv").open()))
    assert len(rows) == 2 * 2 * 12
    perfect = [r for r in rows if r["model"] == "mock-perfect"]
    assert all(r["fully_correct"] == "True" for r in perfect)
    flawed = [r for r in rows if r["model"] == "mock-flawed"]
    assert any(r["fully_correct"] == "False" for r in flawed)

    report = (run_dir / "report.md").read_text()
    assert "not** real LLM results" in report
    assert "| `mock-perfect` | 100% | 100% |" in report
    assert any((run_dir / "responses" / "mock-flawed").iterdir())


def test_filter_models_and_scenarios(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump({"models": [
        {"name": "a", "provider": "mock", "model": "perfect"},
        {"name": "b", "provider": "mock", "model": "flawed"},
    ]}))
    code = main(["run", "--config", str(config), "--results-dir", str(tmp_path / "out"),
                 "--models", "a", "--scenarios", "win_certutil_download", "--runs", "1"])
    assert code == 0
    rows = list(csv.DictReader(next((tmp_path / "out").iterdir()).joinpath("results.csv").open()))
    assert [(r["model"], r["scenario"]) for r in rows] == [("a", "win_certutil_download")]


def test_merge_runs(tmp_path):
    for name, flavour in [("a", "perfect"), ("b", "flawed")]:
        cfg = tmp_path / f"{name}.yaml"
        cfg.write_text(yaml.safe_dump({"prompt": "guided", "runs": 1, "models": [
            {"name": name, "provider": "mock", "model": flavour}]}))
        assert main(["run", "--config", str(cfg), "--results-dir", str(tmp_path / name)]) == 0
    dirs = [str(next((tmp_path / n).iterdir())) for n in ("a", "b")]
    assert main(["merge", str(tmp_path / "merged"), *dirs]) == 0

    rows = list(csv.DictReader((tmp_path / "merged" / "results.csv").open()))
    assert {r["model"] for r in rows} == {"a", "b"} and len(rows) == 24
    report = (tmp_path / "merged" / "report.md").read_text()
    assert "| `a` |" in report and "| `b` |" in report
    assert (tmp_path / "merged" / "responses" / "b").is_dir()
