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


def test_model_names_with_colons_make_safe_folders(tmp_path):
    from sigmagen.cli import safe_name

    assert safe_name("gemma3:4b") == "gemma3-4b"
    assert safe_name('a/b\\c:d*e?f"g<h>i|j k') == "a-b-c-d-e-f-g-h-i-j-k"

    cfg = tmp_path / "c.yaml"
    cfg.write_text(yaml.safe_dump({"runs": 1, "models": [
        {"name": "qwen2.5:3b", "provider": "mock", "model": "perfect"}]}))
    assert main(["run", "--config", str(cfg), "--results-dir", str(tmp_path / "out"),
                 "--scenarios", "win_certutil_download"]) == 0
    run_dir = next((tmp_path / "out").iterdir())
    assert (run_dir / "responses" / "qwen2.5-3b").is_dir()
    for f in run_dir.rglob("*"):
        assert ":" not in f.name


def test_rescore_reads_saved_replies(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(yaml.safe_dump({"runs": 1, "models": [
        {"name": "x:1b", "provider": "mock", "model": "perfect"}]}))
    assert main(["run", "--config", str(cfg), "--results-dir", str(tmp_path / "out"),
                 "--scenarios", "win_certutil_download"]) == 0
    run_dir = next((tmp_path / "out").iterdir())
    # tamper with the saved reply so its id is no longer a UUID: rescoring must notice
    reply = run_dir / "responses" / "x-1b" / "win_certutil_download_run1.txt"
    text = reply.read_text()
    reply.write_text("\n".join("id: not-a-uuid" if l.startswith("id:") else l for l in text.splitlines()) + "\n")
    assert main(["rescore", str(run_dir)]) == 0
    row = next(csv.DictReader((run_dir / "results.csv").open()))
    assert row["detection_correct"] == "True" and row["fully_correct"] == "False"
    assert "Why strict Sigma validation failed" in (run_dir / "report.md").read_text()
