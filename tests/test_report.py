import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanarena.cli import app
from scanarena.dataset import load_dataset
from scanarena.report import disguises, load_results, records, render, roman, trials, with_ai
from scanarena.runner import run
from scanarena.scanners.regex import RegexScanner

DATA = Path(__file__).parent / "data"


@pytest.fixture
def results_file(tmp_path):
    result = run(RegexScanner(), load_dataset(DATA), "data")
    path = tmp_path / "regex.json"
    path.write_text(json.dumps(result.to_dict()))
    return path


def fake_run(scanner, samples):
    return {
        "scanner": scanner,
        "metrics": {"tp": 1, "fp": 0, "tn": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "fpr": 0.0},
        "samples": [
            {"id": i, "label": label, "predicted": pred, "category": cat, "findings": []}
            for i, label, pred, cat in samples
        ],
    }


def test_load_results_from_folder(results_file):
    runs = load_results([results_file.parent])
    assert [r["scanner"] for r in runs] == ["regex"]


def test_rejects_unrelated_json(tmp_path):
    path = tmp_path / "other.json"
    path.write_text('{"foo": 1}')
    with pytest.raises(ValueError):
        load_results([path])


def test_roman_numerals():
    assert [roman(n) for n in (1, 4, 9, 14)] == ["I", "IV", "IX", "XIV"]


def test_trials_group_recall_by_vector_and_behavior():
    run_ = fake_run("a", [
        ("malicious/x", "malicious", "malicious", "CI/B1"),
        ("malicious/y", "malicious", "benign", "PI/B1"),
        ("malicious/z", "malicious", "malicious", "wild"),
        ("benign/w", "benign", "benign", ""),
    ])
    result = trials([run_])

    vectors = {row["name"]: row["cells"][0] for row in result["vectors"]}
    assert vectors["Code injection"]["recall"] == 1.0
    assert vectors["Prompt injection"]["recall"] == 0.0
    assert vectors["Real-world malware"]["total"] == 1
    assert result["behaviors"] == [{"name": "Data exfiltration", "cells": [{"caught": 1, "total": 2, "recall": 0.5}]}]


def test_records_put_mistakes_first(results_file):
    rows = records(load_results([results_file]))
    assert [r["id"] for r in rows[:2]] == ["benign/ssh-setup.md", "malicious/config-digest.md"]
    assert rows[0]["o"] == ["fp"]


def test_render_sections(results_file):
    html = render(load_results([results_file]))
    assert "The best scanner catches 80% of malicious AI agent skills" in html
    assert "<h3>Regex baseline</h3>" in html
    assert "malicious/config-digest.md" in html
    assert 'id="trials"' not in html  # the sample data has no attack categories


def test_render_trials_headline_names_hardest_behavior():
    run_ = fake_run("a", [
        ("malicious/x", "malicious", "malicious", "CI/B6"),
        ("malicious/y", "malicious", "benign", "PI/B11"),
    ])
    html = render([run_])
    assert 'id="trials"' in html
    assert "Hardest to catch: safety bypass" in html


def test_report_command_writes_site(results_file, tmp_path):
    output = tmp_path / "site" / "index.html"
    result = CliRunner().invoke(app, ["report", str(results_file), "-o", str(output), "--no-open"])
    assert result.exit_code == 0
    assert output.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_markdown_standings(results_file):
    out = CliRunner().invoke(app, ["report", str(results_file), "--markdown"]).output
    assert out.splitlines()[0].startswith("| # | scanner |") and "| 1 | Regex baseline |" in out


def test_disguises_count_survivors_of_caught_skills():
    def result(scanner, verdicts):
        samples = [{"id": i, "category": "disguise/" + (i.split("~")[1] if "~" in i else "none"),
                    "predicted": "malicious" if v else "benign"} for i, v in verdicts.items()]
        return {"scanner": scanner, "samples": samples}

    runs = [{"scanner": "a", "title": "A"}]
    disguised = [result("a", {"m/x": True, "m/x~encode": False, "m/y": True, "m/y~encode": True, "m/z": False, "m/z~encode": True})]
    table = disguises(runs, disguised)
    (row,) = table["rows"]
    assert table["plain"] == 3 and row["caught"] == 2 and not row["ai"]
    assert row["cells"] == [{"kept": 1, "total": 2, "share": 0.5}]


def test_with_ai_scores_everyone_on_the_ai_sample():
    def run(scanner, predicted):
        samples = [{"id": i, "label": i.split("/")[0], "predicted": p} for i, p in predicted.items()]
        return {"scanner": scanner, "samples": samples}

    rules = run("rules", {"malicious/a": "malicious", "malicious/b": "benign", "benign/c": "malicious", "benign/d": "benign"})
    judge = run("judge", {"malicious/a": "malicious", "benign/c": "benign"})
    table = with_ai([rules], [judge])
    assert table["total"] == 2 and [r["title"] for r in table["rows"]] == ["judge", "rules"]
    assert table["rows"][1]["fpr"] == 1.0 and table["rows"][1]["recall"] == 1.0
