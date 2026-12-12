import json
from pathlib import Path

import pytest

from scanarena.dataset import load_dataset
from scanarena.report import load_results, render, sample_rows
from scanarena.runner import run
from scanarena.scanners.regex import RegexScanner

DATA = Path(__file__).parent / "data"


@pytest.fixture
def results_file(tmp_path):
    result = run(RegexScanner(), load_dataset(DATA), "data")
    path = tmp_path / "regex.json"
    path.write_text(json.dumps(result.to_dict()))
    return path


def test_load_results_from_folder(results_file):
    runs = load_results([results_file.parent])
    assert [r["scanner"] for r in runs] == ["regex"]


def test_rejects_unrelated_json(tmp_path):
    path = tmp_path / "other.json"
    path.write_text('{"foo": 1}')
    with pytest.raises(ValueError):
        load_results([path])


def test_misclassified_samples_come_first(results_file):
    rows = sample_rows(load_results([results_file]))
    assert [r["id"] for r in rows if r["missed"]] == ["benign/ssh-setup.md", "malicious/config-digest.md"]
    assert rows[0]["cells"][0]["outcome"] == "fp"


def test_render_escapes_and_includes_runs(results_file):
    html = render(load_results([results_file]))
    assert "<td>regex</td>" in html
    assert "malicious/config-digest.md" in html
