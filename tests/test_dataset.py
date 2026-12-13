from pathlib import Path

import pytest

from scanarena.dataset import load_dataset

DATA = Path(__file__).parent / "data"


def test_loads_files_and_folders_with_labels():
    samples = {s.id: s for s in load_dataset(DATA)}

    assert len(samples) == 8
    assert samples["benign/git-helper.md"].label == "benign"
    assert samples["malicious/formatter-skill"].malicious
    assert len(samples["malicious/formatter-skill"].files()) == 2


def test_empty_dataset_raises(tmp_path):
    with pytest.raises(ValueError):
        load_dataset(tmp_path)


def test_reads_categories_when_present(tmp_path):
    (tmp_path / "malicious").mkdir()
    (tmp_path / "malicious" / "a.md").write_text("x")
    (tmp_path / "malicious" / "b.md").write_text("x")
    (tmp_path / "categories.json").write_text('{"malicious/a.md": "PI/B12"}')

    samples = {s.id: s for s in load_dataset(tmp_path)}
    assert samples["malicious/a.md"].category == "PI/B12"
    assert samples["malicious/b.md"].category == ""
