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
