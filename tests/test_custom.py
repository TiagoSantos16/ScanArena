from pathlib import Path

import pytest

from scanarena.dataset import load_dataset
from scanarena.scanners import get_scanner

EXAMPLE = Path(__file__).parents[1] / "examples" / "my_scanner.py"


def test_loads_scanner_from_file():
    scanner = get_scanner(f"{EXAMPLE}:KeywordScanner")
    verdicts = [scanner.scan(s) for s in load_dataset(Path(__file__).parent / "data")]
    assert scanner.name == "keywords" and any(v.malicious for v in verdicts)


def test_loads_built_in_by_module():
    assert get_scanner("scanarena.scanners.regex:RegexScanner").name == "regex"


@pytest.mark.parametrize("name", ["nope", "missing.py:X", "scanarena.scanners.regex:Nope"])
def test_bad_scanner_names(name):
    with pytest.raises(KeyError):
        get_scanner(name)
