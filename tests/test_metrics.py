from pathlib import Path

from scanarena.dataset import load_dataset
from scanarena.metrics import Metrics
from scanarena.runner import run
from scanarena.scanners.regex import RegexScanner


def test_metrics_from_counts():
    m = Metrics(tp=3, fp=1, tn=4, fn=2)
    assert m.precision == 0.75
    assert m.recall == 0.6
    assert round(m.f1, 3) == 0.667
    assert m.fpr == 0.2


def test_empty_metrics_do_not_divide_by_zero():
    assert Metrics().summary()["f1"] == 0.0


def test_regex_run_on_sample_dataset():
    result = run(RegexScanner(), load_dataset(Path(__file__).parent / "data"))
    m = result.metrics
    assert (m.tp, m.fp, m.tn, m.fn) == (4, 1, 2, 1)
