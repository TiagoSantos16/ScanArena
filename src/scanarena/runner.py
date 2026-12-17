import time
from dataclasses import dataclass
from datetime import datetime, timezone

from scanarena.dataset import Sample
from scanarena.metrics import Metrics
from scanarena.scanners import Scanner, Verdict


@dataclass
class SampleResult:
    sample: Sample
    verdict: Verdict
    seconds: float

    @property
    def correct(self) -> bool:
        return self.verdict.malicious == self.sample.malicious


@dataclass
class RunResult:
    scanner: str
    title: str
    mode: str
    dataset: str
    results: list[SampleResult]
    metrics: Metrics

    def to_dict(self) -> dict:
        return {
            "scanner": self.scanner,
            "title": self.title,
            "mode": self.mode,
            "dataset": self.dataset,
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "metrics": self.metrics.summary(),
            "samples": [
                {
                    "id": r.sample.id,
                    "label": r.sample.label,
                    "category": r.sample.category,
                    "predicted": "malicious" if r.verdict.malicious else "benign",
                    "seconds": round(r.seconds, 4),
                    "findings": [vars(f) for f in r.verdict.findings],
                }
                for r in self.results
            ],
        }


def run(scanner: Scanner, samples: list[Sample], dataset: str = "") -> RunResult:
    if hasattr(scanner, "scan_all"):
        start = time.perf_counter()
        verdicts = scanner.scan_all(samples)
        # batch tools only report a total, so spread it evenly
        times = [(time.perf_counter() - start) / max(len(samples), 1)] * len(samples)
    else:
        verdicts, times = [], []
        for sample in samples:
            start = time.perf_counter()
            verdicts.append(scanner.scan(sample))
            times.append(time.perf_counter() - start)

    metrics = Metrics()
    results = []
    for sample, verdict, seconds in zip(samples, verdicts, times):
        results.append(SampleResult(sample, verdict, seconds))
        metrics.add(sample.malicious, verdict.malicious)
    return RunResult(scanner.name, scanner.title, scanner.mode, dataset, results, metrics)
