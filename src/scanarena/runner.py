import time
from dataclasses import dataclass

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
    results: list[SampleResult]
    metrics: Metrics


def run(scanner: Scanner, samples: list[Sample]) -> RunResult:
    metrics = Metrics()
    results = []
    for sample in samples:
        start = time.perf_counter()
        verdict = scanner.scan(sample)
        results.append(SampleResult(sample, verdict, time.perf_counter() - start))
        metrics.add(sample.malicious, verdict.malicious)
    return RunResult(scanner.name, results, metrics)
